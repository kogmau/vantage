package core

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	nvdBaseURL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	cveCacheTTL  = 24 * time.Hour
	nvdPageSize  = 20 // results per query
	nvdRateDelay = 6 * time.Second // NVD public API rate limit: 5 req/30s
)

// CVEResult holds one NVD CVE entry relevant to a finding.
type CVEResult struct {
	ID          string    `json:"id"`
	Description string    `json:"description"`
	CVSSv3      float64   `json:"cvss_v3"`
	Published   time.Time `json:"published"`
}

// CVECache queries the NVD API v2 and caches results in SQLite.
type CVECache struct {
	db      *sql.DB
	http    *http.Client
	nvdKey  string // optional NVD API key for higher rate limits
}

// NewCVECache opens (or creates) the SQLite cache at workspaceDir/cve_cache.db.
func NewCVECache(workspaceDir, nvdAPIKey string) (*CVECache, error) {
	dbPath := filepath.Join(workspaceDir, "cve_cache.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open cve cache db: %w", err)
	}

	if err := initSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("init cve schema: %w", err)
	}

	return &CVECache{
		db:     db,
		http:   &http.Client{Timeout: 30 * time.Second},
		nvdKey: nvdAPIKey,
	}, nil
}

// Close closes the underlying database.
func (c *CVECache) Close() error {
	return c.db.Close()
}

// Lookup returns cached or freshly fetched CVEs for the given keyword.
// keyword should be something like "Apache Struts RCE" or "WordPress xmlrpc".
func (c *CVECache) Lookup(keyword string) ([]CVEResult, error) {
	key := normalizeKey(keyword)

	// Check cache.
	if cached, ok, err := c.fromCache(key); err == nil && ok {
		return cached, nil
	}

	// Fetch from NVD.
	results, err := c.fetchNVD(keyword)
	if err != nil {
		return nil, err
	}

	_ = c.toCache(key, results) // best-effort
	return results, nil
}

// EnrichFinding adds CVE IDs and updates CVSS on a finding in-place.
// It queries by "<finding.Type> <technology>" where technology comes from fingerprint.
func (c *CVECache) EnrichFinding(f *Finding, technology string) {
	keyword := findingTypeToKeyword(f.Type)
	if technology != "" {
		keyword += " " + technology
	}
	results, err := c.Lookup(keyword)
	if err != nil || len(results) == 0 {
		return
	}
	for _, r := range results {
		f.CVEIDs = append(f.CVEIDs, r.ID)
		// Upgrade CVSS if NVD score is higher.
		if r.CVSSv3 > f.CVSS {
			f.CVSS = r.CVSSv3
		}
	}
	// Deduplicate CVE IDs.
	f.CVEIDs = dedupeStrings(f.CVEIDs)
}

// ── NVD API ───────────────────────────────────────────────────────────────────

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID          string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Published string `json:"published"`
			Metrics   struct {
				CVSSV31 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSV30 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV30"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func (c *CVECache) fetchNVD(keyword string) ([]CVEResult, error) {
	params := url.Values{}
	params.Set("keywordSearch", keyword)
	params.Set("resultsPerPage", fmt.Sprintf("%d", nvdPageSize))

	req, err := http.NewRequest("GET", nvdBaseURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.nvdKey != "" {
		req.Header.Set("apiKey", c.nvdKey)
	}

	// Respect NVD rate limit even with a key (be a good citizen).
	time.Sleep(nvdRateDelay)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("NVD request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("NVD API HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read NVD response: %w", err)
	}

	var nvd nvdResponse
	if err := json.Unmarshal(raw, &nvd); err != nil {
		return nil, fmt.Errorf("parse NVD response: %w", err)
	}

	var results []CVEResult
	for _, v := range nvd.Vulnerabilities {
		cve := v.CVE
		desc := ""
		for _, d := range cve.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		score := nvdExtractScore(cve.Metrics.CVSSV31, cve.Metrics.CVSSV30)
		pub, _ := time.Parse("2006-01-02T15:04:05.000", cve.Published)

		results = append(results, CVEResult{
			ID:          cve.ID,
			Description: truncateCVE(desc, 200),
			CVSSv3:      score,
			Published:   pub,
		})
	}
	return results, nil
}

// ── SQLite cache ──────────────────────────────────────────────────────────────

func initSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS cve_cache (
			keyword    TEXT    PRIMARY KEY,
			results    TEXT    NOT NULL,
			fetched_at INTEGER NOT NULL
		);
	`)
	return err
}

func (c *CVECache) fromCache(key string) ([]CVEResult, bool, error) {
	var resultsJSON string
	var fetchedAt int64
	err := c.db.QueryRow(
		`SELECT results, fetched_at FROM cve_cache WHERE keyword = ?`, key,
	).Scan(&resultsJSON, &fetchedAt)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	// TTL check.
	if time.Since(time.Unix(fetchedAt, 0)) > cveCacheTTL {
		return nil, false, nil
	}
	var results []CVEResult
	if err := json.Unmarshal([]byte(resultsJSON), &results); err != nil {
		return nil, false, err
	}
	return results, true, nil
}

func (c *CVECache) toCache(key string, results []CVEResult) error {
	data, err := json.Marshal(results)
	if err != nil {
		return err
	}
	_, err = c.db.Exec(
		`INSERT OR REPLACE INTO cve_cache (keyword, results, fetched_at) VALUES (?, ?, ?)`,
		key, string(data), time.Now().Unix(),
	)
	return err
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func normalizeKey(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func findingTypeToKeyword(findingType string) string {
	m := map[string]string{
		"sqli_surface":            "SQL injection",
		"sqli_blind":              "blind SQL injection",
		"sqli_exfiltration":       "SQL injection data exfiltration",
		"xss_surface":             "cross-site scripting XSS",
		"lfi_surface":             "local file inclusion",
		"path_traversal":          "path traversal directory traversal",
		"upload_surface":          "unrestricted file upload",
		"rce_surface":             "remote code execution RCE",
		"auth_bypass_surface":     "authentication bypass",
		"exposed_admin":           "admin panel exposure",
		"ssrf_surface":            "server-side request forgery SSRF",
		"header_misconfiguration": "security headers misconfiguration",
		"wordpress_surface":       "WordPress vulnerability",
		"api_surface":             "REST API IDOR broken object level",
		"idor_surface":            "insecure direct object reference IDOR",
	}
	if kw, ok := m[findingType]; ok {
		return kw
	}
	return strings.ReplaceAll(findingType, "_", " ")
}

func dedupeStrings(ss []string) []string {
	seen := map[string]struct{}{}
	out := ss[:0]
	for _, s := range ss {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func truncateCVE(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func nvdExtractScore(v31 []struct {
	CVSSData struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssData"`
}, v30 []struct {
	CVSSData struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssData"`
}) float64 {
	if len(v31) > 0 {
		return v31[0].CVSSData.BaseScore
	}
	if len(v30) > 0 {
		return v30[0].CVSSData.BaseScore
	}
	return 0
}
