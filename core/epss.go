package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// EPSSClient queries the FIRST EPSS API (api.first.org/data/v1/epss).
// EPSS score = probability that a CVE will be exploited in the wild within 30 days.
type EPSSClient struct {
	client *http.Client
	cache  map[string]float64
}

// NewEPSSClient returns a new client with an in-memory cache.
func NewEPSSClient() *EPSSClient {
	return &EPSSClient{
		client: &http.Client{Timeout: 8 * time.Second},
		cache:  make(map[string]float64),
	}
}

// GetScore returns the EPSS score for a single CVE ID (e.g. "CVE-2022-21661").
// Returns 0.0 on cache miss or API failure.
func (e *EPSSClient) GetScore(cveID string) (float64, error) {
	if s, ok := e.cache[cveID]; ok {
		return s, nil
	}
	scores, err := e.fetchBatch([]string{cveID})
	if err != nil {
		return 0, err
	}
	return scores[cveID], nil
}

// GetScores fetches EPSS scores for multiple CVE IDs in one HTTP request.
func (e *EPSSClient) GetScores(cveIDs []string) (map[string]float64, error) {
	// Return cached results first; only query uncached ones.
	out := make(map[string]float64, len(cveIDs))
	var missing []string
	for _, id := range cveIDs {
		if s, ok := e.cache[id]; ok {
			out[id] = s
		} else {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	fetched, err := e.fetchBatch(missing)
	if err != nil {
		return out, err
	}
	for k, v := range fetched {
		out[k] = v
	}
	return out, nil
}

func (e *EPSSClient) fetchBatch(cveIDs []string) (map[string]float64, error) {
	if len(cveIDs) == 0 {
		return nil, nil
	}
	apiURL := "https://api.first.org/data/v1/epss?cve=" + strings.Join(cveIDs, ",")
	resp, err := e.client.Get(apiURL)
	if err != nil {
		return nil, fmt.Errorf("EPSS API request: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("EPSS API parse: %w", err)
	}

	scores := make(map[string]float64, len(result.Data))
	for _, d := range result.Data {
		f, _ := strconv.ParseFloat(d.EPSS, 64)
		scores[d.CVE] = f
		e.cache[d.CVE] = f
	}
	return scores, nil
}
