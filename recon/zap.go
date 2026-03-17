package recon

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// ZAPClient wraps the ZAP REST API.
type ZAPClient struct {
	sess    *core.Session
	verbose bool
	port    int
	proc    *exec.Cmd
	client  *http.Client
}

// newZAPClient creates a client. Does NOT start ZAP.
func newZAPClient(sess *core.Session, verbose bool) *ZAPClient {
	return &ZAPClient{
		sess:    sess,
		verbose: verbose,
		port:    8090,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

// zapAvailable returns true if zaproxy is on PATH.
func zapAvailable() bool {
	_, err := exec.LookPath("zaproxy")
	return err == nil
}

// apiURL builds a ZAP API URL.
func (z *ZAPClient) apiURL(path string, params map[string]string) string {
	u := fmt.Sprintf("http://localhost:%d%s", z.port, path)
	if len(params) == 0 {
		return u
	}
	q := make(url.Values)
	for k, v := range params {
		q.Set(k, v)
	}
	return u + "?" + q.Encode()
}

// start launches ZAP in daemon mode and waits for the API to become ready.
func (z *ZAPClient) start() error {
	logFile := z.sess.WorkspaceDir + "/zap.log"
	f, err := os.Create(logFile)
	if err != nil {
		f, _ = os.Open(os.DevNull)
	}
	defer f.Close()

	z.proc = exec.Command("zaproxy",
		"-daemon",
		"-port", strconv.Itoa(z.port),
		"-config", "api.disablekey=true",
		"-config", "api.addrs.addr.name=.*",
		"-config", "api.addrs.addr.enabled=true",
		"-config", "connection.timeoutInSecs=20",
	)
	z.proc.Stdout = f
	z.proc.Stderr = f
	if err := z.proc.Start(); err != nil {
		return fmt.Errorf("start zaproxy: %w", err)
	}

	if z.verbose {
		fmt.Printf("    [zap] started (PID %d), waiting for API...\n", z.proc.Process.Pid)
	}
	return z.waitReady(45 * time.Second)
}

// waitReady polls the ZAP version endpoint until it responds or timeout.
func (z *ZAPClient) waitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	versionURL := z.apiURL("/JSON/core/view/version/", nil)

	for time.Now().Before(deadline) {
		resp, err := z.client.Get(versionURL)
		if err == nil {
			resp.Body.Close()
			if z.verbose {
				fmt.Println("    [zap] API ready")
			}
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("ZAP API did not become ready within %s", timeout)
}

// configureProfile applies StealthProfile settings to ZAP (UA, thread count).
func (z *ZAPClient) configureProfile() {
	sp := z.sess.ActiveStealthProfile
	if sp == nil {
		return
	}

	ua := sp.UserAgentForRequest()
	if ua != "" {
		_, err := z.client.Get(z.apiURL("/JSON/network/action/setDefaultUserAgent/",
			map[string]string{"userAgent": ua}))
		if err != nil {
			slog.Debug("zap setDefaultUserAgent failed", "err", err)
		}
	}

	threads := strconv.Itoa(sp.Concurrent)
	if sp.Concurrent <= 0 {
		threads = "2"
	}
	_, _ = z.client.Get(z.apiURL("/JSON/spider/action/setOptionThreadCount/",
		map[string]string{"Integer": threads}))
}

// spiderURL starts a passive spider scan and waits for completion.
// Returns the ZAP scan ID.
func (z *ZAPClient) spiderURL(target string) (string, error) {
	resp, err := z.client.Get(z.apiURL("/JSON/spider/action/scan/",
		map[string]string{"url": target, "maxChildren": "20", "recurse": "true"}))
	if err != nil {
		return "", fmt.Errorf("spider start: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		Scan string `json:"scan"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("parse spider scan ID: %w", err)
	}
	if z.verbose {
		fmt.Printf("    [zap] spider started (scan ID: %s)\n", result.Scan)
	}
	return result.Scan, nil
}

// pollSpider waits until the spider scan reaches 100% or timeout.
func (z *ZAPClient) pollSpider(scanID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	statusURL := z.apiURL("/JSON/spider/view/status/", map[string]string{"scanId": scanID})

	for time.Now().Before(deadline) {
		resp, err := z.client.Get(statusURL)
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		var result struct {
			Status string `json:"status"`
		}
		json.NewDecoder(resp.Body).Decode(&result) //nolint:errcheck
		resp.Body.Close()

		if result.Status == "100" {
			if z.verbose {
				fmt.Println("    [zap] spider complete")
			}
			return nil
		}
		if z.verbose {
			fmt.Printf("    [zap] spider progress: %s%%\n", result.Status)
		}
		time.Sleep(4 * time.Second)
	}
	return fmt.Errorf("spider timed out after %s", timeout)
}

// getAlerts fetches passive-scan alerts for the base URL.
func (z *ZAPClient) getAlerts(baseURL string) ([]core.ZAPAlert, error) {
	apiURL := z.apiURL("/JSON/alert/view/alerts/",
		map[string]string{"baseurl": baseURL, "start": "0", "count": "200"})

	resp, err := z.client.Get(apiURL)
	if err != nil {
		return nil, fmt.Errorf("get alerts: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	// ZAP sometimes returns riskCode as string, sometimes as number — normalise.
	var raw struct {
		Alerts []json.RawMessage `json:"alerts"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse alerts: %w", err)
	}

	var alerts []core.ZAPAlert
	for _, ra := range raw.Alerts {
		// Try both string and number for riskCode.
		var a struct {
			PluginID string `json:"pluginId"`
			Alert    string `json:"alert"`
			RiskCode any    `json:"riskCode"` // string or number in wild
			RiskDesc string `json:"riskdesc"`
			URL      string `json:"url"`
			Method   string `json:"method"`
			Param    string `json:"param"`
			Evidence string `json:"evidence"`
		}
		if err := json.Unmarshal(ra, &a); err != nil {
			continue
		}
		rc := parseRiskCode(a.RiskCode)
		alerts = append(alerts, core.ZAPAlert{
			PluginID: a.PluginID,
			Alert:    a.Alert,
			RiskCode: rc,
			RiskDesc: a.RiskDesc,
			URL:      a.URL,
			Method:   a.Method,
			Param:    a.Param,
			Evidence: a.Evidence,
		})
	}
	return alerts, nil
}

// parseRiskCode handles riskCode as either a JSON string or number.
func parseRiskCode(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(t)
		return n
	}
	return 0
}

// getURLs returns all URLs discovered by ZAP for the base URL.
func (z *ZAPClient) getURLs(baseURL string) ([]string, error) {
	resp, err := z.client.Get(z.apiURL("/JSON/core/view/urls/",
		map[string]string{"baseurl": baseURL}))
	if err != nil {
		return nil, fmt.Errorf("get URLs: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		URLs []string `json:"urls"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("parse URLs: %w", err)
	}
	return result.URLs, nil
}

// shutdown stops ZAP gracefully.
func (z *ZAPClient) shutdown() {
	_, _ = z.client.Get(z.apiURL("/JSON/core/action/shutdown/", nil))
	if z.proc != nil {
		_ = z.proc.Wait()
	}
}

// ─── Pipeline integration ─────────────────────────────────────────────────────

// runZAP runs the full ZAP passive pipeline: start → configure → spider → collect → shutdown.
// Discovered URLs are added to sess.Endpoints; alerts are stored in sess.ZAPAlerts.
// Returns nil even if ZAP is not installed (silently skips).
func runZAP(sess *core.Session, verbose bool) error {
	if !zapAvailable() {
		if verbose {
			fmt.Println("    [zap] zaproxy not found — skipping (install: apt install zaproxy)")
		}
		return nil
	}

	fmt.Println("  [0/4] ZAP passive spider...")
	z := newZAPClient(sess, verbose)

	if err := z.start(); err != nil {
		return fmt.Errorf("ZAP start: %w", err)
	}
	defer z.shutdown()

	z.configureProfile()

	scanID, err := z.spiderURL(sess.Target)
	if err != nil {
		return fmt.Errorf("ZAP spider: %w", err)
	}

	// Wait up to 3 minutes for the spider.
	if err := z.pollSpider(scanID, 3*time.Minute); err != nil {
		slog.Warn("ZAP spider poll", "err", err)
		// Continue — collect what we have even if timed out.
	}

	// Collect alerts.
	alerts, err := z.getAlerts(sess.Target)
	if err != nil {
		slog.Warn("ZAP get alerts", "err", err)
	} else {
		sess.ZAPAlerts = append(sess.ZAPAlerts, alerts...)
		fmt.Printf("    [zap] %d passive alerts collected\n", len(alerts))
		if verbose {
			for _, a := range alerts {
				fmt.Printf("    [zap] risk=%d  %-40s %s\n", a.RiskCode, a.Alert, a.URL)
			}
		}
	}

	// Collect discovered URLs → add as Endpoints.
	urls, err := z.getURLs(sess.Target)
	if err != nil {
		slog.Warn("ZAP get URLs", "err", err)
	} else {
		added := ingestZAPURLs(sess, urls)
		fmt.Printf("    [zap] %d new endpoints from spider\n", added)
	}

	return sess.SaveJSON("zap_alerts.json", sess.ZAPAlerts)
}

// ingestZAPURLs adds ZAP-discovered URLs to sess.Endpoints (deduplicating).
// Returns the count of newly added endpoints.
func ingestZAPURLs(sess *core.Session, urls []string) int {
	existing := make(map[string]bool, len(sess.Endpoints))
	for _, ep := range sess.Endpoints {
		existing[ep.URL] = true
	}

	base, _ := url.Parse(sess.Target)
	added := 0
	for _, rawURL := range urls {
		if existing[rawURL] {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Host != base.Host {
			continue
		}
		ep := core.Endpoint{
			URL:    rawURL,
			Method: "GET",
			Source: "zap",
		}
		for k := range u.Query() {
			ep.Params = append(ep.Params, k)
		}
		// Detect if path looks like a static asset — skip.
		if isStaticAsset(u.Path) {
			continue
		}
		sess.Endpoints = append(sess.Endpoints, ep)
		existing[rawURL] = true
		added++
	}
	return added
}

var staticExts = []string{
	".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico",
	".svg", ".woff", ".woff2", ".ttf", ".eot", ".map",
}

func isStaticAsset(path string) bool {
	p := strings.ToLower(path)
	for _, ext := range staticExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}
