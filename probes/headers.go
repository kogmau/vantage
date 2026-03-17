package probes

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// securityHeaders lists headers that should be present on a well-configured server.
var securityHeaders = []struct {
	Name        string
	Description string
	Severity    string // "medium" | "low"
}{
	{"X-Frame-Options", "Missing X-Frame-Options — clickjacking risk", "medium"},
	{"X-Content-Type-Options", "Missing X-Content-Type-Options — MIME-sniffing risk", "low"},
	{"Content-Security-Policy", "Missing Content-Security-Policy — XSS amplification risk", "medium"},
	{"Strict-Transport-Security", "Missing HSTS — SSL stripping risk", "medium"},
	{"Referrer-Policy", "Missing Referrer-Policy — data leakage risk", "low"},
	{"Permissions-Policy", "Missing Permissions-Policy", "low"},
}

// HeadersProbe checks for HTTP security header misconfigurations.
type HeadersProbe struct{}

func (p *HeadersProbe) Name() string { return "headers_check" }

func (p *HeadersProbe) Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error) {
	res := Result{ProbeType: p.Name(), Target: h.Endpoint}

	// Fetch a HEAD response to inspect headers cheaply.
	headers, err := fetchHeaders(sess, h.Endpoint)
	if err != nil {
		res.Anomaly = core.AnomalyFatal
		res.Evidence = "headers fetch failed: " + err.Error()
		return res, nil
	}

	var missing []string
	var details []string

	for _, sh := range securityHeaders {
		if headers.Get(sh.Name) == "" {
			missing = append(missing, sh.Name)
			details = append(details, sh.Description)
		}
	}

	// Check Server header for version disclosure.
	if srv := headers.Get("Server"); srv != "" {
		if containsVersion(srv) {
			details = append(details, fmt.Sprintf("Server header discloses version: %s", srv))
			missing = append(missing, "Server-version-disclosure")
		}
	}

	// Check X-Powered-By header.
	if xpb := headers.Get("X-Powered-By"); xpb != "" {
		details = append(details, fmt.Sprintf("X-Powered-By header exposed: %s", xpb))
		missing = append(missing, "X-Powered-By-disclosure")
	}

	if len(missing) == 0 {
		res.Anomaly = AnomalyNeutral
		res.Evidence = "all security headers present"
		return res, nil
	}

	res.Confirmed = true
	res.Evidence = fmt.Sprintf("%d issue(s): %s", len(missing), strings.Join(details, "; "))
	res.RawOutput = fmt.Sprintf("Missing/exposed: %s", strings.Join(missing, ", "))
	return res, nil
}

// fetchHeaders performs an HTTP HEAD request (falls back to GET if needed)
// and returns the response headers.
func fetchHeaders(sess *core.Session, targetURL string) (http.Header, error) {
	sp := sess.ActiveStealthProfile

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	finalURL := targetURL
	var hostOverride string
	if sp != nil && sp.UseOriginIP && sp.OriginIP != "" {
		_, hostOverride = sp.SubstituteTarget(targetURL)
		finalURL, _ = sp.SubstituteTarget(targetURL)
		sp.Sleep()
	}

	req, err := http.NewRequest("HEAD", finalURL, nil)
	if err != nil {
		return nil, err
	}

	ua := "Mozilla/5.0 (compatible; VANTAGE/0.4)"
	if sp != nil {
		ua = sp.UserAgentForRequest()
	}
	req.Header.Set("User-Agent", ua)
	if hostOverride != "" {
		req.Host = hostOverride
	}

	resp, err := client.Do(req)
	if err != nil {
		// Some servers don't support HEAD — try GET with a body limit.
		req2, _ := http.NewRequest("GET", finalURL, nil)
		req2.Header.Set("User-Agent", ua)
		if hostOverride != "" {
			req2.Host = hostOverride
		}
		resp2, err2 := client.Do(req2)
		if err2 != nil {
			return nil, fmt.Errorf("HEAD and GET both failed: %w", err2)
		}
		resp2.Body.Close()
		return resp2.Header, nil
	}
	defer resp.Body.Close()
	return resp.Header, nil
}

// containsVersion returns true if the header value contains a version number pattern.
func containsVersion(s string) bool {
	for _, c := range s {
		if c >= '0' && c <= '9' {
			return true
		}
	}
	return false
}

// nextStepsHeaders generates next-step suggestions for header findings.
func nextStepsHeaders(endpoint string) []string {
	return []string{
		fmt.Sprintf("Add security headers to the server configuration at %s", endpoint),
		"Run: curl -I " + endpoint + " | grep -i 'x-frame\\|csp\\|hsts\\|x-content'",
		"Use https://securityheaders.com to get a full report",
	}
}
