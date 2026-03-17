package probes

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// defaultCredentials are tried in order when a login form is detected.
var defaultCredentials = [][2]string{
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "123456"},
	{"admin", "admin123"},
	{"administrator", "administrator"},
	{"root", "root"},
	{"test", "test"},
}

// AuthProbe checks admin panel accessibility and optionally tests default credentials.
type AuthProbe struct{}

func (p *AuthProbe) Name() string { return "auth_check" }

func (p *AuthProbe) Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error) {
	res := Result{ProbeType: p.Name(), Target: h.Endpoint}

	anomaly, err := core.NewAnomalyDetector()
	if err != nil {
		return res, fmt.Errorf("anomaly detector: %w", err)
	}

	// Step 1: Check if the page is reachable and what HTTP status it returns.
	body, statusCode, fetchErr := ex.Fetch(h.Endpoint)
	ar := anomaly.Analyze("auth", body, statusCode, fetchErr)

	switch ar.Type {
	case core.AnomalyFatal:
		res.Anomaly = core.AnomalyFatal
		res.Evidence = "fatal: " + ar.Pattern
		return res, nil
	case core.AnomalyWAFBlock:
		res.Anomaly = core.AnomalyWAFBlock
		res.Evidence = "WAF block: " + ar.Pattern
		return res, nil
	}

	// 403/404 → not accessible.
	if statusCode == 403 || statusCode == 404 {
		res.Anomaly = AnomalyNeutral
		res.Evidence = fmt.Sprintf("HTTP %d — not accessible", statusCode)
		return res, nil
	}

	// 200 → admin panel is accessible (exposed).
	if statusCode == 200 {
		res.Confirmed = true
		res.Evidence = fmt.Sprintf("HTTP 200 — admin panel accessible at %s", h.Endpoint)
		res.RawOutput = truncate(body, 300)

		// Step 2: If it looks like a login form, try default credentials.
		if looksLikeLoginForm(body) {
			if cred, ok := tryDefaultCreds(sess, h.Endpoint, body); ok {
				res.Evidence += fmt.Sprintf(" — default credentials work: %s/%s", cred[0], cred[1])
			}
		} else {
			// Already logged in or no auth required.
			if anomaly.Analyze("auth", body, statusCode, nil).Type == core.AnomalyExpected {
				res.Evidence += " — authenticated content detected (no login required)"
			}
		}
		return res, nil
	}

	// 301/302 → might redirect to login.
	if statusCode == 301 || statusCode == 302 {
		res.Confirmed = true
		res.Evidence = fmt.Sprintf("HTTP %d redirect — admin panel exists at %s", statusCode, h.Endpoint)
		return res, nil
	}

	res.Anomaly = AnomalyNeutral
	return res, nil
}

// looksLikeLoginForm returns true if body contains password input field markers.
func looksLikeLoginForm(body string) bool {
	lb := strings.ToLower(body)
	return strings.Contains(lb, `type="password"`) ||
		strings.Contains(lb, `type='password'`) ||
		strings.Contains(lb, "input-password") ||
		strings.Contains(lb, "name=\"pwd\"") ||
		strings.Contains(lb, "name='pwd'")
}

// tryDefaultCreds attempts default username/password pairs against a login form.
// Returns the working credential pair and true on success.
func tryDefaultCreds(sess *core.Session, loginURL, pageBody string) ([2]string, bool) {
	actionURL := extractFormAction(pageBody, loginURL)
	if actionURL == "" {
		actionURL = loginURL
	}

	sp := sess.ActiveStealthProfile
	client := &http.Client{Timeout: 8 * time.Second}

	for _, cred := range defaultCredentials {
		if sp != nil {
			sp.Sleep()
		}

		formData := fmt.Sprintf("username=%s&password=%s&user=%s&pass=%s&login=Login",
			cred[0], cred[1], cred[0], cred[1])

		req, err := http.NewRequest("POST", actionURL, strings.NewReader(formData))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sp != nil {
			req.Header.Set("User-Agent", sp.UserAgentForRequest())
		}

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		// Successful login typically results in a redirect to a dashboard
		// OR a 200 response without the login form.
		if resp.StatusCode == 302 || resp.StatusCode == 301 {
			loc := resp.Header.Get("Location")
			if loc != "" && !strings.Contains(strings.ToLower(loc), "login") {
				return cred, true
			}
		}
	}
	return [2]string{}, false
}

// extractFormAction parses the action attribute of the first <form> in body.
func extractFormAction(body, fallback string) string {
	lb := strings.ToLower(body)
	idx := strings.Index(lb, "<form")
	if idx < 0 {
		return fallback
	}
	end := strings.Index(lb[idx:], ">")
	if end < 0 {
		return fallback
	}
	tag := lb[idx : idx+end]
	aIdx := strings.Index(tag, "action=")
	if aIdx < 0 {
		return fallback
	}
	rest := tag[aIdx+7:]
	quote := rest[0]
	if quote != '"' && quote != '\'' {
		return fallback
	}
	closeQ := strings.IndexByte(rest[1:], quote)
	if closeQ < 0 {
		return fallback
	}
	return rest[1 : closeQ+1]
}

// nextStepsAuth generates next-step suggestions for a confirmed admin finding.
func nextStepsAuth(endpoint string) []string {
	return []string{
		fmt.Sprintf("Try manual enumeration of endpoints behind %s", endpoint),
		fmt.Sprintf("ffuf -u '%s/FUZZ' -w /usr/share/wordlists/dirb/common.txt", endpoint),
		"Check for authentication bypass via SQLi in login form",
		"Try password spray with rockyou.txt",
	}
}
