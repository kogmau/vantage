package probes

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/user/vantage/core"
)

// WordPressProbe detects WordPress-specific attack surfaces:
// - /wp-login.php exposure + default credential spray
// - /wp-json/wp/v2/users (user enumeration)
// - Common vulnerable plugin paths
// - xmlrpc.php enabled
type WordPressProbe struct{}

func (p *WordPressProbe) Name() string { return "wordpress_surface" }

// wpAdminPaths are probed to confirm it is WordPress and find attack surfaces.
var wpAdminPaths = []string{
	"/wp-login.php",
	"/wp-admin/",
	"/wp-json/wp/v2/users",
	"/xmlrpc.php",
	"/?author=1",
}

// wpVulnPluginPaths are paths for commonly exploited plugins.
var wpVulnPluginPaths = []string{
	"/wp-content/plugins/contact-form-7/",
	"/wp-content/plugins/woocommerce/",
	"/wp-content/plugins/elementor/",
	"/wp-content/plugins/wp-file-manager/",
	"/wp-content/plugins/revslider/",
}

// wpDefaultCreds to try on wp-login.php.
var wpDefaultCreds = [][2]string{
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "123456"},
	{"administrator", "administrator"},
	{"admin", ""},
}

func (p *WordPressProbe) Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error) {
	res := Result{ProbeType: p.Name(), Target: h.Endpoint}

	base, err := wpBaseURL(h.Endpoint)
	if err != nil {
		return res, fmt.Errorf("parse endpoint: %w", err)
	}

	// Step 1: confirm WordPress presence + find exposed surfaces.
	for _, path := range wpAdminPaths {
		testURL := base + path
		body, status, _ := ex.Fetch(testURL)

		if status == 403 || status == 429 {
			res.Anomaly = core.AnomalyWAFBlock
			continue
		}
		if status != 200 {
			continue
		}

		// wp-json user enumeration.
		if path == "/wp-json/wp/v2/users" && strings.Contains(body, `"slug"`) {
			res.Confirmed = true
			res.Anomaly = core.AnomalyExpected
			res.Evidence = fmt.Sprintf("WP user enumeration via REST API at %s — users leaked", testURL)
			res.RawOutput = truncate(body, 400)
			return res, nil
		}

		// xmlrpc.php enabled.
		if path == "/xmlrpc.php" && strings.Contains(body, "XML-RPC server") {
			res.Confirmed = true
			res.Anomaly = core.AnomalyExpected
			res.Evidence = fmt.Sprintf("xmlrpc.php enabled at %s — brute-force amplification possible", testURL)
			return res, nil
		}

		// wp-login.php — try default creds.
		if path == "/wp-login.php" {
			if ok, cred := wpSprayCreds(base, ex); ok {
				res.Confirmed = true
				res.Anomaly = core.AnomalyExpected
				res.Evidence = fmt.Sprintf("wp-login.php: default credentials accepted: %s / %s", cred[0], cred[1])
				return res, nil
			}
			// Still interesting even without creds — mark as partial surface.
			res.Evidence = fmt.Sprintf("wp-login.php accessible at %s", testURL)
		}
	}

	// Step 2: check for exposed vulnerable plugins.
	for _, path := range wpVulnPluginPaths {
		testURL := base + path
		_, status, _ := ex.Fetch(testURL)
		if status == 200 {
			plugin := pluginName(path)
			res.Confirmed = true
			res.Anomaly = core.AnomalyExpected
			res.Evidence = fmt.Sprintf("vulnerable plugin path accessible: %s at %s", plugin, testURL)
			return res, nil
		}
	}

	// If we found wp-login but no creds — still a confirmed surface.
	if res.Evidence != "" {
		res.Confirmed = true
		res.Anomaly = core.AnomalyExpected
		return res, nil
	}

	if res.Anomaly == "" {
		res.Anomaly = AnomalyNeutral
	}
	return res, nil
}

// wpSprayCreds tries default WordPress credentials via POST to wp-login.php.
// Returns (true, cred) if login succeeds (redirect to /wp-admin/).
func wpSprayCreds(base string, ex *ProbeExecutor) (bool, [2]string) {
	loginURL := base + "/wp-login.php"
	for _, cred := range wpDefaultCreds {
		args := []string{
			"-s", "--max-time", "15", "-c", "/dev/null",
			"-d", fmt.Sprintf("log=%s&pwd=%s&wp-submit=Log+In&redirect_to=%%2Fwp-admin%%2F&testcookie=1",
				url.QueryEscape(cred[0]), url.QueryEscape(cred[1])),
			"-w", "\n---VANTAGE_STATUS:%{http_code}",
			loginURL,
		}
		out, _ := ex.Run("curl", args)
		body, status := splitSentinel(out)
		_ = body
		// Successful login redirects to /wp-admin/ (HTTP 302 with Location header).
		// We also check for the dashboard indicator in the body.
		if status == 302 || (status == 200 && strings.Contains(body, "wp-admin")) {
			return true, cred
		}
	}
	return false, [2]string{}
}

func wpBaseURL(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

func pluginName(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 {
		return parts[2]
	}
	return path
}

func nextStepsWordPress(endpoint string) []string {
	return []string{
		fmt.Sprintf("wpscan --url '%s' --enumerate u,vp --api-token $WPSCAN_TOKEN", endpoint),
		fmt.Sprintf("# Brute xmlrpc: wpscan --url '%s' --password-attack xmlrpc -U admin -P rockyou.txt", endpoint),
		fmt.Sprintf("# REST API: curl '%s/wp-json/wp/v2/users?per_page=100'", endpoint),
	}
}
