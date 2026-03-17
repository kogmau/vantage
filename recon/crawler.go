package recon

import (
	"fmt"
	"log/slog"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// runCrawler discovers endpoints by fetching the target and extracting links/forms/params.
func runCrawler(sess *core.Session, verbose, dryRun bool) error {
	if dryRun {
		fmt.Println("    [crawler] dry-run — skipped")
		return nil
	}

	// Log which profile is active.
	if sess.ActiveStealthProfile != nil && verbose {
		fmt.Printf("    [crawler] using profile %s\n", sess.ActiveStealthProfile.Name)
	}

	raw, err := curlFetch(sess.Target, sess.ActiveStealthProfile)
	if err != nil {
		return fmt.Errorf("curl fetch: %w", err)
	}

	endpoints := extractEndpoints(raw, sess.Target)

	// Deduplicate
	seen := map[string]bool{}
	var unique []core.Endpoint
	for _, ep := range endpoints {
		if !seen[ep.URL] {
			seen[ep.URL] = true
			unique = append(unique, ep)
		}
	}

	if verbose {
		fmt.Printf("    [crawler] %d unique endpoints found\n", len(unique))
	}
	for _, ep := range unique {
		params := ""
		if len(ep.Params) > 0 {
			params = " ?" + strings.Join(ep.Params, "&")
		}
		fmt.Printf("    [endpoint] %s %s%s\n", ep.Method, ep.URL, params)
	}

	sess.Endpoints = append(sess.Endpoints, unique...)
	return sess.SaveJSON("endpoints.json", unique)
}

func curlFetch(target string, sp *core.StealthProfile) (string, error) {
	if _, err := exec.LookPath("curl"); err != nil {
		return "", fmt.Errorf("curl not found in PATH")
	}

	baseArgs := []string{"-sL", "--max-time", "15"}

	var profileArgs []string
	finalURL := target
	if sp != nil {
		pa, fu := sp.CurlArgs(target)
		profileArgs = pa
		finalURL = fu
	} else {
		profileArgs = []string{"-A", "Mozilla/5.0 (compatible; VANTAGE/0.2)"}
	}

	args := append(baseArgs, profileArgs...)
	args = append(args, finalURL)

	out, err := exec.Command("curl", args...).CombinedOutput()
	if err != nil {
		slog.Debug("curl returned error", "err", err)
	}
	return string(out), nil
}

// Regexes for HTML parsing
var (
	hrefRe   = regexp.MustCompile(`(?i)href=["']([^"'#][^"']*)["']`)
	actionRe = regexp.MustCompile(`(?i)<form[^>]+action=["']([^"']*)["']`)
	methodRe = regexp.MustCompile(`(?i)<form[^>]+method=["'](\w+)["']`)
	inputRe  = regexp.MustCompile(`(?i)<input[^>]+name=["']([^"']*)["']`)
	paramRe  = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_]*)=`)
)

func extractEndpoints(html, baseURL string) []core.Endpoint {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}

	var endpoints []core.Endpoint

	// Extract hrefs
	for _, m := range hrefRe.FindAllStringSubmatch(html, -1) {
		href := m[1]
		abs := resolveURL(base, href)
		if abs == "" || !sameHost(base, abs) {
			continue
		}

		ep := core.Endpoint{
			URL:    abs,
			Method: "GET",
			Source: "crawler",
		}
		// Extract query params from URL
		if u, err := url.Parse(abs); err == nil {
			for k := range u.Query() {
				ep.Params = append(ep.Params, k)
			}
		}
		endpoints = append(endpoints, ep)
	}

	// Extract forms
	actions := actionRe.FindAllStringSubmatch(html, -1)
	methods := methodRe.FindAllStringSubmatch(html, -1)
	inputs := inputRe.FindAllStringSubmatch(html, -1)

	var formInputs []string
	for _, inp := range inputs {
		formInputs = append(formInputs, inp[1])
	}

	for i, a := range actions {
		method := "POST"
		if i < len(methods) {
			method = strings.ToUpper(methods[i][1])
		}
		abs := resolveURL(base, a[1])
		if abs == "" {
			abs = baseURL
		}
		endpoints = append(endpoints, core.Endpoint{
			URL:        abs,
			Method:     method,
			FormInputs: formInputs,
			Source:     "crawler",
		})
	}

	// Also check for URLs with query params in page source
	for _, m := range paramRe.FindAllStringSubmatch(html, -1) {
		_ = m // params already captured via href parsing
	}

	return endpoints
}

func resolveURL(base *url.URL, ref string) string {
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(r)
	return abs.String()
}

func sameHost(base *url.URL, absURL string) bool {
	u, err := url.Parse(absURL)
	if err != nil {
		return false
	}
	return u.Host == base.Host
}

// timestamp is used internally
var _ = time.Now
