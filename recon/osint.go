package recon

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// runOSINT runs subfinder and waybackurls to discover subdomains and historical URLs.
func runOSINT(sess *core.Session, verbose, dryRun bool) error {
	result := &core.OSINTResult{
		ScannedAt: time.Now(),
	}

	// subfinder
	subs, err := runSubfinder(sess.TargetHost, dryRun)
	if err != nil {
		slog.Warn("subfinder failed", "err", err)
	} else {
		result.Subdomains = subs
		if verbose {
			fmt.Printf("    [subfinder] %d subdomains found\n", len(subs))
		}
		for _, s := range subs {
			fmt.Printf("    [subdomain] %s\n", s)
		}
	}

	// waybackurls
	wayback, err := runWaybackurls(sess.TargetHost, dryRun)
	if err != nil {
		slog.Warn("waybackurls failed", "err", err)
	} else {
		result.WaybackURLs = wayback
		if verbose {
			fmt.Printf("    [wayback] %d historical URLs found\n", len(wayback))
		}
		// Print notable ones (with query params or interesting paths)
		for _, u := range wayback {
			if isInteresting(u) {
				fmt.Printf("    [wayback] %s\n", u)
			}
		}
	}

	// Add wayback URLs as endpoints to the session
	for _, u := range result.WaybackURLs {
		sess.Endpoints = append(sess.Endpoints, core.Endpoint{
			URL:    u,
			Method: "GET",
			Source: "wayback",
		})
	}

	sess.OSINTData = result
	return sess.SaveJSON("osint.json", result)
}

func runSubfinder(host string, dryRun bool) ([]string, error) {
	if dryRun {
		return []string{"[dry-run]"}, nil
	}
	if _, err := exec.LookPath("subfinder"); err != nil {
		return nil, fmt.Errorf("subfinder not found in PATH")
	}
	// Strip port if present
	domain := host
	if idx := strings.Index(host, ":"); idx != -1 {
		domain = host[:idx]
	}
	out, err := exec.Command("subfinder", "-d", domain, "-silent").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("subfinder: %w — %s", err, string(out))
	}
	return parseLines(string(out)), nil
}

func runWaybackurls(host string, dryRun bool) ([]string, error) {
	if dryRun {
		return []string{"[dry-run]"}, nil
	}
	if _, err := exec.LookPath("waybackurls"); err != nil {
		slog.Debug("waybackurls not found, skipping")
		return nil, fmt.Errorf("waybackurls not found in PATH")
	}
	domain := host
	if idx := strings.Index(host, ":"); idx != -1 {
		domain = host[:idx]
	}
	out, err := exec.Command("waybackurls", domain).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("waybackurls: %w", err)
	}
	return parseLines(string(out)), nil
}

func parseLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// isInteresting returns true for URLs that merit attention during OSINT.
func isInteresting(u string) bool {
	interesting := []string{"?", "admin", "login", "upload", "api", "backup", "config", ".php", ".asp", ".jsp"}
	lower := strings.ToLower(u)
	for _, kw := range interesting {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
