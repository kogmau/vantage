package recon

import (
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

// runFingerprint runs whatweb and nmap against the session target.
func runFingerprint(sess *core.Session, verbose, dryRun bool) error {
	result := &core.FingerprintResult{
		ScannedAt: time.Now(),
	}

	// Pick user-agent from active stealth profile.
	ua := ""
	if sess.ActiveStealthProfile != nil {
		ua = sess.ActiveStealthProfile.UserAgentForRequest()
	}

	// --- whatweb ---
	whatwebOut, err := runWhatweb(sess.Target, dryRun, ua)
	if err != nil {
		slog.Warn("whatweb failed", "err", err)
	} else {
		result.RawWhatweb = whatwebOut
		result.Technologies = parseWhatweb(whatwebOut)
		if verbose {
			fmt.Printf("    [whatweb] %d technologies detected\n", len(result.Technologies))
		}
	}

	// --- nmap ---
	nmapOut, err := runNmap(sess.TargetHost, dryRun)
	if err != nil {
		slog.Warn("nmap failed", "err", err)
	} else {
		result.RawNmap = nmapOut
		result.OpenPorts = parseNmap(nmapOut)
		if verbose {
			fmt.Printf("    [nmap] %d open ports detected\n", len(result.OpenPorts))
		}
	}

	// Print summary
	for _, t := range result.Technologies {
		ver := t.Version
		if ver != "" {
			ver = " " + ver
		}
		fmt.Printf("    [tech] %s%s\n", t.Name, ver)
	}
	for _, p := range result.OpenPorts {
		fmt.Printf("    [port] %d/%s  %s %s\n", p.Port, p.Proto, p.Service, p.Version)
	}

	sess.Fingerprint = result
	return sess.SaveJSON("fingerprint.json", result)
}

func runWhatweb(target string, dryRun bool, ua string) (string, error) {
	if dryRun {
		return "[dry-run] whatweb skipped", nil
	}
	if _, err := exec.LookPath("whatweb"); err != nil {
		return "", fmt.Errorf("whatweb not found in PATH")
	}
	args := []string{"--color=never", "--log-brief=/dev/stdout"}
	if ua != "" {
		args = append(args, "--user-agent="+ua)
	}
	args = append(args, target)
	out, err := exec.Command("whatweb", args...).CombinedOutput()
	return string(out), err
}

func runNmap(host string, dryRun bool) (string, error) {
	if dryRun {
		return "[dry-run] nmap skipped", nil
	}
	if _, err := exec.LookPath("nmap"); err != nil {
		return "", fmt.Errorf("nmap not found in PATH")
	}
	// -sV: version detection, -T4: aggressive timing, top 1000 ports
	out, err := exec.Command("nmap", "-sV", "-T4", "--open", host).CombinedOutput()
	return string(out), err
}

// parseWhatweb extracts technology entries from whatweb brief output.
// Example line: http://target.com [200 OK] Apache[2.4.51], PHP[7.4.26], WordPress[5.8.1]
func parseWhatweb(raw string) []core.Technology {
	var techs []core.Technology
	// Match Name[Version] or just Name
	re := regexp.MustCompile(`([A-Za-z][A-Za-z0-9\-_.]+)\[([^\]]+)\]`)
	seen := map[string]bool{}

	for _, match := range re.FindAllStringSubmatch(raw, -1) {
		name := match[1]
		version := match[2]

		// Skip HTTP status codes and common noise
		if isNoise(name) {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		techs = append(techs, core.Technology{Name: name, Version: version})
	}
	return techs
}

var noiseNames = map[string]bool{
	"200": true, "301": true, "302": true, "404": true,
	"OK": true, "Redirect": true, "Found": true,
}

func isNoise(s string) bool {
	if noiseNames[s] {
		return true
	}
	// Pure numbers → HTTP status codes
	if _, err := strconv.Atoi(s); err == nil {
		return true
	}
	return false
}

// parseNmap extracts open ports from nmap output.
// Matches lines like: 80/tcp   open  http    Apache httpd 2.4.51
var nmapPortRe = regexp.MustCompile(`^(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)$`)

func parseNmap(raw string) []core.Port {
	var ports []core.Port
	for _, line := range strings.Split(raw, "\n") {
		m := nmapPortRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		portNum, _ := strconv.Atoi(m[1])
		ports = append(ports, core.Port{
			Port:    portNum,
			Proto:   m[2],
			Service: m[3],
			Version: strings.TrimSpace(m[4]),
		})
	}
	return ports
}
