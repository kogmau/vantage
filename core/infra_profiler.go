package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/user/vantage/data"
)

// InfraProfile is the result of InfrastructureProfiler.Run().
// It is persisted as infra_profile.json and stored on Session.
type InfraProfile struct {
	Category         int      `json:"category"`
	WAFVendor        string   `json:"waf_vendor,omitempty"`
	WAFTampers       string   `json:"waf_tampers,omitempty"`
	StealthProfile   string   `json:"stealth_profile"`
	OriginIP         string   `json:"origin_ip,omitempty"`
	OriginIPVerified bool     `json:"origin_ip_verified"`
	OriginIPSource   string   `json:"origin_ip_source,omitempty"`
	TargetHost       string   `json:"target_host"`
	DetectionSignals []string `json:"detection_signals"`
}

// wafSignature is the Go representation of one entry in waf_signatures.json.
type wafSignature struct {
	ResponseHeaders     []string `json:"response_headers"`
	ServerValues        []string `json:"server_values"`
	ViaPatterns         []string `json:"via_patterns"`
	CookiePatterns      []string `json:"cookie_patterns"`
	BodyPatterns        []string `json:"body_patterns"`
	JSChallengePatterns []string `json:"js_challenge_patterns"`
}

// InfrastructureProfiler runs 4 passive/low-noise steps to detect CDN/WAF
// and optionally discover the real origin IP before any active probing.
type InfrastructureProfiler struct {
	sess    *Session
	verbose bool
	dryRun  bool

	cdnRanges  map[string][]*net.IPNet
	wafSigs    map[string]wafSignature
	tampers    map[string]string
	subdomains []string
	userAgents []string

	// candidates collected during step 1
	mxHosts      []string
	spfIPs       []string
	rootDomain   string

	client *http.Client
}

// NewInfrastructureProfiler constructs a profiler from embedded data assets.
func NewInfrastructureProfiler(sess *Session, verbose, dryRun bool) (*InfrastructureProfiler, error) {
	p := &InfrastructureProfiler{
		sess:    sess,
		verbose: verbose,
		dryRun:  dryRun,
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Follow up to 3 redirects.
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		rootDomain: extractRootDomain(sess.TargetHost),
	}

	if err := p.loadCDNRanges(); err != nil {
		return nil, fmt.Errorf("load cdn_ranges: %w", err)
	}
	if err := p.loadWAFSignatures(); err != nil {
		return nil, fmt.Errorf("load waf_signatures: %w", err)
	}
	if err := p.loadTampers(); err != nil {
		return nil, fmt.Errorf("load waf_tamper_map: %w", err)
	}
	p.loadSubdomains()
	p.loadUserAgents()
	return p, nil
}

// Run executes all 4 profiling steps and returns the InfraProfile.
// It sets sess.InfraProfile and sess.StealthProfile as a side effect.
func (p *InfrastructureProfiler) Run() (*InfraProfile, error) {
	profile := &InfraProfile{
		TargetHost:       p.sess.TargetHost,
		DetectionSignals: []string{},
	}

	fmt.Println("  [*] Phase 1a: Infrastructure profiling")

	if p.dryRun {
		fmt.Println("    [dry-run] infrastructure profiling skipped")
		profile.StealthProfile = ProfileNone
		p.finalizeProfile(profile)
		return profile, nil
	}

	// Step 1 — DNS passive (zero requests to target)
	p.step1DNS(profile)

	// Step 2 — HTTP fingerprint (exactly 1 request)
	p.step2HTTP(profile)

	// Step 3 — Origin IP discovery (only if CDN detected)
	if profile.Category >= 2 {
		p.step3OriginIP(profile)
	}

	// Step 4 — Assign StealthProfile name
	p.step4SelectProfile(profile)

	p.finalizeProfile(profile)
	return profile, nil
}

// --- Step 1: DNS passive ---

func (p *InfrastructureProfiler) step1DNS(profile *InfraProfile) {
	host := p.sess.TargetHost

	// Resolve A records.
	addrs, err := net.LookupHost(host)
	if err == nil {
		for _, addr := range addrs {
			ip := net.ParseIP(addr)
			if ip == nil || ip.To4() == nil {
				continue // skip IPv6 for now
			}
			vendor, ok := p.checkCDNCIDR(ip)
			if ok {
				sig := fmt.Sprintf("IP %s in %s CIDR range", addr, vendor)
				profile.DetectionSignals = append(profile.DetectionSignals, sig)
				fmt.Printf("    [dns]  IP %s → %s CIDR range\n", addr, vendor)
				if profile.WAFVendor == "" {
					profile.WAFVendor = vendor
				}
				if vendor == "cloudflare" {
					profile.Category = 2
				} else if profile.Category < 3 {
					profile.Category = 3
				}
			}
		}
	}

	// Collect MX records as origin IP candidates.
	mxs, err := net.LookupMX(host)
	if err == nil {
		for _, mx := range mxs {
			h := strings.TrimSuffix(mx.Host, ".")
			p.mxHosts = append(p.mxHosts, h)
			if p.verbose {
				fmt.Printf("    [dns]  MX: %s\n", h)
			}
		}
	}

	// Parse SPF record for ip4: candidates.
	txts, err := net.LookupTXT(host)
	if err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(txt, "v=spf1") {
				p.parseSPF(txt, profile)
			}
		}
	}
}

var spfIP4Re = regexp.MustCompile(`ip4:(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)`)

func (p *InfrastructureProfiler) parseSPF(spf string, profile *InfraProfile) {
	for _, m := range spfIP4Re.FindAllStringSubmatch(spf, -1) {
		candidate := m[1]
		// Strip CIDR notation if present — we want the base IP.
		ip := candidate
		if idx := strings.Index(candidate, "/"); idx >= 0 {
			ip = candidate[:idx]
		}
		if !p.isInAnyCDN(net.ParseIP(ip)) {
			p.spfIPs = append(p.spfIPs, ip)
			fmt.Printf("    [spf]  ip4:%s → origin IP candidate\n", candidate)
		}
	}
}

// --- Step 2: HTTP fingerprint (1 request) ---

func (p *InfrastructureProfiler) step2HTTP(profile *InfraProfile) {
	target := p.sess.Target
	if !strings.HasPrefix(target, "http") {
		target = "http://" + p.sess.TargetHost + "/"
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; VANTAGE/0.2)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	resp, err := p.client.Do(req)
	if err != nil {
		if p.verbose {
			fmt.Printf("    [http] request failed: %v\n", err)
		}
		return
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	body := strings.ToLower(string(bodyBytes))

	serverHdr := strings.ToLower(resp.Header.Get("Server"))
	viaHdr := strings.ToLower(resp.Header.Get("Via"))

	for vendor, sig := range p.wafSigs {
		detected := false

		// Check response headers.
		for _, hdr := range sig.ResponseHeaders {
			if resp.Header.Get(hdr) != "" {
				profile.DetectionSignals = append(profile.DetectionSignals,
					fmt.Sprintf("%s header: %s", vendor, hdr))
				detected = true
			}
		}
		// Check Server header.
		for _, sv := range sig.ServerValues {
			if strings.Contains(serverHdr, sv) {
				profile.DetectionSignals = append(profile.DetectionSignals,
					fmt.Sprintf("Server: %s", serverHdr))
				detected = true
			}
		}
		// Check Via header.
		for _, vp := range sig.ViaPatterns {
			if strings.Contains(viaHdr, vp) {
				profile.DetectionSignals = append(profile.DetectionSignals,
					fmt.Sprintf("Via: %s", resp.Header.Get("Via")))
				detected = true
			}
		}

		if !detected {
			continue
		}

		fmt.Printf("    [http] %s detected → vendor: %s\n",
			strings.Join(profile.DetectionSignals[len(profile.DetectionSignals)-1:], ", "), vendor)

		// WAF vendor takes precedence over DNS-only detection.
		if profile.WAFVendor == "" || profile.WAFVendor != "cloudflare" {
			profile.WAFVendor = vendor
		}
		if vendor == "cloudflare" && profile.Category < 2 {
			profile.Category = 2
		} else if vendor != "cloudflare" && profile.Category < 3 {
			profile.Category = 3
		}

		// Check for JS challenge (→ AGGRESSIVE).
		for _, jp := range sig.JSChallengePatterns {
			if strings.Contains(body, jp) {
				profile.Category = 4
				profile.DetectionSignals = append(profile.DetectionSignals,
					fmt.Sprintf("JS challenge pattern: %s", jp))
				fmt.Printf("    [http] JS challenge detected (%s) → AGGRESSIVE\n", jp)
				break
			}
		}
	}

	// If WAF vendor set but category still 0/1, bump to generic.
	if profile.WAFVendor != "" && profile.Category == 0 {
		profile.Category = 1
	}
}

// --- Step 3: Origin IP discovery ---

func (p *InfrastructureProfiler) step3OriginIP(profile *InfraProfile) {
	if profile.OriginIPVerified {
		return
	}

	// 3a. Common non-CDN subdomains.
	for _, sub := range p.subdomains {
		fqdn := sub + "." + p.rootDomain
		addrs, err := net.LookupHost(fqdn)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := net.ParseIP(addr)
			if ip == nil || p.isInAnyCDN(ip) {
				continue
			}
			if p.verifyOriginIP(addr, profile, "subdomain:"+sub) {
				return
			}
		}
	}

	// 3b. MX hosts resolved to IPs.
	for _, mx := range p.mxHosts {
		addrs, err := net.LookupHost(mx)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := net.ParseIP(addr)
			if ip == nil || p.isInAnyCDN(ip) {
				continue
			}
			if p.verifyOriginIP(addr, profile, "mx") {
				return
			}
		}
	}

	// 3c. SPF ip4: records.
	for _, ip := range p.spfIPs {
		if p.verifyOriginIP(ip, profile, "spf") {
			return
		}
	}

	// 3d. Certificate Transparency (crt.sh).
	p.tryCRTSH(profile)
	if profile.OriginIPVerified {
		return
	}

	// 3e. DNS history (HackerTarget).
	p.tryHackerTarget(profile)
}

func (p *InfrastructureProfiler) tryCRTSH(profile *InfraProfile) {
	url := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", p.rootDomain)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; VANTAGE/0.2)")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&entries); err != nil {
		return
	}

	seen := map[string]bool{}
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(name)
			if seen[name] || strings.Contains(name, "*") {
				continue
			}
			seen[name] = true
			addrs, err := net.LookupHost(name)
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ip := net.ParseIP(addr)
				if ip == nil || p.isInAnyCDN(ip) {
					continue
				}
				if p.verifyOriginIP(addr, profile, "crt") {
					return
				}
			}
		}
	}
}

func (p *InfrastructureProfiler) tryHackerTarget(profile *InfraProfile) {
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", p.rootDomain)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; VANTAGE/0.2)")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	for _, line := range strings.Split(string(bodyBytes), "\n") {
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			continue
		}
		addr := strings.TrimSpace(parts[1])
		ip := net.ParseIP(addr)
		if ip == nil || p.isInAnyCDN(ip) {
			continue
		}
		if p.verifyOriginIP(addr, profile, "hackertarget") {
			return
		}
	}
}

// verifyOriginIP fetches the candidate IP with the target's Host header and
// computes body similarity against a baseline fetch. Returns true if confirmed.
func (p *InfrastructureProfiler) verifyOriginIP(candidateIP string, profile *InfraProfile, source string) bool {
	baselineBody, err := p.fetchBodyViaHost(p.sess.Target, "")
	if err != nil || baselineBody == "" {
		return false
	}

	// Fetch via IP with Host header.
	ipURL := "http://" + candidateIP + "/"
	candidateBody, err := p.fetchBodyViaHost(ipURL, p.sess.TargetHost)
	if err != nil || candidateBody == "" {
		return false
	}

	sim := bodySimilarity(baselineBody, candidateBody)
	if p.verbose {
		fmt.Printf("    [verify] IP %s similarity %.2f (source: %s)\n", candidateIP, sim, source)
	}

	if sim >= 0.85 {
		profile.OriginIP = candidateIP
		profile.OriginIPVerified = true
		profile.OriginIPSource = source
		profile.DetectionSignals = append(profile.DetectionSignals,
			fmt.Sprintf("origin IP confirmed: %s (sim=%.2f, src=%s)", candidateIP, sim, source))
		fmt.Printf("    [verify] similarity %.2f → origin IP confirmed: %s\n", sim, candidateIP)
		return true
	}
	return false
}

func (p *InfrastructureProfiler) fetchBodyViaHost(targetURL, hostOverride string) (string, error) {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; VANTAGE/0.2)")
	if hostOverride != "" {
		req.Host = hostOverride
	}
	client := &http.Client{Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	return string(b), nil
}

// --- Step 4: Select profile ---

func (p *InfrastructureProfiler) step4SelectProfile(profile *InfraProfile) {
	if tampers, ok := p.tampers[profile.WAFVendor]; ok {
		profile.WAFTampers = tampers
	} else if profile.Category == 1 {
		profile.WAFTampers = p.tampers["waf_generic"]
	}
}

// finalizeProfile sets profile.StealthProfile, wires sess fields, and persists.
func (p *InfrastructureProfiler) finalizeProfile(profile *InfraProfile) {
	sp := NewStealthProfile(profile)
	if sp.Name == ProfileAggressive && len(p.userAgents) > 0 {
		sp.SetRotatingUAs(p.userAgents)
	}
	profile.StealthProfile = sp.Name

	p.sess.InfraProfile = profile
	p.sess.ActiveStealthProfile = sp

	fmt.Printf("    [profile] %s", sp.Name)
	if profile.OriginIPVerified {
		fmt.Printf(" → all requests via %s", profile.OriginIP)
	}
	fmt.Println()

	_ = p.sess.SaveJSON("infra_profile.json", profile)
}

// --- CIDR / vendor helpers ---

func (p *InfrastructureProfiler) checkCDNCIDR(ip net.IP) (string, bool) {
	for vendor, nets := range p.cdnRanges {
		for _, cidr := range nets {
			if cidr.Contains(ip) {
				return vendor, true
			}
		}
	}
	return "", false
}

func (p *InfrastructureProfiler) isInAnyCDN(ip net.IP) bool {
	if ip == nil {
		return false
	}
	_, ok := p.checkCDNCIDR(ip)
	return ok
}

// --- data loaders ---

func (p *InfrastructureProfiler) loadCDNRanges() error {
	var raw map[string][]string
	if err := json.Unmarshal(data.CDNRanges, &raw); err != nil {
		return err
	}
	p.cdnRanges = make(map[string][]*net.IPNet)
	for vendor, cidrs := range raw {
		for _, cidr := range cidrs {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			p.cdnRanges[vendor] = append(p.cdnRanges[vendor], ipnet)
		}
	}
	return nil
}

func (p *InfrastructureProfiler) loadWAFSignatures() error {
	return json.Unmarshal(data.WAFSignatures, &p.wafSigs)
}

func (p *InfrastructureProfiler) loadTampers() error {
	return json.Unmarshal(data.WAFTamperMap, &p.tampers)
}

func (p *InfrastructureProfiler) loadSubdomains() {
	for _, line := range strings.Split(string(data.CommonSubdomains), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			p.subdomains = append(p.subdomains, line)
		}
	}
}

func (p *InfrastructureProfiler) loadUserAgents() {
	for _, line := range strings.Split(string(data.StealthUserAgents), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			p.userAgents = append(p.userAgents, line)
		}
	}
}

// --- Similarity helpers ---

var htmlTagRe = regexp.MustCompile(`<[^>]+>`)
var nonAlphaRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)

func bodySimilarity(a, b string) float64 {
	tokA := tokenize(a)
	tokB := tokenize(b)

	setA := make(map[string]bool, len(tokA))
	for _, t := range tokA {
		setA[t] = true
	}
	setB := make(map[string]bool, len(tokB))
	for _, t := range tokB {
		setB[t] = true
	}

	var intersection int
	for t := range setB {
		if setA[t] {
			intersection++
		}
	}
	union := len(setA) + len(setB) - intersection
	if union == 0 {
		return 0
	}
	return float64(intersection) / float64(union)
}

func tokenize(s string) []string {
	s = htmlTagRe.ReplaceAllString(s, " ")
	s = strings.ToLower(s)
	parts := nonAlphaRe.Split(s, -1)
	var out []string
	for _, p := range parts {
		if len(p) > 2 {
			out = append(out, p)
		}
	}
	return out
}

// extractRootDomain returns the registrable domain (e.g. "bancocn.com" from "www.bancocn.com").
func extractRootDomain(host string) string {
	// Strip port.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return host
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
