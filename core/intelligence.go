package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
)

// ─── Event types ──────────────────────────────────────────────────────────────

const (
	EventSQLErrorDetected       = "sql_error_detected"
	EventAdminPanelFound        = "admin_panel_found"
	EventTechVersionExposed     = "tech_version_exposed"
	EventUploadFormDetected     = "upload_form_detected"
	EventAuthFormDetected       = "auth_form_detected"
	EventAPIEndpointFound       = "api_endpoint_found"
	EventWordPressDetected      = "wordpress_detected"
	EventHeaderMisconfiguration = "header_misconfiguration"
	EventWAFEscalation          = "waf_escalation"
	EventLFISurface             = "lfi_surface"
	EventXSSSurface             = "xss_surface"
)

// Event carries signal data from any recon/probe module.
// RiskScore is a signed delta applied on top of the base FVO:
//   +1.5 for ZAP-confirmed findings, -3.0 for low-confidence structural guesses.
type Event struct {
	Type      string
	Endpoint  string
	Evidence  string
	Source    string  // "zap" | "crawler" | "crawler_structural" | "fingerprint" | "osint"
	RiskScore float64 // signed FVO delta applied after base
}

// eventRule maps an event type → hypothesis type + base FVO.
type eventRule struct {
	HypothesisType string
	BaseFVO        float64
}

var eventRules = map[string]eventRule{
	EventSQLErrorDetected:       {"sqli_surface", 7.5},
	EventAdminPanelFound:        {"exposed_admin", 6.0},
	EventTechVersionExposed:     {"cve_lookup_trigger", 5.0},
	EventUploadFormDetected:     {"upload_surface", 7.0},
	EventAuthFormDetected:       {"auth_bypass_surface", 5.0},
	EventAPIEndpointFound:       {"api_surface", 5.0},
	EventWordPressDetected:      {"wordpress_surface", 6.0},
	EventHeaderMisconfiguration: {"header_misconfiguration", 2.0},
	EventLFISurface:             {"lfi_surface", 6.5},
	EventXSSSurface:             {"xss_surface", 5.5},
}

// ─── ZAPAlert ─────────────────────────────────────────────────────────────────

// ZAPAlert is the subset of a ZAP JSON alert object consumed by the bus.
// Defined here (in core) so recon/zap.go can return []core.ZAPAlert without a cycle.
type ZAPAlert struct {
	PluginID string `json:"pluginId"`
	Alert    string `json:"alert"`
	RiskCode int    `json:"riskCode"`
	RiskDesc string `json:"riskdesc"`
	URL      string `json:"url"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Evidence string `json:"evidence"`
}

// ─── IntelligenceBus ──────────────────────────────────────────────────────────

// IntelligenceBus converts raw recon signals into FVO-ranked Hypotheses.
type IntelligenceBus struct {
	sess *Session
}

// NewIntelligenceBus returns a bus bound to the session.
func NewIntelligenceBus(sess *Session) *IntelligenceBus {
	return &IntelligenceBus{sess: sess}
}

// Emit ingests one event. Creates a new Hypothesis or raises FVO of an existing one.
func (bus *IntelligenceBus) Emit(ev Event) {
	if ev.Type == EventWAFEscalation {
		bus.handleWAFEscalation(ev)
		return
	}

	rule, ok := eventRules[ev.Type]
	if !ok {
		return
	}

	fvo := bus.calculateFVO(rule.BaseFVO, ev)
	id := makeHypothesisID(rule.HypothesisType, ev.Endpoint)

	// Update existing hypothesis if FVO improved.
	for i, h := range bus.sess.Hypotheses {
		if h.ID == id {
			if fvo > h.FVO {
				bus.sess.Hypotheses[i].FVO = fvo
				bus.sess.Hypotheses[i].Source = ev.Source
			}
			return
		}
	}

	// New hypothesis.
	bus.sess.Hypotheses = append(bus.sess.Hypotheses, Hypothesis{
		ID:       id,
		Type:     rule.HypothesisType,
		Endpoint: ev.Endpoint,
		FVO:      fvo,
		Source:   ev.Source,
		Probed:   false,
	})
}

// calculateFVO applies source confidence and InfraProfile modifiers to base FVO.
func (bus *IntelligenceBus) calculateFVO(base float64, ev Event) float64 {
	fvo := base

	// Source confidence modifier.
	switch ev.Source {
	case "zap":
		fvo += 1.5 // ZAP = authoritative tool; confirmed finding
	case "crawler_structural":
		fvo -= 3.0 // structural guess from URL/param name; no confirmation
	}

	// Event-level risk delta (set per emit site for nuance).
	fvo += ev.RiskScore

	// InfraProfile context modifiers.
	if ip := bus.sess.InfraProfile; ip != nil {
		switch ip.StealthProfile {
		case ProfileCFMitigated:
			// SQLi behind active Cloudflare may produce false negatives.
			if ev.Type == EventSQLErrorDetected {
				fvo -= 0.5
			}
		case ProfileAggressive:
			// JS-challenge target: brute-force surfaces are largely infeasible.
			if strings.Contains(ev.Type, "brute") {
				fvo -= 3.0
			}
		}
	}

	return roundFVO(clampFVO(fvo))
}

// handleWAFEscalation bumps the active stealth profile by one category.
func (bus *IntelligenceBus) handleWAFEscalation(ev Event) {
	sess := bus.sess
	if sess.InfraProfile == nil || sess.ActiveStealthProfile == nil {
		return
	}
	if sess.InfraProfile.Category >= 4 {
		return
	}

	oldCat := sess.InfraProfile.Category
	sess.InfraProfile.Category++
	sess.InfraProfile.DetectionSignals = append(
		sess.InfraProfile.DetectionSignals,
		fmt.Sprintf("WAF escalation: %s → category %d", ev.Evidence, sess.InfraProfile.Category),
	)

	newSP := NewStealthProfile(sess.InfraProfile)
	if len(sess.ActiveStealthProfile.rotatingUAs) > 0 {
		newSP.SetRotatingUAs(sess.ActiveStealthProfile.rotatingUAs)
	}
	sess.ActiveStealthProfile = newSP
	sess.InfraProfile.StealthProfile = newSP.Name

	fmt.Printf("  [!] WAF escalation: category %d → %d (%s)\n",
		oldCat, sess.InfraProfile.Category, newSP.Name)
}

// ─── Endpoint analysis ────────────────────────────────────────────────────────

// AnalyzeEndpoints scans sess.Endpoints for structural patterns and emits events.
func (bus *IntelligenceBus) AnalyzeEndpoints() {
	for _, ep := range bus.sess.Endpoints {
		bus.classifyEndpoint(ep)
	}
}

var adminPaths = []string{
	"/admin", "/wp-admin", "/administrator", "/manage",
	"/dashboard", "/control", "/cpanel", "/panel", "/backend",
}

var wpMarkers = []string{
	"wp-content", "wp-includes", "wp-login", "wp-json", "xmlrpc.php",
}

var injectableParams = map[string]bool{
	"id": true, "uid": true, "pid": true, "cat": true, "category": true,
	"item": true, "page": true, "article": true, "news": true, "product": true,
	"p": true, "post": true, "tid": true, "cid": true, "oid": true,
}

func (bus *IntelligenceBus) classifyEndpoint(ep Endpoint) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return
	}
	path := strings.ToLower(u.Path)

	// Admin panel.
	for _, marker := range adminPaths {
		if strings.Contains(path, marker) {
			bus.Emit(Event{
				Type:     EventAdminPanelFound,
				Endpoint: ep.URL,
				Evidence: "path marker: " + marker,
				Source:   "crawler",
			})
			break
		}
	}

	// WordPress.
	for _, marker := range wpMarkers {
		if strings.Contains(path, marker) {
			bus.Emit(Event{
				Type:     EventWordPressDetected,
				Endpoint: ep.URL,
				Evidence: "path marker: " + marker,
				Source:   "crawler",
			})
			break
		}
	}

	// API endpoint.
	if strings.HasPrefix(path, "/api/") ||
		strings.Contains(path, "/v1/") ||
		strings.Contains(path, "/v2/") ||
		strings.Contains(path, "/graphql") ||
		strings.Contains(path, "/rest/") {
		bus.Emit(Event{
			Type:     EventAPIEndpointFound,
			Endpoint: ep.URL,
			Evidence: "API path: " + path,
			Source:   "crawler",
		})
	}

	// Upload form.
	for _, inp := range ep.FormInputs {
		l := strings.ToLower(inp)
		if strings.Contains(l, "file") || strings.Contains(l, "upload") || strings.Contains(l, "attach") {
			bus.Emit(Event{
				Type:     EventUploadFormDetected,
				Endpoint: ep.URL,
				Evidence: "form input: " + inp,
				Source:   "crawler",
			})
			break
		}
	}

	// Auth form (username + password pair).
	var hasUser, hasPass bool
	for _, inp := range ep.FormInputs {
		l := strings.ToLower(inp)
		if strings.Contains(l, "user") || strings.Contains(l, "email") || strings.Contains(l, "login") {
			hasUser = true
		}
		if strings.Contains(l, "pass") || strings.Contains(l, "pwd") || strings.Contains(l, "secret") {
			hasPass = true
		}
	}
	if hasUser && hasPass {
		bus.Emit(Event{
			Type:     EventAuthFormDetected,
			Endpoint: ep.URL,
			Evidence: "login form detected",
			Source:   "crawler",
		})
	}

	// Injectable query parameters (structural heuristic — lower confidence).
	// ep.URL already contains the query string; use it as-is.
	for _, param := range ep.Params {
		if injectableParams[strings.ToLower(param)] {
			bus.Emit(Event{
				Type:      EventSQLErrorDetected,
				Endpoint:  ep.URL,
				Evidence:  "injectable param name: " + param,
				Source:    "crawler_structural",
				RiskScore: 0, // source already gives -3.0 in calculateFVO
			})
		}
	}
}

// ─── Fingerprint analysis ─────────────────────────────────────────────────────

// AnalyzeFingerprint emits events based on technology detections and port data.
func (bus *IntelligenceBus) AnalyzeFingerprint() {
	fp := bus.sess.Fingerprint
	if fp == nil {
		return
	}

	seenVersioned := map[string]bool{}
	for _, tech := range fp.Technologies {
		if tech.Version != "" {
			key := strings.ToLower(tech.Name)
			if !seenVersioned[key] {
				seenVersioned[key] = true
				bus.Emit(Event{
					Type:     EventTechVersionExposed,
					Endpoint: bus.sess.Target,
					Evidence: tech.Name + " " + tech.Version,
					Source:   "fingerprint",
				})
			}
		}

		switch strings.ToLower(tech.Name) {
		case "wordpress":
			bus.Emit(Event{
				Type:     EventWordPressDetected,
				Endpoint: bus.sess.Target,
				Evidence: "WordPress detected by whatweb",
				Source:   "fingerprint",
			})
		}
	}
}

// ─── ZAP alert ingestion ──────────────────────────────────────────────────────

// IngestZAPAlerts converts ZAP alerts to Events and emits them.
func (bus *IntelligenceBus) IngestZAPAlerts(alerts []ZAPAlert) {
	for _, a := range alerts {
		evType := zapPluginToEvent(a.PluginID, a.RiskCode)
		if evType == "" {
			continue
		}
		// ZAP risk code 0-3; map to FVO bonus 0.0-0.6 on top of the +1.5 source bonus.
		riskBonus := float64(a.RiskCode) * 0.2
		bus.Emit(Event{
			Type:      evType,
			Endpoint:  a.URL,
			Evidence:  fmt.Sprintf("ZAP[%s] %s (risk=%s, param=%s)", a.PluginID, a.Alert, a.RiskDesc, a.Param),
			Source:    "zap",
			RiskScore: riskBonus,
		})
	}
}

// zapPluginToEvent maps ZAP plugin IDs to event types.
func zapPluginToEvent(pluginID string, riskCode int) string {
	switch pluginID {
	case "40018", "40019", "40020", "40021", "40022", "40024", "40026", "40027",
		"90018": // SQL Injection family
		return EventSQLErrorDetected
	case "40012", "40014", "40016", "40017": // XSS family
		return EventXSSSurface
	case "6", "7", "40003": // Path Traversal / RFI
		return EventLFISurface
	case "10019", "10021", "10038", "10054", "10049", "10050":
		// Header misconfiguration family (Content-Type, CSP, etc.)
		return EventHeaderMisconfiguration
	}
	// High/medium risk alerts without a specific mapping → generic header/misconfig.
	if riskCode >= 2 {
		return EventHeaderMisconfiguration
	}
	return ""
}

// ─── Output ───────────────────────────────────────────────────────────────────

// SortedHypotheses returns hypotheses sorted by FVO descending.
func (bus *IntelligenceBus) SortedHypotheses() []Hypothesis {
	hs := make([]Hypothesis, len(bus.sess.Hypotheses))
	copy(hs, bus.sess.Hypotheses)
	sort.Slice(hs, func(i, j int) bool {
		return hs[i].FVO > hs[j].FVO
	})
	return hs
}

// PrintHypotheses prints FVO-ranked hypotheses with HOT/WARM/COLD labels.
func (bus *IntelligenceBus) PrintHypotheses() {
	hs := bus.SortedHypotheses()
	if len(hs) == 0 {
		fmt.Println("\n  [~] No hypotheses generated")
		return
	}

	fmt.Printf("\n  [+] Hypotheses (%d):\n", len(hs))
	for _, h := range hs {
		label := fvoLabel(h.FVO)
		fmt.Printf("  [%-4s %4.1f] %-28s → %s\n", label, h.FVO, h.Type, h.Endpoint)
		if h.Source != "" {
			fmt.Printf("              source: %s\n", h.Source)
		}
	}
}

func fvoLabel(fvo float64) string {
	switch {
	case fvo >= 7.0:
		return "HOT"
	case fvo >= 4.0:
		return "WARM"
	default:
		return "COLD"
	}
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func makeHypothesisID(hType, endpoint string) string {
	h := sha256.Sum256([]byte(hType + "|" + endpoint))
	return hex.EncodeToString(h[:8])
}

// NewHypothesisID is the exported form of makeHypothesisID.
func NewHypothesisID(hType, endpoint string) string {
	return makeHypothesisID(hType, endpoint)
}

// AddHypothesis appends a hypothesis (e.g. from chain proposals) if not already present.
func (bus *IntelligenceBus) AddHypothesis(h Hypothesis) {
	for _, existing := range bus.sess.Hypotheses {
		if existing.ID == h.ID {
			return // deduplicate
		}
	}
	bus.sess.Hypotheses = append(bus.sess.Hypotheses, h)
}

func clampFVO(f float64) float64 {
	if f > 10 {
		return 10
	}
	if f < 0 {
		return 0
	}
	return f
}

func roundFVO(f float64) float64 {
	return math.Round(f*10) / 10
}
