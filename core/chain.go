package core

// ChainEntry defines one row in the CHAIN_MAP:
// when a finding of type From is confirmed, derive hypotheses of types Derive
// with the given FVO delta and rationale.
type ChainEntry struct {
	From    string   // confirmed finding type that triggers this chain
	Derive  []string // derived hypothesis types to emit
	FVODelta float64 // added to the parent finding's CVSS as base FVO
	Rationale string // short human-readable note (used in LLM prompts)
}

// CHAIN_MAP maps 17 confirmed finding types to derived attack hypotheses.
// This encodes the deterministic escalation logic; the LLM enriches endpoints
// and selects which branch to pursue.
var CHAIN_MAP = []ChainEntry{
	// SQL injection surfaces → data exfiltration + auth bypass
	{
		From:      "sqli_surface",
		Derive:    []string{"sqli_exfiltration", "auth_bypass_surface"},
		FVODelta:  1.5,
		Rationale: "SQLi confirmed — attempt data extraction and credential dump",
	},
	// SQL injection (blind) → time-based full extraction
	{
		From:      "sqli_blind",
		Derive:    []string{"sqli_exfiltration"},
		FVODelta:  0.5,
		Rationale: "Blind SQLi confirmed — escalate to time-based exfiltration",
	},
	// Data exfiltration → privilege escalation attempt
	{
		From:      "sqli_exfiltration",
		Derive:    []string{"privilege_escalation"},
		FVODelta:  0.5,
		Rationale: "Data exfiltrated — check for admin credentials enabling priv-esc",
	},
	// Auth bypass → admin panel access + account takeover
	{
		From:      "auth_bypass_surface",
		Derive:    []string{"exposed_admin", "account_takeover"},
		FVODelta:  1.0,
		Rationale: "Auth bypassed — attempt admin panel access and account takeover",
	},
	// Exposed admin panel → credential spray + admin config exposure
	{
		From:      "exposed_admin",
		Derive:    []string{"auth_bypass_surface", "config_exposure"},
		FVODelta:  0.5,
		Rationale: "Admin panel exposed — spray default creds and look for config leaks",
	},
	// File upload surface → webshell + RCE
	{
		From:      "upload_surface",
		Derive:    []string{"rce_surface", "webshell_surface"},
		FVODelta:  2.0,
		Rationale: "Upload endpoint confirmed — attempt webshell and RCE via file upload",
	},
	// RCE → full system access + persistence
	{
		From:      "rce_surface",
		Derive:    []string{"privilege_escalation", "ssrf_surface"},
		FVODelta:  1.5,
		Rationale: "RCE confirmed — attempt privilege escalation and internal SSRF pivot",
	},
	// LFI → path traversal for sensitive files + credential disclosure
	{
		From:      "lfi_surface",
		Derive:    []string{"path_traversal", "config_exposure"},
		FVODelta:  1.0,
		Rationale: "LFI confirmed — traverse to /etc/passwd, wp-config, .env etc.",
	},
	// Path traversal → config + key exposure
	{
		From:      "path_traversal",
		Derive:    []string{"config_exposure"},
		FVODelta:  0.5,
		Rationale: "Path traversal confirmed — look for exposed credentials and keys",
	},
	// Config exposure → credential reuse + API key abuse
	{
		From:      "config_exposure",
		Derive:    []string{"auth_bypass_surface", "api_key_abuse"},
		FVODelta:  1.0,
		Rationale: "Config file exposed — extract and attempt credential reuse",
	},
	// SSRF → internal port scan + metadata service
	{
		From:      "ssrf_surface",
		Derive:    []string{"internal_scan", "metadata_exposure"},
		FVODelta:  1.5,
		Rationale: "SSRF confirmed — probe internal services and cloud metadata endpoints",
	},
	// Metadata exposure → IAM credential theft
	{
		From:      "metadata_exposure",
		Derive:    []string{"iam_credential_theft"},
		FVODelta:  2.0,
		Rationale: "Cloud metadata reachable — attempt IMDSv1 credential extraction",
	},
	// XSS → session hijack + phishing escalation
	{
		From:      "xss_surface",
		Derive:    []string{"session_hijack", "csrf_surface"},
		FVODelta:  0.5,
		Rationale: "XSS confirmed — probe session theft and CSRF chaining",
	},
	// CSRF → state-changing action on behalf of victim
	{
		From:      "csrf_surface",
		Derive:    []string{"account_takeover"},
		FVODelta:  0.5,
		Rationale: "CSRF confirmed — attempt account takeover via forced request",
	},
	// Header misconfiguration → clickjacking / info disclosure
	{
		From:      "header_misconfiguration",
		Derive:    []string{"xss_surface", "info_disclosure"},
		FVODelta:  -1.0,
		Rationale: "Missing security headers — test for clickjacking and reflected XSS",
	},
	// WordPress surface → plugin CVE + admin brute
	{
		From:      "wordpress_surface",
		Derive:    []string{"exposed_admin", "sqli_surface", "upload_surface"},
		FVODelta:  0.5,
		Rationale: "WordPress detected — enumerate plugins, probe admin and SQLi",
	},
	// API endpoint → IDOR + broken object-level auth
	{
		From:      "api_surface",
		Derive:    []string{"idor_surface", "auth_bypass_surface"},
		FVODelta:  1.0,
		Rationale: "API endpoint found — test IDOR and broken object-level authorisation",
	},
}

// ChainEngine derives new hypotheses from a confirmed finding using CHAIN_MAP.
type ChainEngine struct {
	sess *Session
	bus  *IntelligenceBus
}

// NewChainEngine creates a ChainEngine.
func NewChainEngine(sess *Session, bus *IntelligenceBus) *ChainEngine {
	return &ChainEngine{sess: sess, bus: bus}
}

// Expand looks up the confirmed finding type in CHAIN_MAP and emits derived
// hypotheses into the IntelligenceBus. Returns the number of new hypotheses added.
func (ce *ChainEngine) Expand(finding Finding) int {
	added := 0
	for _, entry := range CHAIN_MAP {
		if entry.From != finding.Type {
			continue
		}
		baseFVO := finding.CVSS + entry.FVODelta
		for _, derivedType := range entry.Derive {
			hyp := Hypothesis{
				ID:       NewHypothesisID(derivedType, finding.Endpoint),
				Type:     derivedType,
				Endpoint: finding.Endpoint,
				FVO:      clampFVO(baseFVO),
				Source:   "chain:" + finding.Type,
				ParentID: finding.ID,
			}
			ce.bus.AddHypothesis(hyp)
			added++
		}
		break // only first matching entry; CHAIN_MAP is ordered by specificity
	}
	return added
}

// ExpandAll runs Expand for every confirmed finding in the session.
func (ce *ChainEngine) ExpandAll() int {
	total := 0
	for _, f := range ce.sess.Findings {
		if f.Confirmed {
			total += ce.Expand(f)
		}
	}
	return total
}

// LookupChains returns the ChainEntry for a given finding type, or nil if none.
func LookupChains(findingType string) *ChainEntry {
	for i := range CHAIN_MAP {
		if CHAIN_MAP[i].From == findingType {
			return &CHAIN_MAP[i]
		}
	}
	return nil
}
