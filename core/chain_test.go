package core

import (
	"testing"
	"time"
)

// chainTestSession creates a minimal session+bus for chain tests.
func chainTestSession(t *testing.T) (*Session, *IntelligenceBus) {
	t.Helper()
	sess := &Session{
		ID:           "test",
		Target:       "https://example.com",
		TargetHost:   "example.com",
		WorkspaceDir: t.TempDir(),
		StartedAt:    time.Now(),
	}
	bus := NewIntelligenceBus(sess)
	return sess, bus
}

func TestChainMap_AllEntries_HaveValidTypes(t *testing.T) {
	for _, entry := range CHAIN_MAP {
		if entry.From == "" {
			t.Error("CHAIN_MAP entry has empty From field")
		}
		if len(entry.Derive) == 0 {
			t.Errorf("CHAIN_MAP entry %q has no Derive types", entry.From)
		}
		if entry.FVODelta < -3.0 || entry.FVODelta > 3.0 {
			t.Errorf("CHAIN_MAP entry %q fvo_delta %.1f out of [-3,3]", entry.From, entry.FVODelta)
		}
		if entry.Rationale == "" {
			t.Errorf("CHAIN_MAP entry %q missing rationale", entry.From)
		}
	}
}

func TestChainEngine_Expand_SQLi(t *testing.T) {
	sess, bus := chainTestSession(t)

	finding := Finding{
		ID:        "f001",
		Type:      "sqli_surface",
		Endpoint:  "https://example.com/search?q=1",
		Confirmed: true,
		CVSS:      9.8,
	}
	sess.Findings = append(sess.Findings, finding)

	ce := NewChainEngine(sess, bus)
	added := ce.Expand(finding)

	if added == 0 {
		t.Fatal("expected derived hypotheses from sqli_surface, got 0")
	}
	if len(sess.Hypotheses) == 0 {
		t.Error("expected hypotheses to be added to session")
	}

	// Check derived types are present.
	found := map[string]bool{}
	for _, h := range sess.Hypotheses {
		found[h.Type] = true
	}
	for _, derived := range []string{"sqli_exfiltration", "auth_bypass_surface"} {
		if !found[derived] {
			t.Errorf("expected derived type %q, not found", derived)
		}
	}
}

func TestChainEngine_Expand_FVOClamped(t *testing.T) {
	sess, bus := chainTestSession(t)

	finding := Finding{
		ID:        "f002",
		Type:      "metadata_exposure",
		Endpoint:  "https://169.254.169.254/latest/meta-data/",
		Confirmed: true,
		CVSS:      9.8,
	}
	sess.Findings = append(sess.Findings, finding)

	ce := NewChainEngine(sess, bus)
	ce.Expand(finding)

	for _, h := range sess.Hypotheses {
		if h.FVO > 10.0 {
			t.Errorf("hypothesis FVO %.1f exceeds 10.0 (should be clamped)", h.FVO)
		}
	}
}

func TestChainEngine_Expand_NoDerives_UnknownType(t *testing.T) {
	sess, bus := chainTestSession(t)

	finding := Finding{
		ID:        "f003",
		Type:      "unknown_type_xyz",
		Endpoint:  "https://example.com/",
		Confirmed: true,
		CVSS:      5.0,
	}
	ce := NewChainEngine(sess, bus)
	added := ce.Expand(finding)

	if added != 0 {
		t.Errorf("unknown type should produce 0 derived hypotheses, got %d", added)
	}
}

func TestChainEngine_Deduplication(t *testing.T) {
	sess, bus := chainTestSession(t)

	finding := Finding{
		ID:        "f004",
		Type:      "sqli_surface",
		Endpoint:  "https://example.com/login",
		Confirmed: true,
		CVSS:      9.8,
	}
	sess.Findings = append(sess.Findings, finding)

	ce := NewChainEngine(sess, bus)
	ce.Expand(finding)
	before := len(sess.Hypotheses)
	ce.Expand(finding) // expand again — should not duplicate
	after := len(sess.Hypotheses)

	if after != before {
		t.Errorf("duplicate expand: hypotheses grew from %d to %d (dedup failed)", before, after)
	}
}

func TestLookupChains_Known(t *testing.T) {
	entry := LookupChains("sqli_surface")
	if entry == nil {
		t.Fatal("LookupChains(sqli_surface) returned nil")
	}
	if entry.From != "sqli_surface" {
		t.Errorf("entry.From = %q, want sqli_surface", entry.From)
	}
}

func TestLookupChains_Unknown(t *testing.T) {
	entry := LookupChains("not_a_real_type")
	if entry != nil {
		t.Error("LookupChains should return nil for unknown type")
	}
}
