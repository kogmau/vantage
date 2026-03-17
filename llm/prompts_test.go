package llm

import (
	"strings"
	"testing"
)

func TestSystemPrompt_ContainsRequiredSections(t *testing.T) {
	sp := SystemPrompt()
	for _, keyword := range []string{"CRENÇA", "OBJETIVO", "probe_next", "chain", "report", "gate_required", "FVO"} {
		if !strings.Contains(sp, keyword) {
			t.Errorf("SystemPrompt missing keyword %q", keyword)
		}
	}
}

func TestBuildPlanPrompt_Structure(t *testing.T) {
	hyps := []HypothesisSummary{
		{ID: "abc123", FVO: 8.5, Type: "sqli_surface", Endpoint: "https://example.com/search", Probed: false},
		{ID: "def456", FVO: 3.0, Type: "header_misconfiguration", Endpoint: "https://example.com/", Probed: true},
	}
	findings := []FindingSummary{
		{Type: "sqli_surface", Endpoint: "https://example.com/login", Evidence: "SQL error", CVSS: 9.8},
	}

	prompt := BuildPlanPrompt("https://example.com", "WAF_GENERIC", "Cloudflare", 3, hyps, findings, "")

	if !strings.Contains(prompt, "ITERATION 3") {
		t.Error("prompt should contain iteration number")
	}
	if !strings.Contains(prompt, "example.com") {
		t.Error("prompt should contain target")
	}
	// Only unprobed hypotheses should appear.
	if !strings.Contains(prompt, "abc123") {
		t.Error("prompt should contain unprobed hypothesis ID")
	}
	if strings.Contains(prompt, "def456") {
		t.Error("prompt should NOT contain probed hypothesis")
	}
	if !strings.Contains(prompt, "CVSS") {
		t.Error("prompt should contain confirmed findings section")
	}
	if !strings.Contains(prompt, "Cloudflare") {
		t.Error("prompt should contain WAF vendor")
	}
}

func TestBuildPlanPrompt_NoHypotheses(t *testing.T) {
	prompt := BuildPlanPrompt("https://target.com", "NONE", "", 1, nil, nil, "")
	if !strings.Contains(prompt, "(none)") {
		t.Error("empty hypotheses should produce (none)")
	}
}

func TestBuildPlanPrompt_FailureBlock(t *testing.T) {
	failBlock := "=== FAILURE MEMORY ===\n  sqli_surface × https://example.com\n    ↳ WAF block\n"
	prompt := BuildPlanPrompt("https://target.com", "NONE", "", 6, nil, nil, failBlock)
	if !strings.Contains(prompt, "FAILURE MEMORY") {
		t.Error("prompt should inject failure block")
	}
}

func TestBuildChainPrompt_Structure(t *testing.T) {
	f := FindingSummary{
		Type:     "sqli_surface",
		Endpoint: "https://example.com/api",
		Evidence: "SQL syntax error",
		CVSS:     9.8,
	}
	prompt := BuildChainPrompt(f, "https://example.com")
	if !strings.Contains(prompt, "sqli_surface") {
		t.Error("chain prompt should contain finding type")
	}
	if !strings.Contains(prompt, "9.8") {
		t.Error("chain prompt should contain CVSS score")
	}
}

func TestBuildReportPrompt_WithFindings(t *testing.T) {
	findings := []FindingSummary{
		{Type: "sqli_surface", Endpoint: "https://example.com/", CVSS: 9.8},
	}
	prompt := BuildReportPrompt("https://example.com", findings, 5, 10)
	if !strings.Contains(prompt, "executive summary") {
		t.Error("report prompt should request executive summary")
	}
	if !strings.Contains(prompt, "9.8") {
		t.Error("report prompt should include CVSS scores")
	}
}

func TestBuildReportPrompt_NoFindings(t *testing.T) {
	prompt := BuildReportPrompt("https://example.com", nil, 3, 3)
	if !strings.Contains(prompt, "No confirmed findings") {
		t.Error("report prompt should indicate no findings")
	}
}
