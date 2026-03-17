package llm

import (
	"strings"
	"testing"
)

func TestExtractThink_WithBlock(t *testing.T) {
	input := "<think>  some reasoning here  </think>\nCRENÇA: test\nOBJETIVO: do something"
	think, rest := ExtractThink(input)
	if think != "some reasoning here" {
		t.Errorf("think = %q, want %q", think, "some reasoning here")
	}
	if !strings.Contains(rest, "CRENÇA") {
		t.Errorf("rest missing CRENÇA block: %q", rest)
	}
}

func TestExtractThink_NoBlock(t *testing.T) {
	input := "CRENÇA: hello\nOBJETIVO: world"
	think, rest := ExtractThink(input)
	if think != "" {
		t.Errorf("think = %q, want empty", think)
	}
	if rest != input {
		t.Errorf("rest = %q, want %q", rest, input)
	}
}

func TestExtractThink_MalformedBlock(t *testing.T) {
	// Only opening tag — should fall back to no-think.
	input := "<think>unclosed content"
	think, rest := ExtractThink(input)
	if think != "" {
		t.Errorf("think = %q, want empty for malformed block", think)
	}
	_ = rest
}

func TestParseDecision_ValidJSON(t *testing.T) {
	content := `CRENÇA: The target has SQLi.

OBJETIVO: Probe hypothesis h001.

` + "```json" + `
{
  "reasoning": "SQLi surface detected",
  "action": "probe_next",
  "selected_hypothesis": "h001",
  "chain_hypothesis": null,
  "gate_reason": null
}
` + "```"

	d, err := ParseDecision(content)
	if err != nil {
		t.Fatalf("ParseDecision error: %v", err)
	}
	if d.Action != "probe_next" {
		t.Errorf("action = %q, want probe_next", d.Action)
	}
	if d.SelectedHypothesis != "h001" {
		t.Errorf("hypothesis = %q, want h001", d.SelectedHypothesis)
	}
	if d.Belief == "" {
		t.Error("Belief should be extracted from CRENÇA block")
	}
	if d.Objective == "" {
		t.Error("Objective should be extracted from OBJETIVO block")
	}
}

func TestParseDecision_ChainAction(t *testing.T) {
	content := "```json\n" + `{
  "reasoning": "SQLi confirmed, escalate",
  "action": "chain",
  "selected_hypothesis": null,
  "chain_hypothesis": {"type": "sqli_exfiltration", "endpoint": "https://example.com/api", "fvo_delta": 1.5},
  "gate_reason": null
}` + "\n```"

	d, err := ParseDecision(content)
	if err != nil {
		t.Fatalf("ParseDecision error: %v", err)
	}
	if d.Action != "chain" {
		t.Errorf("action = %q, want chain", d.Action)
	}
	if d.ChainHypothesis == nil {
		t.Fatal("ChainHypothesis should not be nil")
	}
	if d.ChainHypothesis.Type != "sqli_exfiltration" {
		t.Errorf("chain type = %q, want sqli_exfiltration", d.ChainHypothesis.Type)
	}
	if d.ChainHypothesis.FVODelta != 1.5 {
		t.Errorf("fvo_delta = %v, want 1.5", d.ChainHypothesis.FVODelta)
	}
}

func TestParseDecision_InvalidAction_DefaultsToProbeNext(t *testing.T) {
	content := "```json\n{\"action\": \"unknown_action\", \"reasoning\": \"x\"}\n```"
	d, err := ParseDecision(content)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Action != "probe_next" {
		t.Errorf("action = %q, want probe_next (safe default)", d.Action)
	}
}

func TestParseDecision_FallbackBraceMatch(t *testing.T) {
	// No ```json block — plain JSON in text.
	content := `Some preamble text.
{"reasoning": "test", "action": "report", "selected_hypothesis": null, "chain_hypothesis": null, "gate_reason": null}
Some trailing text.`
	d, err := ParseDecision(content)
	if err != nil {
		t.Fatalf("ParseDecision error: %v", err)
	}
	if d.Action != "report" {
		t.Errorf("action = %q, want report", d.Action)
	}
}

func TestParseDecision_NoJSON_ReturnsError(t *testing.T) {
	_, err := ParseDecision("no JSON here at all")
	if err == nil {
		t.Error("expected error for missing JSON, got nil")
	}
}
