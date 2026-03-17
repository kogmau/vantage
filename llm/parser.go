package llm

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Decision is the structured output from the LLM on each PLAN iteration.
type Decision struct {
	Reasoning          string         `json:"reasoning"`
	Action             string         `json:"action"` // "probe_next"|"chain"|"report"|"gate_required"
	SelectedHypothesis string         `json:"selected_hypothesis"`
	ChainHypothesis    *ChainProposal `json:"chain_hypothesis"`
	GateReason         string         `json:"gate_reason"`

	// Populated from CRENÇA / OBJETIVO blocks (not JSON).
	Belief    string `json:"-"`
	Objective string `json:"-"`
}

// ChainProposal is the LLM's proposal for a derived hypothesis.
type ChainProposal struct {
	Type     string  `json:"type"`
	Endpoint string  `json:"endpoint"`
	FVODelta float64 `json:"fvo_delta"`
}

var (
	thinkOpenRe  = regexp.MustCompile(`(?s)<think>\s*`)
	thinkCloseRe = regexp.MustCompile(`(?s)\s*</think>`)
	jsonBlockRe  = regexp.MustCompile("(?s)```json\\s*(\\{.*?\\})\\s*```")
	beliefRe     = regexp.MustCompile(`(?i)CRENç[AÃ]:\s*(.+?)(?:\n|OBJETIVO:)`)
	objectiveRe  = regexp.MustCompile(`(?i)OBJETIVO:\s*(.+?)(?:\n|` + "```" + `)`)
)

// ExtractThink splits a raw LLM response into the <think> block and the rest.
// If no <think> block is present, think is "" and rest is the full response.
func ExtractThink(response string) (think, rest string) {
	start := strings.Index(response, "<think>")
	end := strings.Index(response, "</think>")
	if start < 0 || end < 0 || end <= start {
		return "", strings.TrimSpace(response)
	}
	think = strings.TrimSpace(response[start+len("<think>") : end])
	rest = strings.TrimSpace(response[end+len("</think>"):])
	return think, rest
}

// ParseDecision extracts the JSON decision block from the LLM content.
// It also populates Belief and Objective from CRENÇA/OBJETIVO blocks.
func ParseDecision(content string) (*Decision, error) {
	raw, err := extractJSON(content)
	if err != nil {
		return nil, fmt.Errorf("extract JSON: %w", err)
	}

	var d Decision
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil, fmt.Errorf("parse decision JSON: %w", err)
	}

	// Validate action.
	switch d.Action {
	case "probe_next", "chain", "report", "gate_required":
		// valid
	default:
		d.Action = "probe_next" // safe default
	}

	// Extract belief and objective.
	if m := beliefRe.FindStringSubmatch(content); len(m) > 1 {
		d.Belief = strings.TrimSpace(m[1])
	}
	if m := objectiveRe.FindStringSubmatch(content); len(m) > 1 {
		d.Objective = strings.TrimSpace(m[1])
	}

	return &d, nil
}

// extractJSON finds the first JSON object in content.
// Tries ```json ... ``` code blocks first, then falls back to brace matching.
func extractJSON(content string) (string, error) {
	// Try ```json block.
	if m := jsonBlockRe.FindStringSubmatch(content); len(m) > 1 {
		return m[1], nil
	}

	// Fallback: find outermost { ... }.
	start := strings.Index(content, "{")
	if start < 0 {
		return "", fmt.Errorf("no JSON object found in LLM response")
	}
	depth := 0
	for i := start; i < len(content); i++ {
		switch content[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return content[start : i+1], nil
			}
		}
	}
	return "", fmt.Errorf("unbalanced braces in LLM response")
}
