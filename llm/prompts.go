package llm

import (
	"fmt"
	"strings"
)

// HypothesisSummary is a lightweight view of a hypothesis for prompt injection.
type HypothesisSummary struct {
	ID       string
	FVO      float64
	Type     string
	Endpoint string
	Probed   bool
}

// FindingSummary is a lightweight view of a confirmed finding for prompt injection.
type FindingSummary struct {
	Type     string
	Endpoint string
	Evidence string
	CVSS     float64
}

// SystemPrompt returns the invariant ReACT v2.1 system prompt.
func SystemPrompt() string {
	return `You are VANTAGE, an expert penetration tester operating in autonomous ReACT mode.
Each iteration you receive the current attack state. You MUST respond in EXACTLY this format:

CRENÇA: [1-2 sentence assessment of the current target state and what you know]

OBJETIVO: [the specific, measurable action you will take this iteration]

` + "```json" + `
{
  "reasoning": "concise rationale, max 2 sentences",
  "action": "probe_next | chain | report | gate_required",
  "selected_hypothesis": "<hypothesis_id> or null",
  "chain_hypothesis": {"type": "<vuln_type>", "endpoint": "<url>", "fvo_delta": 1.5} or null,
  "gate_reason": "reason requiring human authorization or null"
}
` + "```" + `

ACTION SEMANTICS:
- probe_next    Run the registered probe for the selected hypothesis ID.
- chain         Propose a new derived hypothesis from the latest confirmed finding.
- report        No more valuable hypotheses to probe. Finalize the engagement.
- gate_required The next action requires human authorization before execution.

RULES:
1. If FAILURE MEMORY shows >= 2 failures for a technique at the same endpoint, change approach. Do NOT repeat without substantially altering the method.
2. Always select from the provided hypothesis IDs. Never invent IDs.
3. Prioritize hypotheses with highest FVO. Never select an already-probed hypothesis.
4. Use gate_required only for clearly destructive actions (data exfiltration, file writes, credential dumps).
5. chain_hypothesis fvo_delta must be between -3.0 and +3.0.
6. Choose report when no HOT (FVO >= 7.0) or WARM (FVO >= 4.0) hypotheses remain unprobed.`
}

// BuildPlanPrompt creates the user prompt for a PLAN state iteration.
func BuildPlanPrompt(
	target, stealthProfile, wafVendor string,
	iteration int,
	hyps []HypothesisSummary,
	findings []FindingSummary,
	failureBlock string,
) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "=== VANTAGE — ITERATION %d ===\n", iteration)
	fmt.Fprintf(&sb, "Target:  %s\n", target)
	fmt.Fprintf(&sb, "Profile: %s", stealthProfile)
	if wafVendor != "" {
		fmt.Fprintf(&sb, " | WAF: %s", wafVendor)
	}
	sb.WriteString("\n\n")

	// Hypotheses block.
	sb.WriteString("=== HYPOTHESES (unprobed, FVO-ranked) ===\n")
	if len(hyps) == 0 {
		sb.WriteString("(none)\n")
	} else {
		for _, h := range hyps {
			if h.Probed {
				continue
			}
			fmt.Fprintf(&sb, "[%s] FVO=%4.1f  %-28s → %s\n",
				h.ID, h.FVO, h.Type, truncateURL(h.Endpoint, 60))
		}
	}
	sb.WriteString("\n")

	// Confirmed findings block.
	sb.WriteString("=== CONFIRMED FINDINGS ===\n")
	if len(findings) == 0 {
		sb.WriteString("(none yet)\n")
	} else {
		for _, f := range findings {
			fmt.Fprintf(&sb, "CVSS %4.1f  %-28s → %s\n", f.CVSS, f.Type, truncateURL(f.Endpoint, 60))
			if f.Evidence != "" {
				fmt.Fprintf(&sb, "          %s\n", truncate(f.Evidence, 80))
			}
		}
	}

	// Failure memory block (injected every 6 iterations or when non-empty).
	if failureBlock != "" {
		sb.WriteString("\n")
		sb.WriteString(failureBlock)
	}

	sb.WriteString("\nSelect your next action.")
	return sb.String()
}

// BuildChainPrompt creates the user prompt for a CHAIN state.
func BuildChainPrompt(finding FindingSummary, target string) string {
	return fmt.Sprintf(`=== CHAIN DECISION ===
Target: %s
Confirmed finding: %s at %s (CVSS %.1f)
Evidence: %s

Based on this confirmed finding, propose ONE derived hypothesis that would escalate impact.
Use the chain action with a chain_hypothesis object.
If no meaningful chain exists, use report.

Select your action.`,
		target, finding.Type, finding.Endpoint, finding.CVSS,
		truncate(finding.Evidence, 120))
}

// BuildReportPrompt creates the user prompt for the executive summary.
func BuildReportPrompt(target string, findings []FindingSummary, probedCount, totalHyps int) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== ENGAGEMENT COMPLETE ===\nTarget: %s\n\n", target)

	fmt.Fprintf(&sb, "Probed %d of %d hypotheses.\n\n", probedCount, totalHyps)

	if len(findings) == 0 {
		sb.WriteString("No confirmed findings.\n")
	} else {
		sb.WriteString("Confirmed findings:\n")
		for _, f := range findings {
			fmt.Fprintf(&sb, "- CVSS %.1f  %s at %s\n", f.CVSS, f.Type, f.Endpoint)
		}
	}

	sb.WriteString(`
Write a concise executive summary (3-5 sentences) for a security report.
Cover: overall risk level, most critical finding, recommended immediate action.
Respond with ONLY the summary text — no JSON, no CRENÇA/OBJETIVO blocks.`)

	return sb.String()
}

func truncateURL(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
