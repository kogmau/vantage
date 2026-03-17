package core

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/user/vantage/llm"
)

// ProbeFunc is a callback executed by the reasoning core to run a single probe.
// Using a callback breaks the core→probes→core import cycle.
// Returns: confirmed=true if the finding is validated, evidence string, anomaly label.
type ProbeFunc func(h Hypothesis) (confirmed bool, evidence, anomaly string)

// ReasoningState represents the current phase of the reasoning loop.
type ReasoningState string

const (
	StatePlan    ReasoningState = "PLAN"
	StateProbe   ReasoningState = "PROBE"
	StateReflect ReasoningState = "REFLECT"
	StateChain   ReasoningState = "CHAIN"
	StateGate    ReasoningState = "GATE"
	StateReport  ReasoningState = "REPORT"
	StateDone    ReasoningState = "DONE"
)

// ReasoningCore orchestrates the PLAN→PROBE→REFLECT→CHAIN→GATE→REPORT→DONE loop.
type ReasoningCore struct {
	sess      *Session
	bus       *IntelligenceBus
	fm        *FailureMemory
	llm       *llm.Client
	probe     ProbeFunc
	cvss      *CVSSScorer
	maxIter   int
	state     ReasoningState
	iteration int

	// reasoning.log writer
	logFile *os.File
}

// NewReasoningCore constructs the core with all dependencies injected.
func NewReasoningCore(
	sess *Session,
	bus *IntelligenceBus,
	fm *FailureMemory,
	client *llm.Client,
	probeFunc ProbeFunc,
	maxIter int,
) *ReasoningCore {
	return &ReasoningCore{
		sess:    sess,
		bus:     bus,
		fm:      fm,
		llm:     client,
		probe:   probeFunc,
		cvss:    NewCVSSScorer(),
		maxIter: maxIter,
		state:   StatePlan,
	}
}

// Run executes the reasoning loop until DONE or maxIter is reached.
func (rc *ReasoningCore) Run() error {
	// Open reasoning.log for DeepSeek-R1 <think> traces.
	logPath := filepath.Join(rc.sess.WorkspaceDir, "reasoning.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		slog.Warn("cannot open reasoning.log", "err", err)
	} else {
		rc.logFile = f
		defer f.Close()
	}

	fmt.Println("\n[*] Phase 3: Reasoning Core (ReACT v2.1)")
	fmt.Printf("    LLM: %s  |  max-iter: %d\n", llm.DefaultModel, rc.maxIter)

	for rc.iteration = 1; rc.iteration <= rc.maxIter && rc.state != StateDone; rc.iteration++ {
		fmt.Printf("\n  [iter %d/%d] state=%s\n", rc.iteration, rc.maxIter, rc.state)

		switch rc.state {
		case StatePlan:
			if err := rc.stepPlan(); err != nil {
				slog.Warn("plan step error", "iter", rc.iteration, "err", err)
			}
		case StateProbe:
			rc.stepProbe()
			rc.state = StateReflect
		case StateReflect:
			rc.stepReflect()
		case StateChain:
			if err := rc.stepChain(); err != nil {
				slog.Warn("chain step error", "iter", rc.iteration, "err", err)
				rc.state = StatePlan
			}
		case StateGate:
			rc.stepGate()
		case StateReport:
			if err := rc.stepReport(); err != nil {
				slog.Warn("report step error", "iter", rc.iteration, "err", err)
			}
			rc.state = StateDone
		}
	}

	if rc.state != StateDone {
		fmt.Printf("\n  [!] max-iter (%d) reached — forcing report\n", rc.maxIter)
		_ = rc.stepReport()
	}

	_ = rc.fm.Save()
	_ = rc.sess.Save()
	return nil
}

// ── State handlers ─────────────────────────────────────────────────────────────

func (rc *ReasoningCore) stepPlan() error {
	hyps := rc.buildHypSummaries()
	findings := rc.buildFindingSummaries()

	// Inject failure memory every 6 iterations or when non-empty.
	var failBlock string
	if rc.iteration%6 == 0 || len(rc.fm.Records) > 0 {
		failBlock = rc.fm.BuildContextBlock(8)
	}

	stealthName := "NONE"
	if rc.sess.ActiveStealthProfile != nil {
		stealthName = rc.sess.ActiveStealthProfile.Name
	}
	wafVendor := ""
	if rc.sess.InfraProfile != nil {
		wafVendor = rc.sess.InfraProfile.WAFVendor
	}

	userPrompt := llm.BuildPlanPrompt(
		rc.sess.Target,
		stealthName,
		wafVendor,
		rc.iteration,
		hyps,
		findings,
		failBlock,
	)

	resp, err := rc.llm.Chat(llm.SystemPrompt(), userPrompt)
	if err != nil {
		return fmt.Errorf("LLM call: %w", err)
	}
	rc.writeThinkLog(resp.Think)

	decision, err := llm.ParseDecision(resp.Content)
	if err != nil {
		slog.Warn("parse decision failed", "err", err, "content", truncateStr(resp.Content, 200))
		rc.state = StatePlan
		return nil
	}

	if decision.Belief != "" {
		fmt.Printf("    CRENÇA:   %s\n", truncateStr(decision.Belief, 120))
	}
	if decision.Objective != "" {
		fmt.Printf("    OBJETIVO: %s\n", truncateStr(decision.Objective, 120))
	}
	fmt.Printf("    action=%s  hyp=%s\n", decision.Action, decision.SelectedHypothesis)

	switch decision.Action {
	case "probe_next":
		if decision.SelectedHypothesis == "" {
			slog.Warn("probe_next with no hypothesis — staying in PLAN")
			return nil
		}
		// Find and mark hypothesis as pending probe.
		found := false
		for i := range rc.sess.Hypotheses {
			if rc.sess.Hypotheses[i].ID == decision.SelectedHypothesis {
				found = true
				break
			}
		}
		if !found {
			slog.Warn("selected hypothesis not found", "id", decision.SelectedHypothesis)
			return nil
		}
		rc.sess.PendingHypothesisID = decision.SelectedHypothesis
		rc.state = StateProbe

	case "chain":
		if decision.ChainHypothesis == nil {
			slog.Warn("chain action with no chain_hypothesis")
			return nil
		}
		rc.applyChainProposal(decision.ChainHypothesis)
		rc.state = StatePlan // re-plan after adding new hypothesis

	case "report":
		rc.state = StateReport

	case "gate_required":
		fmt.Printf("    [GATE] %s\n", decision.GateReason)
		rc.sess.GateReason = decision.GateReason
		rc.sess.GateHypothesisID = decision.SelectedHypothesis
		rc.state = StateGate
	}

	return nil
}

func (rc *ReasoningCore) stepProbe() {
	id := rc.sess.PendingHypothesisID
	if id == "" {
		rc.state = StatePlan
		return
	}

	var hyp *Hypothesis
	for i := range rc.sess.Hypotheses {
		if rc.sess.Hypotheses[i].ID == id {
			hyp = &rc.sess.Hypotheses[i]
			break
		}
	}
	if hyp == nil {
		slog.Warn("pending hypothesis not found", "id", id)
		rc.state = StatePlan
		return
	}

	// Skip if failure memory says so.
	if rc.fm.ShouldSkip(hyp.Type, hyp.Endpoint, 2) {
		fmt.Printf("    [SKIP] failure memory: %s @ %s\n", hyp.Type, truncateStr(hyp.Endpoint, 60))
		hyp.Probed = true
		rc.state = StatePlan
		return
	}

	fmt.Printf("    [PROBE] %s @ %s\n", hyp.Type, truncateStr(hyp.Endpoint, 60))
	hyp.Probed = true

	confirmed, evidence, anomaly := rc.probe(*hyp)

	if confirmed {
		score, _ := rc.cvss.Score(hyp.Type)
		f := Finding{
			ID:        NewFindingID(hyp.Type, hyp.Endpoint),
			Type:      hyp.Type,
			Endpoint:  hyp.Endpoint,
			Confirmed: true,
			Evidence:  evidence,
			CVSS:      score,
		}
		rc.sess.Findings = append(rc.sess.Findings, f)
		fmt.Printf("    [CONFIRMED] CVSS %.1f — %s\n", score, truncateStr(evidence, 80))
		rc.sess.LastConfirmedFindingID = f.ID

		// Add to attack chain.
		rc.sess.AttackChain = append(rc.sess.AttackChain, ChainNode{
			ID:        f.ID,
			ParentID:  hyp.ParentID,
			Type:      hyp.Type,
			Endpoint:  hyp.Endpoint,
			FVO:       hyp.FVO,
			Confirmed: true,
		})
	} else {
		rc.fm.Record(hyp.Type, hyp.Endpoint, anomaly, "probe returned false")
		fmt.Printf("    [UNCONFIRMED] anomaly=%s\n", anomaly)
	}
}

func (rc *ReasoningCore) stepReflect() {
	// Simple heuristic: if last probe confirmed a finding, consider chaining.
	if rc.sess.LastConfirmedFindingID != "" {
		rc.state = StateChain
	} else {
		rc.state = StatePlan
	}
	rc.sess.LastConfirmedFindingID = "" // consume
}

func (rc *ReasoningCore) stepChain() error {
	// Find the most recent confirmed finding.
	var latest *Finding
	for i := len(rc.sess.Findings) - 1; i >= 0; i-- {
		if rc.sess.Findings[i].Confirmed {
			latest = &rc.sess.Findings[i]
			break
		}
	}
	if latest == nil {
		rc.state = StatePlan
		return nil
	}

	// Step 1: deterministic CHAIN_MAP expansion (always runs, free).
	ce := NewChainEngine(rc.sess, rc.bus)
	added := ce.Expand(*latest)
	if added > 0 {
		fmt.Printf("    [CHAIN_MAP] +%d derived hypotheses from %s\n", added, latest.Type)
	}

	// Step 2: LLM proposes one additional hypothesis (endpoint-specific reasoning).
	fs := llm.FindingSummary{
		Type:     latest.Type,
		Endpoint: latest.Endpoint,
		Evidence: latest.Evidence,
		CVSS:     latest.CVSS,
	}
	resp, err := rc.llm.Chat(llm.SystemPrompt(), llm.BuildChainPrompt(fs, rc.sess.Target))
	if err != nil {
		return fmt.Errorf("LLM chain call: %w", err)
	}
	rc.writeThinkLog(resp.Think)

	decision, err := llm.ParseDecision(resp.Content)
	if err != nil {
		rc.state = StatePlan
		return nil
	}

	switch decision.Action {
	case "chain":
		if decision.ChainHypothesis != nil {
			rc.applyChainProposal(decision.ChainHypothesis)
			fmt.Printf("    [CHAIN_LLM] new hypothesis: %s @ %s  Δfvo=%.1f\n",
				decision.ChainHypothesis.Type,
				truncateStr(decision.ChainHypothesis.Endpoint, 60),
				decision.ChainHypothesis.FVODelta)
		}
	case "report":
		rc.state = StateReport
		return nil
	}

	rc.state = StatePlan
	return nil
}

func (rc *ReasoningCore) stepGate() {
	fmt.Printf("\n  [!] GATE REQUIRED — human authorization needed:\n      %s\n", rc.sess.GateReason)
	fmt.Printf("      Hypothesis: %s\n", rc.sess.GateHypothesisID)
	fmt.Printf("      Re-run with authorization to continue past this gate.\n")
	rc.state = StateDone // pause until next run
}

func (rc *ReasoningCore) stepReport() error {
	fmt.Println("\n  [*] Generating executive summary…")

	findings := rc.buildFindingSummaries()
	probedCount := 0
	for _, h := range rc.sess.Hypotheses {
		if h.Probed {
			probedCount++
		}
	}

	resp, err := rc.llm.Chat(
		llm.SystemPrompt(),
		llm.BuildReportPrompt(rc.sess.Target, findings, probedCount, len(rc.sess.Hypotheses)),
	)
	if err != nil {
		return fmt.Errorf("LLM report call: %w", err)
	}
	rc.writeThinkLog(resp.Think)

	summary := strings.TrimSpace(resp.Content)
	rc.sess.ExecutiveSummary = summary

	fmt.Println("\n  ── EXECUTIVE SUMMARY ──────────────────────────────────────────")
	fmt.Println(summary)
	fmt.Println("  ────────────────────────────────────────────────────────────────")

	// Save summary to disk.
	summaryPath := filepath.Join(rc.sess.WorkspaceDir, "executive_summary.txt")
	_ = os.WriteFile(summaryPath, []byte(summary+"\n"), 0o644)

	return nil
}

// ── Helpers ────────────────────────────────────────────────────────────────────

func (rc *ReasoningCore) buildHypSummaries() []llm.HypothesisSummary {
	out := make([]llm.HypothesisSummary, 0, len(rc.sess.Hypotheses))
	for _, h := range rc.sess.Hypotheses {
		out = append(out, llm.HypothesisSummary{
			ID:       h.ID,
			FVO:      h.FVO,
			Type:     h.Type,
			Endpoint: h.Endpoint,
			Probed:   h.Probed,
		})
	}
	return out
}

func (rc *ReasoningCore) buildFindingSummaries() []llm.FindingSummary {
	var out []llm.FindingSummary
	for _, f := range rc.sess.Findings {
		if f.Confirmed {
			out = append(out, llm.FindingSummary{
				Type:     f.Type,
				Endpoint: f.Endpoint,
				Evidence: f.Evidence,
				CVSS:     f.CVSS,
			})
		}
	}
	return out
}

func (rc *ReasoningCore) applyChainProposal(cp *llm.ChainProposal) {
	// Clamp FVO delta.
	delta := cp.FVODelta
	if delta > 3.0 {
		delta = 3.0
	} else if delta < -3.0 {
		delta = -3.0
	}

	// Base FVO: inherit from latest confirmed finding CVSS, modified by delta.
	baseFVO := 7.0
	for _, f := range rc.sess.Findings {
		if f.Confirmed && f.CVSS > baseFVO {
			baseFVO = f.CVSS
		}
	}
	newFVO := clampFVO(baseFVO + delta)

	// Determine parent hypothesis ID.
	parentID := ""
	for i := len(rc.sess.Hypotheses) - 1; i >= 0; i-- {
		if rc.sess.Hypotheses[i].Probed {
			parentID = rc.sess.Hypotheses[i].ID
			break
		}
	}

	hyp := Hypothesis{
		ID:       NewHypothesisID(cp.Type, cp.Endpoint),
		Type:     cp.Type,
		Endpoint: cp.Endpoint,
		FVO:      newFVO,
		Source:   "chain",
		ParentID: parentID,
	}
	rc.bus.AddHypothesis(hyp)
}

func (rc *ReasoningCore) writeThinkLog(think string) {
	if rc.logFile == nil || think == "" {
		return
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	fmt.Fprintf(rc.logFile, "\n=== iter=%d  %s ===\n%s\n", rc.iteration, ts, think)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
