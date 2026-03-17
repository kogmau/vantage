package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/user/vantage/core"
	"github.com/user/vantage/llm"
	"github.com/user/vantage/probes"
	"github.com/user/vantage/recon"
	"github.com/user/vantage/report"
)

var (
	flagMode   string
	flagResume bool
	flagDryRun bool
)

var scanCmd = &cobra.Command{
	Use:   "scan <target>",
	Short: "Scan a target for attack surface",
	Long: `Runs the full VANTAGE pipeline against a target:
  Phase 1a  Infrastructure profiling (CDN/WAF detection, origin IP)
  Phase 1b  Reconnaissance (ZAP, fingerprint, crawl, OSINT)
  Phase 1c  Intelligence Bus (FVO-ranked hypotheses)
  Phase 2   Probe layer (non-destructive confirmation + CVSS scoring)
  Phase 3   Reasoning Core (LLM-guided chaining)  — v0.5
  Phase 4   Report generation (HTML deliverable)   — v0.7`,
	Args: cobra.ExactArgs(1),
	RunE: runScan,
}

func init() {
	scanCmd.Flags().StringVar(&flagMode, "mode", "full", "scan mode: full|recon|probe")
	scanCmd.Flags().BoolVar(&flagResume, "resume", false, "resume existing session for target")
	scanCmd.Flags().BoolVar(&flagDryRun, "dry-run", false, "simulate without sending requests")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	target := args[0]

	logLevel := slog.LevelInfo
	if flagVerbose {
		logLevel = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	slog.Info("starting scan", "target", target, "mode", flagMode, "dry_run", flagDryRun)

	sess, err := core.NewSession(target, flagOutput, flagResume)
	if err != nil {
		return fmt.Errorf("session init failed: %w", err)
	}

	fmt.Printf("[+] Session: %s\n", sess.WorkspaceDir)
	fmt.Printf("[+] Target:  %s\n", sess.Target)
	if flagDryRun {
		fmt.Println("[~] Dry-run mode — no requests will be sent")
		injectDryRunState(sess)
	}

	// ── Phase 1a: Infrastructure Profiling ───────────────────────────────────
	if flagMode == "full" || flagMode == "recon" {
		profiler, err := core.NewInfrastructureProfiler(sess, flagVerbose, flagDryRun)
		if err != nil {
			slog.Warn("infra profiler init failed", "err", err)
		} else {
			if _, err := profiler.Run(); err != nil {
				slog.Warn("infra profiling had errors", "err", err)
			}
		}
	}

	// ── Phase 1b: Reconnaissance ─────────────────────────────────────────────
	if flagMode == "full" || flagMode == "recon" {
		fmt.Println("\n[*] Phase 1b: Reconnaissance")
		runner := recon.NewRunner(sess, flagVerbose, flagDryRun)
		if err := runner.Run(); err != nil {
			slog.Warn("recon phase had errors", "err", err)
		}
	}

	// ── Phase 1c: Intelligence Bus ───────────────────────────────────────────
	var bus *core.IntelligenceBus
	if flagMode == "full" || flagMode == "recon" {
		fmt.Println("\n[*] Phase 1c: Intelligence Bus")
		bus = core.NewIntelligenceBus(sess)
		bus.IngestZAPAlerts(sess.ZAPAlerts)
		bus.AnalyzeEndpoints()
		bus.AnalyzeFingerprint()
		bus.PrintHypotheses()

		if err := sess.SaveJSON("hypotheses.json", sess.Hypotheses); err != nil {
			slog.Warn("failed to save hypotheses", "err", err)
		}
	}

	// ── Phase 2: Probe Layer ─────────────────────────────────────────────────
	if flagMode == "full" || flagMode == "probe" {
		fmt.Println("\n[*] Phase 2: Probe Layer")

		// When running --mode probe on a resumed session, rebuild the bus from state.
		if bus == nil {
			bus = core.NewIntelligenceBus(sess)
		}

		probeRunner := probes.NewProbeRunner(sess, bus, flagVerbose, flagDryRun, flagRateLimit)
		if err := probeRunner.Run(); err != nil {
			slog.Warn("probe phase had errors", "err", err)
		}

		// Print confirmed findings.
		confirmed := confirmedFindings(sess)
		if len(confirmed) > 0 {
			fmt.Printf("\n  [+] Confirmed findings (%d):\n", len(confirmed))
			cvss := core.NewCVSSScorer()
			for _, f := range confirmed {
				score, _ := cvss.Score(f.Type)
				fmt.Printf("  [CVSS %4.1f] %-28s → %s\n", score, f.Type, f.Endpoint)
				fmt.Printf("              %s\n", f.Evidence)
				for _, ns := range f.NextSteps {
					fmt.Printf("              next: %s\n", ns)
				}
			}
		}
	}

	// ── Phase 3: Reasoning Core (LLM-guided chaining) ────────────────────────
	if flagMode == "full" {
		// Resolve API keys: --groq-keys flag > --llm-key flag > env vars.
		groqKeys := llm.ResolveKeys(flagGroqKeys)
		if len(groqKeys) == 0 && flagLLMKey != "" {
			groqKeys = []string{flagLLMKey}
		}

		llmClient := llm.NewClient(groqKeys)
		if !llmClient.Available() {
			fmt.Println("\n[~] Phase 3 skipped — no Groq API keys configured")
			fmt.Println("    Set GROQ_API_KEY or use --groq-keys to enable LLM reasoning.")
		} else {
			if bus == nil {
				bus = core.NewIntelligenceBus(sess)
			}
			fm := core.NewFailureMemory(sess.WorkspaceDir)
			probeRunner := probes.NewProbeRunner(sess, bus, flagVerbose, flagDryRun, flagRateLimit)

			rc := core.NewReasoningCore(
				sess,
				bus,
				fm,
				llmClient,
				probeRunner.RunSingle,
				flagMaxIter,
			)
			if err := rc.Run(); err != nil {
				slog.Warn("reasoning core error", "err", err)
			}
		}
	}

	// ── Persist final session state ───────────────────────────────────────────
	if err := sess.Save(); err != nil {
		return fmt.Errorf("failed to save session: %w", err)
	}

	// ── Phase 4: Report generation ────────────────────────────────────────────
	if reportPath, err := report.Build(sess); err != nil {
		slog.Warn("report generation failed", "err", err)
	} else {
		fmt.Printf("\n[+] Report:  %s\n", reportPath)
	}

	fmt.Printf("\n[+] Session saved: %s\n", sess.WorkspaceDir)
	printSessionSummary(sess)

	return nil
}

func confirmedFindings(sess *core.Session) []core.Finding {
	var out []core.Finding
	for _, f := range sess.Findings {
		if f.Confirmed {
			out = append(out, f)
		}
	}
	return out
}

func printSessionSummary(sess *core.Session) {
	fmt.Println("\n[+] Summary:")
	fmt.Printf("    Endpoints:    %d\n", len(sess.Endpoints))
	fmt.Printf("    Hypotheses:   %d\n", len(sess.Hypotheses))
	confirmed := 0
	for _, f := range sess.Findings {
		if f.Confirmed {
			confirmed++
		}
	}
	fmt.Printf("    Findings:     %d (%d confirmed)\n", len(sess.Findings), confirmed)
}

// injectDryRunState populates the session with synthetic endpoints, hypotheses,
// and confirmed findings so the full pipeline (chain, LLM, report) can be
// exercised end-to-end without sending any live requests.
func injectDryRunState(sess *core.Session) {
	target := sess.Target

	// Synthetic endpoints.
	sess.Endpoints = append(sess.Endpoints,
		core.Endpoint{URL: target + "/search?q=test", Method: "GET", Source: "dry-run"},
		core.Endpoint{URL: target + "/admin/login", Method: "GET", Source: "dry-run"},
		core.Endpoint{URL: target + "/api/v1/users/1", Method: "GET", Source: "dry-run"},
	)

	// Synthetic hypotheses.
	cvss := core.NewCVSSScorer()
	for _, h := range []struct{ htype, endpoint string }{
		{"sqli_surface", target + "/search?q=test"},
		{"exposed_admin", target + "/admin/login"},
		{"xss_surface", target + "/search?q=test"},
		{"api_surface", target + "/api/v1/users/1"},
		{"header_misconfiguration", target + "/"},
	} {
		score, _ := cvss.Score(h.htype)
		sess.Hypotheses = append(sess.Hypotheses, core.Hypothesis{
			ID:       core.NewHypothesisID(h.htype, h.endpoint),
			Type:     h.htype,
			Endpoint: h.endpoint,
			FVO:      score * 0.9,
			Source:   "dry-run",
		})
	}

	// Synthetic confirmed finding (triggers chain + report).
	sess.Findings = append(sess.Findings, core.Finding{
		ID:        core.NewFindingID("sqli_surface", target+"/search?q=test"),
		Type:      "sqli_surface",
		Endpoint:  target + "/search?q=test",
		Confirmed: true,
		Evidence:  "[dry-run] SQL syntax error near 'test'",
		CVSS:      9.8,
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	// Mark sqli hypothesis probed.
	for i := range sess.Hypotheses {
		if sess.Hypotheses[i].Type == "sqli_surface" {
			sess.Hypotheses[i].Probed = true
		}
	}

	fmt.Printf("    [dry-run] injected %d endpoints, %d hypotheses, 1 confirmed finding\n",
		len(sess.Endpoints), len(sess.Hypotheses))
}
