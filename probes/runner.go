package probes

import (
	"fmt"
	"time"

	"github.com/user/vantage/core"
)

// probeRegistry maps hypothesis types to the probe that handles them.
var probeRegistry = map[string]Probe{
	// Phase 2 probes
	"sqli_surface":            &SQLiProbe{},
	"exposed_admin":           &AuthProbe{},
	"auth_bypass_surface":     &AuthProbe{},
	"header_misconfiguration": &HeadersProbe{},
	// Phase 2 / v0.8 dense probes
	"xss_surface":             &XSSProbe{},
	"lfi_surface":             &LFIProbe{},
	"path_traversal":          &LFIProbe{},
	"upload_surface":          &UploadProbe{},
	"api_surface":             &APIProbe{},
	"idor_surface":            &APIProbe{},
	"wordpress_surface":       &WordPressProbe{},
}

// nextStepsFor returns suggested next-step commands for a confirmed finding.
var nextStepsFor = map[string]func(string) []string{
	"sqli_surface":            nextStepsSQLi,
	"exposed_admin":           nextStepsAuth,
	"auth_bypass_surface":     nextStepsAuth,
	"header_misconfiguration": nextStepsHeaders,
	"xss_surface":             nextStepsXSS,
	"lfi_surface":             nextStepsLFI,
	"path_traversal":          nextStepsLFI,
	"upload_surface":          nextStepsUpload,
	"api_surface":             nextStepsAPI,
	"idor_surface":            nextStepsAPI,
	"wordpress_surface":       nextStepsWordPress,
}

// ProbeRunner selects and executes probes against FVO-ranked hypotheses.
type ProbeRunner struct {
	sess      *core.Session
	bus       *core.IntelligenceBus
	cvss      *core.CVSSScorer
	cveCache  *core.CVECache // nil if NVD enrichment is disabled
	executor  *ProbeExecutor
	verbose   bool
	dryRun    bool
	maxProbes int
}

// NewProbeRunner creates a runner for the current session.
// rps is the global rate limit (requests/sec); 0 means unlimited.
// CVE enrichment is attempted automatically; failures are silent.
func NewProbeRunner(sess *core.Session, bus *core.IntelligenceBus, verbose, dryRun bool, rps ...float64) *ProbeRunner {
	var cveCache *core.CVECache
	if !dryRun {
		if c, err := core.NewCVECache(sess.WorkspaceDir, ""); err == nil {
			cveCache = c
		}
	}
	rate := 0.0
	if len(rps) > 0 {
		rate = rps[0]
	}
	return &ProbeRunner{
		sess:      sess,
		bus:       bus,
		cvss:      core.NewCVSSScorer(),
		cveCache:  cveCache,
		executor:  NewProbeExecutorWithRate(sess, rate),
		verbose:   verbose,
		dryRun:    dryRun,
		maxProbes: 10,
	}
}

// Run iterates over sorted hypotheses and runs the appropriate probe for each.
func (r *ProbeRunner) Run() error {
	hypotheses := r.bus.SortedHypotheses()
	attempted := 0

	for i := range hypotheses {
		h := hypotheses[i]
		if h.Probed {
			continue
		}
		probe, ok := probeRegistry[h.Type]
		if !ok {
			// No probe registered for this type yet.
			continue
		}
		if attempted >= r.maxProbes {
			fmt.Printf("  [~] Max probes (%d) reached — stopping\n", r.maxProbes)
			break
		}
		attempted++

		r.runOne(h, probe)
	}

	if attempted == 0 {
		fmt.Println("  [~] No hypotheses with registered probes")
		return nil
	}

	// Persist findings.
	return r.sess.SaveJSON("findings.json", r.sess.Findings)
}

func (r *ProbeRunner) runOne(h core.Hypothesis, probe Probe) {
	fmt.Printf("  [probe] %-25s → %s\n", probe.Name(), h.Endpoint)

	if r.dryRun {
		fmt.Println("         [dry-run] skipped")
		r.markProbed(h.ID)
		return
	}

	result, err := probe.Run(r.sess, h, r.executor)
	r.markProbed(h.ID)

	if err != nil {
		fmt.Printf("         [!] error: %v\n", err)
		return
	}

	// WAF escalation: emit event so IntelligenceBus adjusts the StealthProfile.
	if result.Anomaly == core.AnomalyWAFBlock {
		fmt.Printf("         [!] WAF block detected — escalating profile\n")
		r.bus.Emit(core.Event{
			Type:     core.EventWAFEscalation,
			Endpoint: h.Endpoint,
			Evidence: result.Evidence,
			Source:   "probe",
		})
	}

	status := "✗ unconfirmed"
	if result.Confirmed {
		status = "✓ CONFIRMED"
	}
	fmt.Printf("         %s  %s\n", status, result.Evidence)

	finding := r.buildFinding(h, result)
	r.sess.Findings = append(r.sess.Findings, finding)

	if result.Confirmed && r.verbose && result.RawOutput != "" {
		fmt.Printf("         evidence: %s\n", result.RawOutput)
	}
}

// buildFinding creates a Finding from a probe result, applying CVSS scoring
// and optional NVD CVE enrichment.
func (r *ProbeRunner) buildFinding(h core.Hypothesis, res Result) core.Finding {
	cvssScore, cvssVector := r.cvss.Score(h.Type)

	var nextSteps []string
	if fn, ok := nextStepsFor[h.Type]; ok {
		nextSteps = fn(h.Endpoint)
	}

	f := core.Finding{
		ID:         core.NewFindingID(h.Type, h.Endpoint),
		Type:       h.Type,
		Endpoint:   h.Endpoint,
		Confirmed:  res.Confirmed,
		Evidence:   res.Evidence,
		CVSS:       cvssScore,
		CVSSVector: cvssVector,
		NextSteps:  nextSteps,
		CreatedAt:  time.Now(),
	}

	// Enrich confirmed findings with NVD CVE data (best-effort, non-blocking).
	if res.Confirmed && r.cveCache != nil {
		technology := fingerprintTech(r.sess)
		r.cveCache.EnrichFinding(&f, technology)
		if r.verbose && len(f.CVEIDs) > 0 {
			fmt.Printf("         CVEs: %s\n", joinStrings(f.CVEIDs, ", "))
		}
	}

	return f
}

// fingerprintTech extracts the primary technology string from the session fingerprint.
func fingerprintTech(sess *core.Session) string {
	if sess.Fingerprint == nil || len(sess.Fingerprint.Technologies) == 0 {
		return ""
	}
	t := sess.Fingerprint.Technologies[0]
	if t.Version != "" {
		return t.Name + " " + t.Version
	}
	return t.Name
}

func joinStrings(ss []string, sep string) string {
	result := ""
	for i, s := range ss {
		if i > 0 {
			result += sep
		}
		result += s
	}
	return result
}

// RunSingle executes one probe for the given hypothesis and returns
// (confirmed, evidence, anomaly). Used as a core.ProbeFunc callback
// by the ReasoningCore so the probes/ package is not imported by core/.
func (r *ProbeRunner) RunSingle(h core.Hypothesis) (confirmed bool, evidence, anomaly string) {
	probe, ok := probeRegistry[h.Type]
	if !ok {
		return false, "no probe registered for " + h.Type, core.AnomalyNeutral
	}
	if r.dryRun {
		return false, "[dry-run]", core.AnomalyNeutral
	}
	result, err := probe.Run(r.sess, h, r.executor)
	if err != nil {
		return false, err.Error(), core.AnomalyNeutral
	}
	if result.Anomaly == core.AnomalyWAFBlock {
		r.bus.Emit(core.Event{
			Type:     core.EventWAFEscalation,
			Endpoint: h.Endpoint,
			Evidence: result.Evidence,
			Source:   "reasoning",
		})
	}
	// Persist the finding to the session.
	finding := r.buildFinding(h, result)
	r.sess.Findings = append(r.sess.Findings, finding)
	return result.Confirmed, result.Evidence, result.Anomaly
}

// markProbed sets Probed=true on the hypothesis with the given ID.
func (r *ProbeRunner) markProbed(id string) {
	for i := range r.sess.Hypotheses {
		if r.sess.Hypotheses[i].ID == id {
			r.sess.Hypotheses[i].Probed = true
			return
		}
	}
}
