// Package report generates HTML security deliverables from a VANTAGE session.
package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/user/vantage/core"
)

//go:embed templates/report.html
var reportTemplate string

// ReportData is the view-model passed to the HTML template.
type ReportData struct {
	Target          string
	SessionID       string
	GeneratedAt     string
	RiskLevel       string
	RiskClass       string
	ConfirmedCount  int
	ProbedCount     int
	TotalHyps       int
	MaxCVSSStr      string
	MaxCVSSClass    string
	LLMCalls        int
	WAFInfo         string
	ExecutiveSummary string
	Findings        []core.Finding
	Hypotheses      []core.Hypothesis
	AttackChainASCII string
	InfraDetail     string
}

// Build generates the HTML report and writes it to workspaceDir/report.html.
// Returns the path of the written file.
func Build(sess *core.Session) (string, error) {
	data := buildData(sess)

	funcMap := template.FuncMap{
		"inc":      func(i int) int { return i + 1 },
		"truncate": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n-1] + "…"
		},
		"truncURL": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n-1] + "…"
		},
		"cvssClass": func(cvss float64) string {
			switch {
			case cvss >= 9.0:
				return "risk-critical"
			case cvss >= 7.0:
				return "risk-high"
			case cvss >= 4.0:
				return "risk-medium"
			case cvss > 0:
				return "risk-low"
			default:
				return "risk-info"
			}
		},
		"fvoClass": func(fvo float64) string {
			switch {
			case fvo >= 7.0:
				return "fvo-hot"
			case fvo >= 4.0:
				return "fvo-warm"
			default:
				return "fvo-cold"
			}
		},
		"fvoLabel": func(fvo float64) string {
			switch {
			case fvo >= 7.0:
				return "HOT"
			case fvo >= 4.0:
				return "WARM"
			default:
				return "COLD"
			}
		},
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(reportTemplate)
	if err != nil {
		return "", fmt.Errorf("parse template: %w", err)
	}

	outPath := filepath.Join(sess.WorkspaceDir, "report.html")
	f, err := os.Create(outPath)
	if err != nil {
		return "", fmt.Errorf("create report file: %w", err)
	}
	defer f.Close()

	if err := tmpl.Execute(f, data); err != nil {
		return "", fmt.Errorf("render template: %w", err)
	}

	return outPath, nil
}

func buildData(sess *core.Session) ReportData {
	// Collect confirmed findings (sorted by CVSS desc).
	var confirmed []core.Finding
	var maxCVSS float64
	for _, f := range sess.Findings {
		if f.Confirmed {
			confirmed = append(confirmed, f)
			if f.CVSS > maxCVSS {
				maxCVSS = f.CVSS
			}
		}
	}
	sortFindingsByCVSS(confirmed)

	// Probe count.
	probedCount := 0
	for _, h := range sess.Hypotheses {
		if h.Probed {
			probedCount++
		}
	}

	// Risk level.
	riskLevel, riskClass := riskFromCVSS(maxCVSS, len(confirmed))

	// Max CVSS string.
	maxCVSSStr := "N/A"
	maxCVSSClass := "risk-info"
	if maxCVSS > 0 {
		maxCVSSStr = fmt.Sprintf("%.1f", maxCVSS)
		maxCVSSClass = cvssClass(maxCVSS)
	}

	// WAF info.
	wafInfo := "None detected"
	if sess.InfraProfile != nil {
		if sess.InfraProfile.WAFVendor != "" {
			wafInfo = sess.InfraProfile.WAFVendor
		}
		if sess.InfraProfile.StealthProfile != "" && sess.InfraProfile.StealthProfile != "NONE" {
			wafInfo += " (" + sess.InfraProfile.StealthProfile + ")"
		}
	}

	// Infrastructure detail block.
	infraDetail := buildInfraDetail(sess)

	return ReportData{
		Target:           sess.Target,
		SessionID:        sess.ID,
		GeneratedAt:      time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		RiskLevel:        riskLevel,
		RiskClass:        riskClass,
		ConfirmedCount:   len(confirmed),
		ProbedCount:      probedCount,
		TotalHyps:        len(sess.Hypotheses),
		MaxCVSSStr:       maxCVSSStr,
		MaxCVSSClass:     maxCVSSClass,
		LLMCalls:         sess.LLMCallCount,
		WAFInfo:          wafInfo,
		ExecutiveSummary: sess.ExecutiveSummary,
		Findings:         confirmed,
		Hypotheses:       sess.Hypotheses,
		AttackChainASCII: RenderAttackChainASCII(sess.AttackChain),
		InfraDetail:      infraDetail,
	}
}

func buildInfraDetail(sess *core.Session) string {
	if sess.InfraProfile == nil {
		return ""
	}
	p := sess.InfraProfile
	var sb strings.Builder
	fmt.Fprintf(&sb, "Category:       %d  (%s)\n", p.Category, p.StealthProfile)
	if p.WAFVendor != "" {
		fmt.Fprintf(&sb, "WAF Vendor:     %s\n", p.WAFVendor)
	}
	if p.OriginIP != "" {
		verified := "unverified"
		if p.OriginIPVerified {
			verified = "verified (sim≥0.85)"
		}
		fmt.Fprintf(&sb, "Origin IP:      %s  [%s via %s]\n", p.OriginIP, verified, p.OriginIPSource)
	}
	if len(p.DetectionSignals) > 0 {
		fmt.Fprintf(&sb, "Signals:        %s\n", strings.Join(p.DetectionSignals, ", "))
	}
	if p.WAFTampers != "" {
		fmt.Fprintf(&sb, "WAF Tampers:    %s\n", p.WAFTampers)
	}
	return sb.String()
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func riskFromCVSS(maxCVSS float64, confirmedCount int) (level, class string) {
	if confirmedCount == 0 {
		return "Low", "risk-low"
	}
	switch {
	case maxCVSS >= 9.0:
		return "Critical", "risk-critical"
	case maxCVSS >= 7.0:
		return "High", "risk-high"
	case maxCVSS >= 4.0:
		return "Medium", "risk-medium"
	default:
		return "Low", "risk-low"
	}
}

func cvssClass(cvss float64) string {
	switch {
	case cvss >= 9.0:
		return "risk-critical"
	case cvss >= 7.0:
		return "risk-high"
	case cvss >= 4.0:
		return "risk-medium"
	case cvss > 0:
		return "risk-low"
	default:
		return "risk-info"
	}
}

func sortFindingsByCVSS(findings []core.Finding) {
	for i := 1; i < len(findings); i++ {
		for j := i; j > 0 && findings[j].CVSS > findings[j-1].CVSS; j-- {
			findings[j], findings[j-1] = findings[j-1], findings[j]
		}
	}
}
