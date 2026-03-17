package core

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/user/vantage/data"
)

// Anomaly type constants returned by AnomalyDetector.Analyze.
const (
	AnomalyFatal    = "fatal"     // network error or connection failure
	AnomalyWAFBlock = "waf_block" // blocked by WAF / CDN challenge
	AnomalyExpected = "expected"  // vulnerability signal found
	AnomalyNeutral  = "neutral"   // no significant signal
)

// AnomalyResult is the classification of a single probe response.
type AnomalyResult struct {
	Type    string // one of AnomalyFatal | AnomalyWAFBlock | AnomalyExpected | AnomalyNeutral
	Pattern string // the pattern that triggered this classification
}

// anomalyProfile holds per-probe-type pattern lists.
type anomalyProfile struct {
	Expected  []string `json:"expected"`
	Anomalous []string `json:"anomalous"`
	Fatal     []string `json:"fatal"`
}

// AnomalyDetector classifies probe responses using embedded JSON profiles.
type AnomalyDetector struct {
	profiles map[string]*anomalyProfile
}

// NewAnomalyDetector loads all embedded anomaly profiles.
func NewAnomalyDetector() (*AnomalyDetector, error) {
	sources := map[string][]byte{
		"sqli":    data.SQLiProfile,
		"auth":    data.AuthProfile,
		"headers": data.HeadersProfile,
	}

	d := &AnomalyDetector{profiles: make(map[string]*anomalyProfile, len(sources))}
	for name, raw := range sources {
		var p anomalyProfile
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("anomaly profile %q: %w", name, err)
		}
		d.profiles[name] = &p
	}
	return d, nil
}

// Analyze classifies a probe response.
//
//   probeType  — "sqli" | "auth" | "headers"
//   body       — full response body
//   statusCode — HTTP status (0 = unknown)
//   probeErr   — non-nil means the executor could not complete the request
//
// Priority: fatal > waf_block > expected > neutral.
func (d *AnomalyDetector) Analyze(probeType, body string, statusCode int, probeErr error) AnomalyResult {
	// Network-level error → check fatal patterns on the error message.
	if probeErr != nil {
		msg := strings.ToLower(probeErr.Error())
		if r := d.matchCategory(probeType, "fatal", msg); r.Type != AnomalyNeutral {
			return AnomalyResult{Type: AnomalyFatal, Pattern: r.Pattern}
		}
		// Treat unknown executor errors as fatal too.
		return AnomalyResult{Type: AnomalyFatal, Pattern: probeErr.Error()}
	}

	lbody := strings.ToLower(body)

	// Fatal patterns in body (e.g. "connection refused" in curl output).
	if r := d.matchCategory(probeType, "fatal", lbody); r.Type != AnomalyNeutral {
		return AnomalyResult{Type: AnomalyFatal, Pattern: r.Pattern}
	}

	// WAF / anomalous patterns.
	if r := d.matchCategory(probeType, "anomalous", lbody); r.Type != AnomalyNeutral {
		return AnomalyResult{Type: AnomalyWAFBlock, Pattern: r.Pattern}
	}

	// Vulnerability signals.
	if r := d.matchCategory(probeType, "expected", lbody); r.Type != AnomalyNeutral {
		return AnomalyResult{Type: AnomalyExpected, Pattern: r.Pattern}
	}

	return AnomalyResult{Type: AnomalyNeutral}
}

func (d *AnomalyDetector) matchCategory(probeType, category, text string) AnomalyResult {
	p, ok := d.profiles[probeType]
	if !ok {
		return AnomalyResult{Type: AnomalyNeutral}
	}

	var patterns []string
	switch category {
	case "expected":
		patterns = p.Expected
	case "anomalous":
		patterns = p.Anomalous
	case "fatal":
		patterns = p.Fatal
	}

	for _, pat := range patterns {
		if matchAnomalyPattern(pat, text) {
			return AnomalyResult{Type: "matched", Pattern: pat}
		}
	}
	return AnomalyResult{Type: AnomalyNeutral}
}

// matchAnomalyPattern checks a single pattern against text.
// Patterns prefixed with "re:" are treated as regular expressions; others are
// case-insensitive substring matches (caller should lowercase text first).
func matchAnomalyPattern(pattern, text string) bool {
	if strings.HasPrefix(pattern, "re:") {
		re, err := regexp.Compile("(?i)" + pattern[3:])
		if err != nil {
			return false
		}
		return re.MatchString(text)
	}
	return strings.Contains(text, pattern)
}
