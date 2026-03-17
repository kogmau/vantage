package core

import "testing"

func TestCVSSScorer_KnownTypes(t *testing.T) {
	scorer := NewCVSSScorer()

	cases := []struct {
		findingType string
		wantMinCVSS float64
	}{
		{"sqli_surface", 9.0},
		{"upload_surface", 8.0},
		{"auth_bypass_surface", 7.5},
		{"lfi_surface", 7.0},
		{"xss_surface", 5.0},
		{"exposed_admin", 4.0},
		{"header_misconfiguration", 4.0},
	}

	for _, tc := range cases {
		score, vector := scorer.Score(tc.findingType)
		if score < tc.wantMinCVSS {
			t.Errorf("%s: CVSS %.1f < expected minimum %.1f", tc.findingType, score, tc.wantMinCVSS)
		}
		if vector == "" {
			t.Errorf("%s: CVSS vector should not be empty", tc.findingType)
		}
	}
}

func TestCVSSScorer_UnknownType(t *testing.T) {
	scorer := NewCVSSScorer()
	score, _ := scorer.Score("nonexistent_type")
	// Unknown types should return a sensible default (not panic).
	if score < 0 || score > 10 {
		t.Errorf("unknown type score %.1f out of range [0,10]", score)
	}
}
