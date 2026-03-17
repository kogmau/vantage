package core

// CVSSScorer returns deterministic CVSS v3.1 base scores for known hypothesis types.
type CVSSScorer struct{}

// NewCVSSScorer returns a scorer instance.
func NewCVSSScorer() *CVSSScorer { return &CVSSScorer{} }

// cvssEntry holds the base score and CVSS v3.1 vector for a surface type.
type cvssEntry struct {
	Score  float64
	Vector string
}

// surfaceCVSS maps hypothesis types to CVSS v3.1 base vectors.
// Scores follow the spec exactly.
var surfaceCVSS = map[string]cvssEntry{
	"sqli_surface":            {9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	"auth_bypass_surface":     {8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	"upload_surface":          {8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
	"lfi_surface":             {7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
	"xss_surface":             {6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
	"exposed_admin":           {5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	"header_misconfiguration": {5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
	"wordpress_surface":       {7.2, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
	"api_surface":             {6.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
	"rce_surface":             {9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	"cve_lookup_trigger":      {5.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	"log_poisoning_rce":       {9.0, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
}

// Score returns the CVSS base score and vector string for a hypothesis type.
// Returns (0, "") for unknown types.
func (s *CVSSScorer) Score(hypothesisType string) (score float64, vector string) {
	if e, ok := surfaceCVSS[hypothesisType]; ok {
		return e.Score, e.Vector
	}
	return 0, ""
}
