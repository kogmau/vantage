package probes

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/user/vantage/core"
)

// xssPayloads covers reflected XSS detection across common contexts.
var xssPayloads = []string{
	`"><script>alert(1)</script>`,
	`'><script>alert(1)</script>`,
	`<img src=x onerror=alert(1)>`,
	`javascript:alert(1)`,
	`<svg onload=alert(1)>`,
	`\"><img src=1 onerror=alert(1)>`,
	`<details open ontoggle=alert(1)>`,
}

// xssIndicators are fragments that appear in HTML when the payload was reflected
// without encoding — indicating confirmed XSS.
var xssIndicators = []string{
	"<script>alert(1)</script>",
	"onerror=alert(1)",
	"onload=alert(1)",
	"ontoggle=alert(1)",
	"onerror=alert(1)>",
	"javascript:alert(1)",
}

// XSSProbe detects reflected cross-site scripting via parameter injection.
type XSSProbe struct{}

func (p *XSSProbe) Name() string { return "xss_reflected" }

func (p *XSSProbe) Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error) {
	res := Result{ProbeType: p.Name(), Target: h.Endpoint}

	u, err := url.Parse(h.Endpoint)
	if err != nil {
		return res, fmt.Errorf("parse endpoint: %w", err)
	}
	params := u.Query()
	if len(params) == 0 {
		res.Anomaly = AnomalyNeutral
		return res, nil
	}

	for param := range params {
		for _, payload := range xssPayloads {
			testURL := injectParam(u, param, payload)
			body, statusCode, _ := ex.Fetch(testURL)

			if statusCode == 429 || statusCode == 403 {
				res.Anomaly = core.AnomalyWAFBlock
				res.Evidence = fmt.Sprintf("WAF block (HTTP %d) on param %q", statusCode, param)
				continue
			}

			if reflected, indicator := isReflected(body, payload); reflected {
				res.Confirmed = true
				res.Anomaly = core.AnomalyExpected
				res.Evidence = fmt.Sprintf("XSS reflected on param %q — indicator: %s", param, indicator)
				res.RawOutput = truncate(body, 400)
				return res, nil
			}
		}
	}

	if res.Anomaly == "" {
		res.Anomaly = AnomalyNeutral
	}
	return res, nil
}

// isReflected checks whether any unencoded XSS indicator appears in body.
func isReflected(body, payload string) (bool, string) {
	lower := strings.ToLower(body)
	_ = payload
	for _, ind := range xssIndicators {
		if strings.Contains(lower, strings.ToLower(ind)) {
			return true, ind
		}
	}
	return false, ""
}

func nextStepsXSS(endpoint string) []string {
	return []string{
		fmt.Sprintf("dalfox url '%s' --silence", endpoint),
		fmt.Sprintf("kxss < <(echo '%s')", endpoint),
	}
}
