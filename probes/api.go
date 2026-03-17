package probes

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/user/vantage/core"
)

// APIProbe detects IDOR and broken object-level authorization on JSON REST APIs.
// It tests numeric ID manipulation (±1, 0, 9999) and verbs (GET/PUT/DELETE on
// resources that should be user-scoped).
type APIProbe struct{}

func (p *APIProbe) Name() string { return "api_idor" }

func (p *APIProbe) Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error) {
	res := Result{ProbeType: p.Name(), Target: h.Endpoint}

	u, err := url.Parse(h.Endpoint)
	if err != nil {
		return res, fmt.Errorf("parse endpoint: %w", err)
	}

	// Probe 1: IDOR via path segment manipulation.
	if confirmed, evidence := probeIDOR(u, ex); confirmed {
		res.Confirmed = true
		res.Anomaly = core.AnomalyExpected
		res.Evidence = evidence
		return res, nil
	}

	// Probe 2: HTTP verb tampering (PUT/DELETE on read endpoints).
	if confirmed, evidence := probeVerbTamper(h.Endpoint, ex); confirmed {
		res.Confirmed = true
		res.Anomaly = core.AnomalyExpected
		res.Evidence = evidence
		return res, nil
	}

	// Probe 3: Mass assignment — send extra privileged fields in JSON body.
	if confirmed, evidence := probeMassAssignment(h.Endpoint, ex); confirmed {
		res.Confirmed = true
		res.Anomaly = core.AnomalyExpected
		res.Evidence = evidence
		return res, nil
	}

	res.Anomaly = AnomalyNeutral
	return res, nil
}

// probeIDOR looks for numeric IDs in the path and tries ±1, 0, 9999.
func probeIDOR(u *url.URL, ex *ProbeExecutor) (bool, string) {
	segments := strings.Split(u.Path, "/")
	for i, seg := range segments {
		var n int
		if _, err := fmt.Sscanf(seg, "%d", &n); err != nil || n == 0 {
			continue
		}
		// Try adjacent IDs.
		for _, alt := range []int{n - 1, n + 1, 0, 9999} {
			if alt < 0 {
				continue
			}
			newSegs := append(append([]string{}, segments[:i]...), fmt.Sprintf("%d", alt))
			newSegs = append(newSegs, segments[i+1:]...)
			testURL := *u
			testURL.Path = strings.Join(newSegs, "/")
			body, status, _ := ex.Fetch(testURL.String())
			if status == 200 && looksLikeData(body) {
				return true, fmt.Sprintf("IDOR: accessed ID %d (from %d) → HTTP 200 with data", alt, n)
			}
		}
		break // only first numeric segment
	}
	return false, ""
}

// probeVerbTamper sends HTTP DELETE/PUT to see if the server accepts unexpected verbs.
func probeVerbTamper(endpoint string, ex *ProbeExecutor) (bool, string) {
	for _, verb := range []string{"DELETE", "PUT", "PATCH"} {
		args := []string{"-s", "--max-time", "10", "-X", verb,
			"-w", "\n---VANTAGE_STATUS:%{http_code}", "-o", "/dev/null", endpoint}
		out, _ := ex.Run("curl", args)
		_, status := splitSentinel(out)
		// 2xx on a verb that should be restricted = BOLA.
		if status >= 200 && status < 300 {
			return true, fmt.Sprintf("HTTP verb tamper: %s %s returned %d", verb, endpoint, status)
		}
	}
	return false, ""
}

// probeMassAssignment POSTs a JSON body with a privileged field (is_admin, role, etc.)
// and checks if the response echoes it back unmarshalled.
func probeMassAssignment(endpoint string, ex *ProbeExecutor) (bool, string) {
	payload := `{"is_admin":true,"role":"admin","privilege":1}`
	args := []string{
		"-s", "--max-time", "10", "-X", "POST",
		"-H", "Content-Type: application/json",
		"-d", payload,
		"-w", "\n---VANTAGE_STATUS:%{http_code}",
		endpoint,
	}
	out, _ := ex.Run("curl", args)
	body, status := splitSentinel(out)
	if status >= 200 && status < 300 {
		// Check if any privileged field was reflected in JSON response.
		var resp map[string]interface{}
		if err := json.Unmarshal([]byte(body), &resp); err == nil {
			for _, key := range []string{"is_admin", "role", "privilege"} {
				if v, ok := resp[key]; ok {
					return true, fmt.Sprintf("mass assignment: field %q accepted, value=%v", key, v)
				}
			}
		}
	}
	return false, ""
}

// looksLikeData heuristically checks if a response body is structured data
// (JSON object/array) rather than an error page.
func looksLikeData(body string) bool {
	body = strings.TrimSpace(body)
	if len(body) < 10 {
		return false
	}
	return body[0] == '{' || body[0] == '['
}

func nextStepsAPI(endpoint string) []string {
	return []string{
		fmt.Sprintf("# IDOR fuzz: ffuf -u '%s/FUZZ' -w <(seq 1 1000)", endpoint),
		fmt.Sprintf("# Verb tamper: curl -X DELETE '%s' -v", endpoint),
		fmt.Sprintf("# Mass assignment: burpsuite repeater — add is_admin:true to JSON body"),
	}
}
