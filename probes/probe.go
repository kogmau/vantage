// Package probes defines the Probe interface and a StealthProfile-aware executor.
package probes

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/user/vantage/core"
)

// Result is returned by every probe execution.
type Result struct {
	ProbeType string
	Target    string
	Confirmed bool
	Evidence  string
	RawOutput string
	Anomaly   string // "waf_block" | "fatal" | "neutral" | ""
}

// Probe is the interface every probe module implements.
type Probe interface {
	// Name returns the probe identifier (e.g. "sqli_error_based").
	Name() string
	// Run executes the probe against the given hypothesis.
	Run(sess *core.Session, h core.Hypothesis, ex *ProbeExecutor) (Result, error)
}

// RateLimiter is a simple token-bucket rate limiter (requests per second).
type RateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	last     time.Time
}

// NewRateLimiter creates a limiter for rps requests-per-second (0 = unlimited).
func NewRateLimiter(rps float64) *RateLimiter {
	if rps <= 0 {
		return &RateLimiter{}
	}
	return &RateLimiter{interval: time.Duration(float64(time.Second) / rps)}
}

// Wait blocks until the next request slot is available.
func (r *RateLimiter) Wait() {
	if r.interval == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if next := r.last.Add(r.interval); next.After(now) {
		time.Sleep(next.Sub(now))
	}
	r.last = time.Now()
}

// ProbeExecutor wraps subprocess execution with StealthProfile awareness.
// It applies tool_flags, URL substitution, and per-request throttling automatically.
type ProbeExecutor struct {
	sess    *core.Session
	limiter *RateLimiter
}

// NewProbeExecutor constructs an executor bound to the current session.
func NewProbeExecutor(sess *core.Session) *ProbeExecutor {
	return &ProbeExecutor{sess: sess, limiter: NewRateLimiter(0)}
}

// NewProbeExecutorWithRate constructs an executor with a global rate limit (req/s).
func NewProbeExecutorWithRate(sess *core.Session, rps float64) *ProbeExecutor {
	return &ProbeExecutor{sess: sess, limiter: NewRateLimiter(rps)}
}

// Fetch performs a GET request and returns (body, statusCode, error).
// The URL is rewritten to the origin IP if the active StealthProfile requires it.
// Status code is extracted from a curl sentinel appended to output.
func (e *ProbeExecutor) Fetch(rawURL string) (body string, statusCode int, err error) {
	e.limiter.Wait()

	if _, lookErr := exec.LookPath("curl"); lookErr != nil {
		return "", 0, fmt.Errorf("curl not found in PATH")
	}

	sp := e.sess.ActiveStealthProfile

	// Base curl args: silent, follow redirects, 15 s timeout, status sentinel.
	args := []string{"-sL", "--max-time", "15", "-w", "\n---VANTAGE_STATUS:%{http_code}"}

	var profileArgs []string
	finalURL := rawURL
	if sp != nil {
		pa, fu := sp.CurlArgs(rawURL)
		profileArgs = pa
		finalURL = fu
		sp.Sleep()
	} else {
		profileArgs = []string{"-A", "Mozilla/5.0 (compatible; VANTAGE/0.4)"}
	}

	args = append(args, profileArgs...)
	args = append(args, finalURL)

	out, cmdErr := exec.Command("curl", args...).CombinedOutput()
	raw := string(out)

	// Parse status code from sentinel line.
	const sentinel = "\n---VANTAGE_STATUS:"
	if idx := strings.LastIndex(raw, sentinel); idx >= 0 {
		statusStr := strings.TrimSpace(raw[idx+len(sentinel):])
		statusCode, _ = strconv.Atoi(statusStr)
		body = raw[:idx]
	} else {
		body = raw
	}

	return body, statusCode, cmdErr
}

// Run executes an arbitrary CLI tool (sqlmap, ffuf, etc.) with stealth flags applied.
func (e *ProbeExecutor) Run(tool string, args []string) (string, error) {
	e.limiter.Wait()
	sp := e.sess.ActiveStealthProfile

	// Rewrite URL arguments to origin IP when needed.
	if sp != nil {
		for i, arg := range args {
			if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
				newURL, hostHdr := sp.SubstituteTarget(arg)
				args[i] = newURL
				if hostHdr != "" {
					args = injectHostFlag(tool, args, hostHdr)
				}
				break
			}
		}
		// Prepend tool-specific profile flags.
		if extra := sp.FlagsFor(tool); extra != "" {
			args = append(strings.Fields(extra), args...)
		}
		sp.Sleep()
	}

	path, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("%s not found in PATH", tool)
	}
	out, err := exec.Command(path, args...).CombinedOutput()
	return string(out), err
}

// injectHostFlag adds the tool-appropriate Host header flag.
func injectHostFlag(tool string, args []string, host string) []string {
	switch tool {
	case "sqlmap":
		return append(args, fmt.Sprintf("--host=%s", host))
	case "curl", "ffuf":
		return append(args, "-H", "Host: "+host)
	default:
		return args
	}
}
