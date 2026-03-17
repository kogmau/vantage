package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Session holds all state for a single scan.
type Session struct {
	ID           string    `json:"id"`
	Target       string    `json:"target"`
	TargetHost   string    `json:"target_host"`
	WorkspaceDir string    `json:"workspace_dir"`
	StartedAt    time.Time `json:"started_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	// Infrastructure profile (set by InfrastructureProfiler, Phase 1a)
	InfraProfile         *InfraProfile   `json:"infra_profile,omitempty"`
	ActiveStealthProfile *StealthProfile `json:"-"` // transient, not serialised

	// Recon outputs
	Fingerprint *FingerprintResult `json:"fingerprint,omitempty"`
	Endpoints   []Endpoint         `json:"endpoints,omitempty"`
	OSINTData   *OSINTResult       `json:"osint,omitempty"`

	// Intelligence Bus state
	Hypotheses []Hypothesis `json:"hypotheses,omitempty"`
	Findings   []Finding    `json:"findings,omitempty"`
	ZAPAlerts  []ZAPAlert   `json:"zap_alerts,omitempty"`

	// Attack chain graph (v0.5+)
	AttackChain []ChainNode `json:"attack_chain,omitempty"`

	// Reasoning core transient state (not serialised where noted)
	PendingHypothesisID    string `json:"pending_hypothesis_id,omitempty"`
	LastConfirmedFindingID string `json:"-"` // transient
	GateReason             string `json:"gate_reason,omitempty"`
	GateHypothesisID       string `json:"gate_hypothesis_id,omitempty"`
	ExecutiveSummary       string `json:"executive_summary,omitempty"`

	// Stats
	ProbeCount   int `json:"probe_count"`
	LLMCallCount int `json:"llm_call_count"`
}

// FingerprintResult holds whatweb + nmap output.
type FingerprintResult struct {
	Technologies []Technology `json:"technologies"`
	OpenPorts    []Port       `json:"open_ports"`
	RawWhatweb   string       `json:"raw_whatweb,omitempty"`
	RawNmap      string       `json:"raw_nmap,omitempty"`
	ScannedAt    time.Time    `json:"scanned_at"`
}

type Technology struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type Port struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service"`
	Version string `json:"version,omitempty"`
}

// Endpoint represents a discovered URL with its parameters.
type Endpoint struct {
	URL        string            `json:"url"`
	Method     string            `json:"method"`
	Params     []string          `json:"params,omitempty"`
	FormInputs []string          `json:"form_inputs,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	Source     string            `json:"source"` // crawler|wayback|osint
}

// OSINTResult holds subfinder + waybackurls output.
type OSINTResult struct {
	Subdomains  []string  `json:"subdomains"`
	WaybackURLs []string  `json:"wayback_urls"`
	ScannedAt   time.Time `json:"scanned_at"`
}

// Hypothesis is a candidate vulnerability surface ranked by FVO.
type Hypothesis struct {
	ID       string  `json:"id"`
	Type     string  `json:"type"`     // sqli_surface, exposed_admin, etc.
	Endpoint string  `json:"endpoint"` // URL or path
	FVO      float64 `json:"fvo"`      // Feasibility × Vulnerability × Opportunity
	Source   string  `json:"source"`   // intelligence bus event that created this
	ParentID string  `json:"parent_id,omitempty"` // chain parent
	Probed   bool    `json:"probed"`
}

// Finding is a confirmed (or rejected) hypothesis with evidence.
type Finding struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Endpoint  string    `json:"endpoint"`
	Confirmed bool      `json:"confirmed"`
	Evidence  string    `json:"evidence,omitempty"`
	CVSS      float64   `json:"cvss,omitempty"`
	CVSSVector string   `json:"cvss_vector,omitempty"`
	EPSS      float64   `json:"epss,omitempty"`
	CVEIDs    []string  `json:"cve_ids,omitempty"`
	NextSteps []string  `json:"next_steps,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ChainNode is a node in the attack graph.
type ChainNode struct {
	ID        string     `json:"id"`
	ParentID  string     `json:"parent_id,omitempty"`
	Type      string     `json:"type"`
	Endpoint  string     `json:"endpoint"`
	FVO       float64    `json:"fvo"`
	Confirmed bool       `json:"confirmed"`
	Timestamp time.Time  `json:"timestamp"`
	LLMTrace  string     `json:"llm_trace,omitempty"`
}

// NewFindingID returns a deterministic 8-byte hex ID for a (type, endpoint) pair.
func NewFindingID(findingType, endpoint string) string {
	h := sha256.Sum256([]byte(findingType + "|" + endpoint))
	return hex.EncodeToString(h[:8])
}

// NewSession creates (or resumes) a session for the given target.
func NewSession(target, outputDir string, resume bool) (*Session, error) {
	host, err := extractHost(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}

	if resume {
		return loadLatestSession(target, host, outputDir)
	}

	id := fmt.Sprintf("%s_%s", sanitizeHost(host), time.Now().Format("20060102_150405"))
	wsDir := filepath.Join(outputDir, id)

	if err := os.MkdirAll(wsDir, 0755); err != nil {
		return nil, fmt.Errorf("create workspace %q: %w", wsDir, err)
	}

	sess := &Session{
		ID:           id,
		Target:       target,
		TargetHost:   host,
		WorkspaceDir: wsDir,
		StartedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	return sess, nil
}

// Save persists the session as session.json in the workspace.
func (s *Session) Save() error {
	s.UpdatedAt = time.Now()
	path := filepath.Join(s.WorkspaceDir, "session.json")
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// SaveJSON saves any value as a named JSON artifact in the workspace.
func (s *Session) SaveJSON(name string, v any) error {
	path := filepath.Join(s.WorkspaceDir, name)
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

// AppendLog appends a line to a named log file in the workspace.
func (s *Session) AppendLog(name, line string) error {
	path := filepath.Join(s.WorkspaceDir, name)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, line)
	return err
}

// loadLatestSession finds the most recent session directory for a host.
func loadLatestSession(target, host, outputDir string) (*Session, error) {
	prefix := sanitizeHost(host)
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		return nil, fmt.Errorf("output dir %q not found, cannot resume", outputDir)
	}

	var latest string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			if e.Name() > latest {
				latest = e.Name()
			}
		}
	}

	if latest == "" {
		return nil, fmt.Errorf("no existing session found for %q, run without --resume first", host)
	}

	data, err := os.ReadFile(filepath.Join(outputDir, latest, "session.json"))
	if err != nil {
		return nil, fmt.Errorf("read session.json: %w", err)
	}

	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("parse session.json: %w", err)
	}

	fmt.Printf("[~] Resuming session: %s\n", sess.WorkspaceDir)
	return &sess, nil
}

func extractHost(rawURL string) (string, error) {
	// If no scheme, add one so url.Parse works.
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("no host in URL")
	}
	return u.Host, nil
}

func sanitizeHost(host string) string {
	r := strings.NewReplacer(":", "_", "/", "_", ".", "_")
	return r.Replace(host)
}
