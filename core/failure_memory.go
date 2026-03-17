package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FailureRecord captures one probe failure for a technique+target pair.
type FailureRecord struct {
	Technique string    `json:"technique"`
	Target    string    `json:"target"`
	Reason    string    `json:"reason"`
	Context   string    `json:"context,omitempty"`
	At        time.Time `json:"at"`
}

// FailureMemory implements Reflexion-style self-critique:
// repeated failures for the same technique+target suppress re-selection.
type FailureMemory struct {
	mu      sync.Mutex
	Records []FailureRecord `json:"records"`
	path    string
}

// NewFailureMemory loads existing failure log from workspaceDir/failure_memory.json,
// or returns a fresh instance if the file does not exist.
func NewFailureMemory(workspaceDir string) *FailureMemory {
	fm := &FailureMemory{path: filepath.Join(workspaceDir, "failure_memory.json")}
	if data, err := os.ReadFile(fm.path); err == nil {
		_ = json.Unmarshal(data, fm)
	}
	return fm
}

// Record appends a failure entry.
func (fm *FailureMemory) Record(technique, target, reason, context string) {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	fm.Records = append(fm.Records, FailureRecord{
		Technique: technique,
		Target:    target,
		Reason:    reason,
		Context:   context,
		At:        time.Now().UTC(),
	})
}

// CountFailures returns the number of failures for the given technique+target.
func (fm *FailureMemory) CountFailures(technique, target string) int {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	n := 0
	for _, r := range fm.Records {
		if r.Technique == technique && r.Target == target {
			n++
		}
	}
	return n
}

// ShouldSkip returns true when failures >= threshold.
func (fm *FailureMemory) ShouldSkip(technique, target string, threshold int) bool {
	return fm.CountFailures(technique, target) >= threshold
}

// BuildContextBlock formats recent failures for injection into the LLM prompt.
// Returns empty string if no failures exist.
func (fm *FailureMemory) BuildContextBlock(maxEntries int) string {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	if len(fm.Records) == 0 {
		return ""
	}

	// Take the last maxEntries records.
	records := fm.Records
	if len(records) > maxEntries {
		records = records[len(records)-maxEntries:]
	}

	var sb strings.Builder
	sb.WriteString("=== FAILURE MEMORY ===\n")
	for _, r := range records {
		target := r.Target
		if len(target) > 60 {
			target = target[:59] + "…"
		}
		reason := r.Reason
		if len(reason) > 80 {
			reason = reason[:79] + "…"
		}
		fmt.Fprintf(&sb, "  %-28s × %s\n    ↳ %s\n", r.Technique, target, reason)
	}
	return sb.String()
}

// Save persists the failure log to disk.
func (fm *FailureMemory) Save() error {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	data, err := json.MarshalIndent(fm, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(fm.path, data, 0o644)
}
