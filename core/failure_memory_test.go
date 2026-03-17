package core

import (
	"strings"
	"testing"
)

func TestFailureMemory_RecordAndCount(t *testing.T) {
	fm := NewFailureMemory(t.TempDir())

	fm.Record("sqli_surface", "https://example.com/search", "WAF block", "")
	fm.Record("sqli_surface", "https://example.com/search", "WAF block again", "")
	fm.Record("xss_surface", "https://example.com/search", "no reflection", "")

	if n := fm.CountFailures("sqli_surface", "https://example.com/search"); n != 2 {
		t.Errorf("count = %d, want 2", n)
	}
	if n := fm.CountFailures("xss_surface", "https://example.com/search"); n != 1 {
		t.Errorf("count = %d, want 1", n)
	}
	if n := fm.CountFailures("lfi_surface", "https://example.com/search"); n != 0 {
		t.Errorf("count = %d, want 0 (not recorded)", n)
	}
}

func TestFailureMemory_ShouldSkip(t *testing.T) {
	fm := NewFailureMemory(t.TempDir())

	fm.Record("sqli_surface", "https://target.com/q", "error", "")
	if fm.ShouldSkip("sqli_surface", "https://target.com/q", 2) {
		t.Error("should not skip with only 1 failure (threshold=2)")
	}

	fm.Record("sqli_surface", "https://target.com/q", "error again", "")
	if !fm.ShouldSkip("sqli_surface", "https://target.com/q", 2) {
		t.Error("should skip after 2 failures (threshold=2)")
	}
}

func TestFailureMemory_BuildContextBlock_Empty(t *testing.T) {
	fm := NewFailureMemory(t.TempDir())
	block := fm.BuildContextBlock(8)
	if block != "" {
		t.Errorf("empty memory should produce empty block, got %q", block)
	}
}

func TestFailureMemory_BuildContextBlock_Contents(t *testing.T) {
	fm := NewFailureMemory(t.TempDir())
	fm.Record("sqli_surface", "https://example.com/api", "WAF block", "")
	fm.Record("lfi_surface", "https://example.com/file", "not vulnerable", "")

	block := fm.BuildContextBlock(10)
	if !strings.Contains(block, "FAILURE MEMORY") {
		t.Error("block should have FAILURE MEMORY header")
	}
	if !strings.Contains(block, "sqli_surface") {
		t.Error("block should contain sqli_surface entry")
	}
	if !strings.Contains(block, "lfi_surface") {
		t.Error("block should contain lfi_surface entry")
	}
}

func TestFailureMemory_BuildContextBlock_MaxEntries(t *testing.T) {
	fm := NewFailureMemory(t.TempDir())
	for i := 0; i < 20; i++ {
		fm.Record("sqli_surface", "https://example.com/", "reason", "")
	}
	block := fm.BuildContextBlock(5)
	// Count how many "sqli_surface" lines appear.
	count := strings.Count(block, "sqli_surface")
	if count > 5 {
		t.Errorf("block should have at most 5 entries, got %d", count)
	}
}

func TestFailureMemory_SaveAndReload(t *testing.T) {
	dir := t.TempDir()
	fm := NewFailureMemory(dir)
	fm.Record("sqli_surface", "https://example.com/", "test", "")
	if err := fm.Save(); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	fm2 := NewFailureMemory(dir)
	if n := fm2.CountFailures("sqli_surface", "https://example.com/"); n != 1 {
		t.Errorf("after reload, count = %d, want 1", n)
	}
}
