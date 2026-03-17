package probes

import (
	"net/url"
	"testing"
)

// ── sqli helpers ──────────────────────────────────────────────────────────────

func TestInjectParam_ReplacesValue(t *testing.T) {
	u, _ := url.Parse("https://example.com/search?q=hello&page=1")
	result := injectParam(u, "q", "' OR '1'='1")
	parsed, err := url.Parse(result)
	if err != nil {
		t.Fatalf("parse result URL: %v", err)
	}
	if got := parsed.Query().Get("q"); got != "' OR '1'='1" {
		t.Errorf("param q = %q, want the payload", got)
	}
	// page param should be unchanged.
	if got := parsed.Query().Get("page"); got != "1" {
		t.Errorf("param page = %q, want 1", got)
	}
}

func TestInjectParam_NoParams(t *testing.T) {
	u, _ := url.Parse("https://example.com/api/users")
	result := injectParam(u, "id", "1'")
	// Should not panic and should return a URL string.
	if result == "" {
		t.Error("injectParam should return non-empty URL")
	}
}

func TestTruncate(t *testing.T) {
	s := "Hello, World!"
	if got := truncate(s, 5); got != "Hello…" {
		t.Errorf("truncate(5) = %q", got)
	}
	if got := truncate(s, 100); got != s {
		t.Errorf("truncate(100) should return original string")
	}
}

// ── xss helpers ───────────────────────────────────────────────────────────────

func TestIsReflected_Detects(t *testing.T) {
	body := `<html><body><p>Result: <script>alert(1)</script></p></body></html>`
	ok, ind := isReflected(body, xssPayloads[0])
	if !ok {
		t.Error("should detect reflected XSS indicator in body")
	}
	if ind == "" {
		t.Error("indicator string should not be empty")
	}
}

func TestIsReflected_NoMatch(t *testing.T) {
	body := `<html><body><p>Safe content here</p></body></html>`
	ok, _ := isReflected(body, "<script>alert(1)</script>")
	if ok {
		t.Error("should not detect XSS in safe body")
	}
}

func TestIsReflected_CaseInsensitive(t *testing.T) {
	body := `<IMG SRC=x ONERROR=ALERT(1)>`
	ok, _ := isReflected(body, "")
	if !ok {
		t.Error("should detect XSS indicator case-insensitively")
	}
}

// ── lfi helpers ───────────────────────────────────────────────────────────────

func TestContainsLFIIndicator_Passwd(t *testing.T) {
	body := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
	ok, ind := containsLFIIndicator(body)
	if !ok {
		t.Error("should detect /etc/passwd content")
	}
	if ind == "" {
		t.Error("indicator should be non-empty")
	}
}

func TestContainsLFIIndicator_WinIni(t *testing.T) {
	body := "; for 16-bit app support\n[extensions]\n"
	ok, _ := containsLFIIndicator(body)
	if !ok {
		t.Error("should detect win.ini content")
	}
}

func TestContainsLFIIndicator_NoMatch(t *testing.T) {
	body := "<html><body>Normal page content</body></html>"
	ok, _ := containsLFIIndicator(body)
	if ok {
		t.Error("should not detect LFI indicator in normal HTML")
	}
}

// ── api helpers ───────────────────────────────────────────────────────────────

func TestLooksLikeData_JSON(t *testing.T) {
	if !looksLikeData(`{"id":1,"name":"alice"}`) {
		t.Error("JSON object should look like data")
	}
	if !looksLikeData(`[{"id":1},{"id":2}]`) {
		t.Error("JSON array should look like data")
	}
}

func TestLooksLikeData_HTML(t *testing.T) {
	if looksLikeData(`<html><body>Error 404</body></html>`) {
		t.Error("HTML should not look like data")
	}
	if looksLikeData("") {
		t.Error("empty string should not look like data")
	}
}
