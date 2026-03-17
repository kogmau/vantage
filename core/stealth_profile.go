package core

import (
	"math/rand"
	"net/url"
	"strings"
	"time"
)

// Profile name constants.
const (
	ProfileNone              = "PROFILE_NONE"
	ProfileWAFGeneric        = "PROFILE_WAF_GENERIC"
	ProfileCFBypassed        = "PROFILE_CLOUDFLARE_BYPASSED"
	ProfileCFMitigated       = "PROFILE_CLOUDFLARE_MITIGATED"
	ProfileCDNIdentified     = "PROFILE_CDN_IDENTIFIED"
	ProfileAggressive        = "PROFILE_AGGRESSIVE"
)

// StealthProfile controls timing, concurrency, and tool flags for every
// request made during the session.
type StealthProfile struct {
	Name           string            `json:"name"`
	Category       int               `json:"category"`
	UserAgent      string            `json:"user_agent"`
	DelaySeconds   float64           `json:"delay_seconds"`
	JitterSeconds  float64           `json:"jitter_seconds"`
	Concurrent     int               `json:"concurrent"`
	ScraplingLevel int               `json:"scrapling_level"`
	UseOriginIP    bool              `json:"use_origin_ip"`
	OriginIP       string            `json:"origin_ip,omitempty"`
	TargetHost     string            `json:"target_host,omitempty"`
	ToolFlags      map[string]string `json:"tool_flags"`

	// rotatingUAs is populated for PROFILE_AGGRESSIVE.
	rotatingUAs []string
	uaIndex     int
}

// Sleep blocks for DelaySeconds ± JitterSeconds.
func (sp *StealthProfile) Sleep() {
	if sp.DelaySeconds <= 0 {
		return
	}
	d := sp.DelaySeconds
	if sp.JitterSeconds > 0 {
		d += (rand.Float64()*2 - 1) * sp.JitterSeconds
		if d < 0 {
			d = 0
		}
	}
	time.Sleep(time.Duration(d * float64(time.Second)))
}

// UserAgentForRequest returns the UA to use for the next request.
// PROFILE_AGGRESSIVE rotates; all others return the fixed UA.
func (sp *StealthProfile) UserAgentForRequest() string {
	if len(sp.rotatingUAs) == 0 {
		return sp.UserAgent
	}
	ua := sp.rotatingUAs[sp.uaIndex%len(sp.rotatingUAs)]
	sp.uaIndex++
	return ua
}

// FlagsFor returns the extra CLI flags for a given tool name (e.g. "sqlmap", "ffuf", "curl").
func (sp *StealthProfile) FlagsFor(tool string) string {
	if sp.ToolFlags == nil {
		return ""
	}
	return sp.ToolFlags[tool]
}

// SubstituteTarget rewrites rawURL to use the origin IP when UseOriginIP is set.
// Returns (newURL, hostHeader). If no substitution, hostHeader is "".
func (sp *StealthProfile) SubstituteTarget(rawURL string) (newURL, hostHeader string) {
	if !sp.UseOriginIP || sp.OriginIP == "" {
		return rawURL, ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, ""
	}
	// Preserve original port if present.
	_, port, _ := splitHostPort(u.Host)
	hostHeader = u.Host
	if port != "" {
		u.Host = sp.OriginIP + ":" + port
	} else {
		u.Host = sp.OriginIP
	}
	return u.String(), hostHeader
}

// CurlArgs returns the curl arguments that implement this stealth profile.
// Pass the target URL; it will be rewritten to the origin IP if needed.
func (sp *StealthProfile) CurlArgs(targetURL string) (args []string, finalURL string) {
	finalURL, hostHdr := sp.SubstituteTarget(targetURL)

	args = append(args, "-A", sp.UserAgentForRequest())
	if hostHdr != "" {
		// Connecting directly to origin IP: cert is for the domain, not the IP.
		args = append(args, "-k")
		args = append(args, "-H", "Host: "+hostHdr)
	}
	if extra := sp.FlagsFor("curl"); extra != "" {
		args = append(args, strings.Fields(extra)...)
	}
	return args, finalURL
}

// SetRotatingUAs sets the UA pool used by PROFILE_AGGRESSIVE.
func (sp *StealthProfile) SetRotatingUAs(uas []string) {
	sp.rotatingUAs = uas
}

// NewStealthProfile builds a StealthProfile from an InfraProfile.
func NewStealthProfile(ip *InfraProfile) *StealthProfile {
	switch {
	case ip.Category >= 4:
		return profileAggressive()
	case ip.Category == 3:
		return profileCDNIdentified(ip.WAFVendor, ip.WAFTampers)
	case ip.Category == 2 && ip.OriginIPVerified:
		sp := profileCFBypassed()
		sp.OriginIP = ip.OriginIP
		sp.TargetHost = ip.TargetHost
		return sp
	case ip.Category == 2:
		return profileCFMitigated(ip.WAFTampers)
	case ip.Category == 1:
		return profileWAFGeneric()
	default:
		return profileNone()
	}
}

// --- profile constructors ---

func profileNone() *StealthProfile {
	return &StealthProfile{
		Name:           ProfileNone,
		Category:       0,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   0,
		JitterSeconds:  0,
		Concurrent:     10,
		ScraplingLevel: 0,
		ToolFlags:      map[string]string{},
	}
}

func profileWAFGeneric() *StealthProfile {
	return &StealthProfile{
		Name:           ProfileWAFGeneric,
		Category:       1,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   1.0,
		JitterSeconds:  0.5,
		Concurrent:     3,
		ScraplingLevel: 1,
		ToolFlags: map[string]string{
			"sqlmap":   "--random-agent --delay=1 --level=1 --risk=1",
			"ffuf":     `-H "User-Agent: Mozilla/5.0" -p 0.3`,
			"gobuster": "--delay 300ms",
			"curl":     `-H "Accept: text/html,application/xhtml+xml"`,
		},
	}
}

func profileCFBypassed() *StealthProfile {
	return &StealthProfile{
		Name:           ProfileCFBypassed,
		Category:       2,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   0.5,
		JitterSeconds:  0.3,
		Concurrent:     5,
		ScraplingLevel: 0,
		UseOriginIP:    true,
		ToolFlags:      map[string]string{},
	}
}

func profileCFMitigated(tampers string) *StealthProfile {
	sqlmapFlags := "--random-agent --delay=2 --tamper=between,randomcase,space2comment"
	if tampers != "" {
		sqlmapFlags = "--random-agent --delay=2 --tamper=" + tampers
	}
	return &StealthProfile{
		Name:           ProfileCFMitigated,
		Category:       2,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   2.0,
		JitterSeconds:  1.0,
		Concurrent:     2,
		ScraplingLevel: 2,
		ToolFlags: map[string]string{
			"sqlmap": sqlmapFlags,
			"ffuf":   `-H "User-Agent: Mozilla/5.0" -p 0.5 -H "Accept: text/html"`,
			"curl":   `-H "Accept: text/html,application/xhtml+xml" -H "Accept-Language: en-US,en;q=0.9"`,
		},
	}
}

func profileCDNIdentified(vendor, tampers string) *StealthProfile {
	sqlmapFlags := "--random-agent --delay=1 --tamper=" + tampers
	if tampers == "" {
		sqlmapFlags = "--random-agent --delay=1 --tamper=between,randomcase"
	}
	return &StealthProfile{
		Name:           ProfileCDNIdentified,
		Category:       3,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   1.0,
		JitterSeconds:  0.5,
		Concurrent:     3,
		ScraplingLevel: 1,
		ToolFlags: map[string]string{
			"sqlmap": sqlmapFlags,
			"ffuf":   `-H "User-Agent: Mozilla/5.0" -p 0.3`,
		},
	}
}

func profileAggressive() *StealthProfile {
	return &StealthProfile{
		Name:           ProfileAggressive,
		Category:       4,
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		DelaySeconds:   3.0,
		JitterSeconds:  2.0,
		Concurrent:     1,
		ScraplingLevel: 2,
		ToolFlags: map[string]string{
			"sqlmap": "--random-agent --delay=3 --tamper=charencode,between,randomcase",
			// ffuf and gobuster are disabled for AGGRESSIVE
		},
	}
}

// splitHostPort splits "host:port" → ("host","port"). Returns ("host","") if no port.
func splitHostPort(hostport string) (host, port string, err error) {
	if !strings.Contains(hostport, ":") {
		return hostport, "", nil
	}
	// Handle IPv6 [::1]:80
	if strings.HasPrefix(hostport, "[") {
		end := strings.LastIndex(hostport, "]")
		if end < 0 {
			return hostport, "", nil
		}
		host = hostport[:end+1]
		rest := hostport[end+1:]
		if rest == "" {
			return host, "", nil
		}
		port = rest[1:]
		return host, port, nil
	}
	idx := strings.LastIndex(hostport, ":")
	return hostport[:idx], hostport[idx+1:], nil
}
