# VANTAGE

**Vulnerability Analysis & Network Threat Assessment with Guided Exploitation**

> ⚠️ **AUTHORIZED USE ONLY.** Obtain written permission before scanning any target.

VANTAGE is an autonomous penetration-testing agent that combines deterministic probing with LLM-powered reasoning (DeepSeek-R1 via Groq) to discover, chain, and report exploitable attack surfaces — compiled into a single Kali Linux binary with no external dependencies.

---

## Features

| Phase | What it does |
|---|---|
| **1a** Infrastructure Profiling | CDN/WAF detection, origin IP discovery, stealth profile selection |
| **1b** Reconnaissance | whatweb, nmap, curl crawl, subfinder, waybackurls, ZAP passive spider |
| **1c** Intelligence Bus | FVO-ranked hypothesis generation (HOT ≥ 7.0 / WARM ≥ 4.0 / COLD < 4.0) |
| **2** Probe Layer | SQLi, XSS, LFI, upload, API/IDOR, WordPress, auth, headers — CVSS v3.1 scoring |
| **3** Reasoning Core | ReACT v2.1 loop (PLAN → PROBE → REFLECT → CHAIN → GATE → REPORT) |
| **4** Report | Dark-theme HTML deliverable with attack chain, findings table, executive summary |

**Key properties:**
- **Single binary** — all data files embedded via `//go:embed`
- **DeepSeek-R1** `<think>` traces saved to `reasoning.log`
- **FailureMemory** (Reflexion) — suppresses repeated failures automatically
- **ChainEngine** — 17-entry CHAIN_MAP for deterministic escalation paths
- **CVE enrichment** — NVD API v2 + SQLite cache (TTL 24h)
- **5 stealth profiles** — from NONE to CLOUDFLARE_BYPASSED (origin IP + Host header rewrite)

---

## Installation

### From source (requires Go 1.22+)

```bash
git clone https://github.com/user/vantage
cd vantage
make release
sudo mv vantage /usr/local/bin/
```

### go install

```bash
go install github.com/user/vantage@latest
```

---

## Usage

```
vantage scan <target> [flags]
vantage report <target>        # regenerate HTML report from saved session
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `--mode` | `full` | `full` \| `recon` \| `probe` |
| `--groq-keys` | `""` | Comma-separated Groq API keys (overrides env) |
| `--max-iter` | `50` | Max LLM reasoning iterations |
| `--rate-limit` | `0` | Max requests/sec across all probes (0 = unlimited) |
| `--dry-run` | `false` | Simulate without sending requests (injects synthetic findings) |
| `--resume` | `false` | Resume existing session for target |
| `-o` / `--output` | `./sessions` | Output directory for session data |
| `-v` / `--verbose` | `false` | Enable verbose logging |

### Environment variables

| Variable | Description |
|---|---|
| `GROQ_API_KEY` | Single Groq API key |
| `GROQ_API_KEY_1` … `GROQ_API_KEY_8` | Key pool for round-robin rotation |

---

## Examples

```bash
# Full scan with LLM reasoning
vantage scan https://target.example.com --groq-keys gsk_xxx,gsk_yyy

# Reconnaissance only (no probing, no LLM)
vantage scan https://target.example.com --mode recon

# Probe layer only on a resumed session
vantage scan https://target.example.com --mode probe --resume

# Rate-limited scan (2 req/s) with verbose output
vantage scan https://target.example.com --rate-limit 2 --verbose

# Dry-run to exercise the full pipeline locally
vantage scan https://target.example.com --dry-run

# Regenerate the HTML report from a saved session
vantage report https://target.example.com
```

---

## Session structure

```
sessions/
  target.example.com_<date>/
    session.json          — full session state
    hypotheses.json       — FVO-ranked hypotheses
    findings.json         — probe results
    failure_memory.json   — Reflexion failure log
    cve_cache.db          — NVD SQLite cache
    reasoning.log         — DeepSeek-R1 <think> traces
    executive_summary.txt — LLM-generated summary
    report.html           — HTML deliverable
```

---

## Architecture

```
Phase 1a  InfrastructureProfiler
            └─ DNS passive → HTTP fingerprint → origin IP → StealthProfile
Phase 1b  ReconRunner
            └─ ZAP spider → whatweb → nmap → curl crawl → subfinder → waybackurls
Phase 1c  IntelligenceBus
            └─ events → FVO-ranked Hypotheses
Phase 2   ProbeRunner
            ├─ sqli  xss  lfi  upload  api  wordpress  auth  headers
            └─ CVSS v3.1 + NVD CVE enrichment
Phase 3   ReasoningCore (PLAN→PROBE→REFLECT→CHAIN→GATE→REPORT→DONE)
            ├─ ChainEngine  (CHAIN_MAP deterministic expansion)
            ├─ FailureMemory (Reflexion suppression)
            └─ LLM: DeepSeek-R1 via Groq
Phase 4   report.Build() → report.html
```

---

## Stealth Profiles

| Profile | Category | Behaviour |
|---|---|---|
| `NONE` | 0 | Default UA, no delay |
| `WAF_GENERIC` | 1 | Real browser UA, 1–3 s jitter |
| `CLOUDFLARE_BYPASSED` | 2 | Origin IP + Host header, -k flag |
| `CLOUDFLARE_MITIGATED` | 2 | Reduced concurrency, WAF tampers |
| `CDN_IDENTIFIED` | 3 | Low concurrency, browser UA |
| `AGGRESSIVE` | 4 | Rotating UAs, 100ms delay |

---

## Development

```bash
make test       # run all unit tests
make vet        # go vet
make dryrun     # full pipeline dry-run (no live requests)
make release    # stripped binary with version ldflags
make release-all # cross-compile for linux/darwin/windows
```

---

## Legal

This tool is intended for **authorized security testing only**. The authors accept no liability for misuse. Always obtain explicit written permission from the target system owner before conducting any security assessment.
