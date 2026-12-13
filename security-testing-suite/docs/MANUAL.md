# Application Stack Traceroute — User Manual

Version: **5.19.x**

This is the long-form reference. The short overview and quickstart live in [../README.md](../README.md).

- [Overview](#overview)
- [Installation](#installation)
- [Quickstart](#quickstart)
- [CLI reference](#cli-reference)
- [Authentication](#authentication)
- [Scope control](#scope-control)
- [Timeouts and throughput](#timeouts-and-throughput)
- [Resume](#resume)
- [Detection pipeline](#detection-pipeline)
- [Output format](#output-format)
- [Wordlists](#wordlists)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

---

## Overview

The suite ships three CLIs wired together by a common core:

| Command | Role | What it does |
|---|---|---|
| `security-traceroute` | **Recon** | Stack fingerprinting, parser discrepancy testing, semantic bypass discovery, graph-optimized attack chains |
| `security-crawler` | **Detection** | Intelligent crawl + per-parameter vulnerability engines (XSS, SQLi, SSTI, SSRF, RCE, LFI, NoSQLi, XPath, CSRF, Open Redirect, …) |
| `security-suite` | **Fusion** | One command runs recon → crawler on the same session; stack signature and bypasses feed detection automatically |

Prefer `security-suite` unless you have a reason to separate the two phases.

## Installation

```bash
git clone https://github.com/Dognet-Technologies/application_traceroute.git
cd application_traceroute/security-testing-suite

python3 -m venv .venv
source .venv/bin/activate
pip install -e .

security-suite --version
```

**Requirements:** Python 3.10+, Linux/macOS (Windows via WSL), 2 GB RAM.
**Optional tools (auto-detected):** `sqlmap`, `interactsh-client` (OOB SSRF), `dalfox`, `commix`.

## Quickstart

### Full pipeline on one target

```bash
security-suite 'https://target.example' \
  --wordlist-base ~/wordlists \
  --max-time 3600 --rps 2 -v
```

What that does, in order:
1. **Phase 0** — probes 379 common 403/401 paths to find a forbidden endpoint for bypass testing.
2. **Phase 1** — baseline + protocol check.
3. **Phase 2** — progressive stack fingerprinting (CMS, backend, DB, API gateway, service mesh). MESH/API_GW are gated behind cluster hints so public deployments don't get false positives.
4. **Phase 3** — ~25 parser-discrepancy techniques + semantic bypass discovery + graph-optimized chain. Each block reports its own verdict so the operator knows what to do next.
5. **Phase 4** — custom bypass generation from observed discrepancies.
6. **Phase 5** — bypass validation.
7. **Crawler** — crawl + per-parameter vulnerability tests, verifier-gated, with sqlmap confirmation for SQLi.
8. **Output** — single `attack_surface.json` with stack + findings.

## CLI reference

### `security-suite` (fusion CLI)

```
security-suite TARGET --wordlist-base PATH [options]
```

**Core:**
- `TARGET` — URL to test (required)
- `--wordlist-base PATH` — base directory for wordlists (required for detection)
- `--output FILE` — JSON output (default: `attack_surface.json`)
- `-v, --verbose`
- `--debug` — verbose I/O to `debug_*.json`

**Throughput + budget:** see [Timeouts and throughput](#timeouts-and-throughput).

**Scope selection:** see [Scope control](#scope-control).

**Authentication:** see [Authentication](#authentication).

**Resume:** see [Resume](#resume).

**Recon-side (traceroute):**
- `--forbidden-endpoint URL` — bypass testing target (skip Phase 0)
- `--skip-forbidden-tests` — skip tests that need a forbidden endpoint
- `--enable-ssrf` — out-of-band SSRF via interactsh-client

**Detection extras:**
- `--bypass-file FILE` — merge external bypasses with Phase 4's
- `--endpoints-file FILE` — JSON list of precise endpoints to seed first
- `--skip-discovery` — skip wordlist-based endpoint discovery

**Full help:** `security-suite --help`.

### `security-crawler` (detection only)

Same flags as the detection side of `security-suite`, without the traceroute phases. Use when you already have a bypass file or want to run only the crawler.

### `security-traceroute` (recon only)

Runs Phases 0–5 and exits. The bypass JSON it writes can feed `security-crawler --bypass-file`.

## Authentication

Supported types:

| `--auth-type` | Required flags |
|---|---|
| `basic` | `--auth-username`, `--auth-password` |
| `bearer` | `--auth-token` |
| `cookie` | `--auth-cookies "a=1;b=2"` |
| `form` | `--auth-login-url`, `--auth-username`, `--auth-password` |
| `custom_header` | `--auth-headers "Header1:Value1;Header2:Value2"` |

Or pass a config file: `--auth-config auth.json`.

**Form login** fetches the login page, auto-detects the input field names (identifier + password + any CSRF hidden input) from the HTML, posts credentials, and reuses the authenticated session across the whole scan. When the server redirects the login POST to a URL carrying a failure marker (`?status=failed`, `?error=1`, `?login_failed`, …) the scanner refuses to declare success — pre-5.20.6 it false-positived on exactly that pattern and looped the re-auth logic until giving up.

Overrides for the auto-detect (rarely needed — Rails nested params, custom app flows):

| Flag | Role |
|---|---|
| `--auth-username-field NAME` | Force the identifier field name (e.g. `user[email]`) |
| `--auth-password-field NAME` | Force the password field name (e.g. `user[password]`) |

### How to pick `--auth-type`

If you're not sure which type the target uses, don't guess — run the probe:

```bash
security-suite 'https://target.example' --detect-auth
```

It does one anonymous GET, ranks the plausible mechanisms with evidence, and prints the exact flags to use. Then exits — no scan runs. Example output:

```
🔍 Auth type detection for https://target.example
   Best match: form (90%)
     Evidence: <form action='/login' method='POST'> containing <input type=password>
     Use:
       --auth-type form \
       --auth-login-url 'https://target.example/login' \
       --auth-username USER \
       --auth-password PASS
     Note: Login form uses fields 'email' + 'password' (extracted from the HTML — use these exact names).

   Also plausible:
     • cookie (60%) — session-like cookie set anonymously: PHPSESSID
       Retrieve the (guest) cookie:
         curl -ksI 'https://target.example/signin.php' | grep -i '^set-cookie:.*PHPSESSID'
       Or log in and capture an authenticated cookie:
         curl -ks -c /tmp/auth_cookies.txt -X POST 'https://target.example/login' \
              --data-urlencode 'email=USER' --data-urlencode 'password=PASS' \
              -o /dev/null && grep PHPSESSID /tmp/auth_cookies.txt
       Then use:
         --auth-type cookie \
         --auth-cookies 'PHPSESSID=<value-from-curl-above>'

   Ruled out: basic, bearer (no WWW-Authenticate challenge)
```

The curl is built from the HTML of the probed URL — expect real field names, `--data-urlencode` (safe for passwords with `%`, `&`, `!`, …), and a **two-step flow** when a CSRF token hidden input is detected:

```
# 1. GET the form page: captures the session cookie + lets grep extract the token
curl -ks -c /tmp/auth_cookies.txt 'https://target.example/signin' \
     -o /tmp/login_page.html && \
TOKEN=$(grep -oE 'name="_token"[^>]*value="[^"]+"' /tmp/login_page.html \
        | sed -E 's/.*value="([^"]+)".*/\1/') && \
# 2. POST with credentials + the captured token, reusing the jar
curl -ks -b /tmp/auth_cookies.txt -c /tmp/auth_cookies.txt \
     -X POST 'https://target.example/login' \
     --data-urlencode 'email=USER' --data-urlencode 'password=PASS' \
     --data-urlencode "_token=$TOKEN" -o /dev/null && cat /tmp/auth_cookies.txt
```

Decision tree (what the probe implements):

| Signal from the anonymous probe | Recommended `--auth-type` |
|---|---|
| `401` + `WWW-Authenticate: Basic` | `basic` |
| `401` + `WWW-Authenticate: Bearer` | `bearer` |
| HTML with `<form>` containing `<input type=password>` | `form` |
| `Set-Cookie` with session-looking name (PHPSESSID, JSESSIONID, session, auth…) | `cookie` (only if you already have a valid authenticated cookie) |
| Response advertises `X-API-Key` / `X-Auth-Token` / … | `custom_header` |
| Redirect to `login.microsoftonline.com` / `accounts.google.com` / Okta / Auth0 / Salesforce | **External IdP** — no native support; grab a session cookie or bearer token out-of-band |
| `WWW-Authenticate: NTLM` / `Negotiate` | No native support — front the target with a proxy that handles the handshake |

If multiple apply, the probe reports all of them so you can pick (e.g. a Rails app usually shows both a login form **and** a session cookie — pick `form` unless you already hold a signed session cookie).

## Scope control

### Vulnerability types

Default: **test every testable type** (the per-parameter predictor still gates what actually runs on each entry point).

- Inclusion flags (combinable): `--xss`, `--sqli`, `--ssti`, `--ssrf`, `--rce`, `--lfi`, `--rfi`, `--nosqli`, `--xpath`, `--csrf`, `--open-redirect`, `--crlf`, `--xxe`, `--ldapi`
- Exclusion: `-X TYPE` (repeatable), e.g. `-X ssrf -X csrf`

Full list visible under `vulnerability selection` in `--help`.

### Path scope

`--path-scope` — crawl only URLs under the start URL's path prefix. Start at `/reflected/index.html` and only `/reflected/*` is touched (no homepage, no sibling subtrees). Useful when the target is one specific app under a shared host.

### Depth and pages

- `--depth N` (default 3)
- `--max-pages N` (default 1000)
- `--discovery-limit N` (default 1000) — max paths tested by wordlist discovery

## Timeouts and throughput

Four knobs; use them together.

| Flag | Default | Role |
|---|---|---|
| `--max-time SEC` | 3600 | **Soft** global budget. The scan stops starting new work when exceeded, but in-flight payload batches finish first. `0` = unlimited. |
| `--http-timeout SEC` | 10 | Per-HTTP-request timeout. Raise on slow or WAF-protected targets. |
| `--sqlmap-timeout SEC` | 300 | Per-SQLi-finding sqlmap confirmation timeout. Floor: 30 s. |
| `--rps FLOAT` | 2.0 | Global request/second cap. `0` = no throttle. |
| `--workers N` | 5 | Parallel probe workers. Overlaps network latency up to the `--rps` cap. |

### When to tune what

- **Slow target** (WAF, CDN latency, Tor-fronted): raise `--http-timeout` first.
- **Scan hits `--max-time` with a long queue**: either raise `--max-time` or enable [Resume](#resume) so a second run finishes the backlog.
- **SQLi findings stuck as UNKNOWN**: raise `--sqlmap-timeout` (don't go below 60 s for `--level 3 --risk 2`).
- **"Scanner too polite" on a disposable test VM**: raise `--rps` and `--workers`.

## Resume

Long scans interrupted by `--max-time`, Ctrl+C, or network loss can be resumed instead of restarting from zero. Introduced in 5.19.0 (issue #125).

### Flags

| Flag | When | Role |
|---|---|---|
| `--resume-output PATH` | **First** run | Save state to `PATH` periodically (every ~10 pages) and once at scan end/abort |
| `--resume-input PATH` | Second run | Explicit resume from `PATH` |
| `-R` / `--resume` | Second run | Auto-discover the newest identical session in the user cache and ask whether to resume |
| `--resume-yes` | Second run | Skip the `-R` prompt (for CI) |

### First run — enable saving

```bash
security-suite 'https://big.target.example' \
  --wordlist-base ~/wordlists \
  --max-time 3600 \
  --resume-output ./scan.state.json \
  -v
```

If this run is interrupted, `scan.state.json` holds the queue + visited set + findings so far.

### Second run — explicit resume

```bash
security-suite 'https://big.target.example' \
  --wordlist-base ~/wordlists \
  --max-time 3600 \
  --resume-input ./scan.state.json \
  --resume-output ./scan.state.json \
  -v
```

Repeat the `--resume-output` on the second run to keep saving while the resumed scan runs.

### Second run — `-R` auto-discover

```bash
security-suite 'https://big.target.example' \
  --wordlist-base ~/wordlists \
  -R
```

The suite looks under `$XDG_CACHE_HOME/security-suite/sessions/` (defaults to `~/.cache/security-suite/sessions/`) for the newest session file whose **scan identity** matches the current CLI (same target + same options that affect coverage), and asks interactively whether to resume.

### Scan identity

Two scans are "the same" (and therefore mutually-resumable) when these fields match:
`target`, `enabled_vuln_types`, `max_pages`, `depth`, `path_scope`, `wordlist_base`, `skip_discovery`, `rps`.

If the identity differs, loading refuses rather than silently merging findings from different configurations.

Options **not** in the identity (e.g. `--http-timeout`, `--sqlmap-timeout`, `--verbose`) can be changed freely between runs — they don't change what's being scanned.

### What survives a resume

- Visited-URL set
- Pending URL queue
- All findings so far (`vulnerabilities`, `endpoints`, `api_endpoints`, `emails`, `javascript_files`, `technologies`)
- `scan_info` fields (duration, pages visited, abort reason if any)

Not persisted (recomputed each run): HTTP connection pools, OOB registrations, per-request circuit-breaker state.

### Troubleshooting

- `resume: scan identity mismatch` — the saved session was for a different target/options. Check the file header (`scan_id`/`config`) or start a new scan.
- `nessuna sessione identica trovata nella cache` on `-R` — nobody ran `--resume-output` first, or the identity differs. Use `--resume-input PATH` if you know where the file is.

## Detection pipeline

### Verifier → Legacy gate

Every reflected payload goes through the `VulnerabilityVerifier` first. If the verifier classifies the reflection as **inert** (HTML-encoded, in RCDATA, inside a JS string, or filtered by length), the legacy heuristic confirmation path is **suppressed** to prevent false positives.

You'll see this in `-v` output:

```
🧯 [verifier-gated] XSS: payload reflected but inert (method=payload_length_filter).
   Legacy fallback suppressed to prevent FP.
   → If you believe this IS a real vulnerability, re-run with --legacy-trusts-reflection to bypass the gate.
```

The hint prints once per run (the gate itself still triggers for every suppressed payload, just silently after the first).

Opt-out: `--legacy-trusts-reflection` restores pre-5.18.4 behaviour where reflected-but-inert payloads could still be confirmed. Use this for debugging false negatives, not for daily scans.

### Phase-3 verdicts (traceroute)

Semantic bypass discovery and the graph-optimized attack chain always end with an **actionable verdict**:

- `chain failed — no step convergent at this target` → move on, this target isn't vulnerable to bypass primitives
- `ConnectionError×N → likely IP-level blocking` → the target drops your IP, not your payload
- `the block is NOT payload-shaped` → credentials or a different source IP is the next step, not more payload mutation

### SQLi confirmation

Heuristic SQLi findings in the crawler are confirmed with sqlmap (`--level 3 --risk 2 --technique BEUSTQ`). Three outcomes:

- `✅ CONFIRMED` — sqlmap identified an injection technique
- `❌ FALSE_POSITIVE` — sqlmap ran to a verdict and found nothing; the heuristic finding is dropped
- `⚠️ UNKNOWN` — sqlmap timed out or errored; the heuristic finding is **kept** (not silently discarded)

Raise `--sqlmap-timeout` if you're seeing a lot of UNKNOWN on heuristic-confirmed-looking findings.

## Output format

`attack_surface.json` carries:

```jsonc
{
  "target": "https://...",
  "stack": { "backend": "nginx", "cdn": null, "waf": null },
  "stack_signature": "...",
  "technologies": ["nginx"],
  "waf": null,
  "findings": {
    "vulnerabilities": [ /* see below */ ],
    "endpoints": [ /* discovered URLs with priorities */ ],
    "api_endpoints": [...],
    "emails": [...],
    "javascript_files": [...],
    "scan_info": {
      "duration_seconds": 5155,
      "pages_visited": 33,
      "total_http_requests": 4019,
      "total_errors": 7,
      "status": "OK",            // or "UNREACHABLE" (initial target failed)
      "abort_reason": "...",     // present if --max-time hit
      "was_aborted": true
    }
  }
}
```

### A vulnerability record

```jsonc
{
  "type": "SQLI",
  "severity": "CRITICAL",
  "cwe": "CWE-89",
  "cvss": 9.8,
  "owasp": "A03:2021 - Injection",
  "endpoint": "https://.../actForgotPassword.php",
  "parameter": "email",
  "method": "POST",
  "payload": "1'",
  "response_status": 200,
  "response_length": 439,
  "confidence": 90,
  "technique": "error-based (mysql)",
  "sqlmap_confirmed": true,  // null = UNKNOWN (timeout), false = FP, true = confirmed
  "verify_command": "sqlmap -u '...' --technique=U --level=3 --risk=2 --batch"
}
```

## Wordlists

`--wordlist-base PATH` points at a **directory** containing subdirs. The suite auto-selects which bundles to feed the per-type discovery and payload engines based on detected tech.

Typical layout:

```
~/wordlists/
├── fuzzdb/
├── seclists/
├── payloadsallthethings/
├── wordlists/
└── ...
```

Standard, well-maintained collections work out of the box: [fuzzdb](https://github.com/fuzzdb-project/fuzzdb), [SecLists](https://github.com/danielmiessler/SecLists), [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings).

## Troubleshooting

### `UNREACHABLE` scan state

The initial GET to the target failed (TCP refused, TLS error, timeout). `attack_surface.json` carries `status: UNREACHABLE` — this is explicitly **not** an empty success.

### WAF blocking after N requests

Lower `--rps`, raise `--http-timeout`, and consider running from a different source IP. The semantic bypass verdict will tell you if the block is IP-level vs payload-level.

### "Scanner stopped at timeout but 176 URLs still in queue"

Enable [Resume](#resume) and the next run continues from the saved queue.

### sqlmap not installed

The crawler logs `sqlmap not installed - N SQLi findings are UNCONFIRMED` and keeps the heuristic findings. Install sqlmap (`pip install sqlmap` or `sudo apt install sqlmap`) and rerun.

## Development

- **Tests:** `PYTHONPATH=security-testing-suite python -m pytest tests/ -q` — run from the repo root. ~700 tests under 2 s.
- **Signed commits:** the `testing` branch has a `required_signatures` ruleset. Don't disable gpg signing on commits.
- **SemVer:** `MAJOR.MINOR.PATCH` in `security-testing-suite/core/__init__.py`. Imports everywhere else.
- **Issue → PR flow:** open an issue, branch off `testing`, write the test first, implement, open PR → `testing`. Merges to `Stable` (main) only from `testing`.
