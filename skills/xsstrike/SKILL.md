---
name: xsstrike
description: Find and verify reflected and DOM cross-site scripting with dalfox (fast, JSON output) and XSStrike (payload generation, filter analysis and WAF detection). Use when a URL, parameter, form or recorded request reflects user input, when a filter blocks naive payloads, or when a task asks for XSS testing. Covers non-interactive flags, result parsing, filter bypass and browser verification with evidence.
---

# XSS Testing with dalfox and XSStrike

Two complementary scanners: dalfox is fast, verifies payloads in a DOM and writes JSON; XSStrike analyses reflection contexts, generates large payload sets and names the WAF in front of the target. Neither replaces confirmation in a real browser.

## Before you run

1. Test only in-scope hosts and parameters. When crawling, seed it from your own live URL list, never from links you did not check.
2. If `[OPSEC Guidelines]` are present, crawlers and payload floods are forbidden; run single-URL scans only when the task allows them.
3. Bash has no stdin. XSStrike prompts "Would you like to continue scanning?" after its first hit and crashes with `EOFError` without a TTY: `--skip` is mandatory. dalfox exit code 1 means findings, 0 means none.
4. XSStrike tries thousands of payloads (about 3,000 for a plain reflection). Local targets take seconds, remote ones minutes: pass `timeout_ms: 600000` or run in the background.

## Workflow

### 1. Find parameters that reflect input

```bash
dalfox url "https://host.example.com/page?guess=" --only-discovery --no-color
ffuf -u "https://host.example.com/page?FUZZ=test" -w /app/skills/xsstrike/wordlists/params.txt -mc 200 -mr "test" -s -noninteractive
```

Or take endpoints with parameters from the web-recon summary (`summarize_recon.py --katana`). Skip this step when the parameter is already known.

### 2. Scan with dalfox (seconds, verified findings)

```bash
dalfox url "https://host.example.com/search?q=test" -f jsonl -S --no-color --proxy "$HTTPS_PROXY" --scan-timeout 240 -r 50 -o dalfox.jsonl
dalfox url "https://host.example.com/login" -X POST -d "username=a&password=b" -f jsonl -S --no-color --proxy "$HTTPS_PROXY" -o dalfox-login.jsonl
dalfox url -i raw-http login.txt -f jsonl -S --no-color --proxy "$HTTPS_PROXY" -o dalfox-raw.jsonl
cat live_urls.txt | dalfox url -i pipe -f jsonl -S --no-color --proxy "$HTTPS_PROXY" --scan-timeout 120 -o dalfox-all.jsonl
python3 ${SKILL_DIR}/scripts/summarize_dalfox.py dalfox.jsonl
python3 ${SKILL_DIR}/scripts/summarize_dalfox.py dalfox-*.jsonl --min-confidence high --json
```

Add `--proxy` only when the system prompt says traffic recording is on (dalfox ignores the environment); without recording, drop the flag.

| dalfox flag | Meaning |
|---|---|
| `-f jsonl -o file` | one JSON object per finding plus a `meta` line |
| `-S` | silence everything except findings |
| `--scan-timeout S` | hard cap per target |
| `-r N` | requests per second; `--delay N` adds milliseconds between requests |
| `--retries N` | retry 5xx and transient errors (429 is always retried) |
| `-F` | follow redirects |
| `--min-confidence high` | keep only findings dalfox could execute in its DOM check |
| `--only-discovery` | only report parameters that reflect input; `--skip-mining-dict` skips the parameter dictionary |
| `-p name`, `--ignore-param name` | test one parameter / leave one out |
| `--custom-payload file` + `--only-custom-payload` | run your own payload list (one payload per line) instead of the built-in set |
| `-W file` | wordlist for parameter mining (`/opt/streetz/wordlists/burp-parameter-names.txt`) |
| `-e encoders` | payload encoders: `url`, `html`, `base64`, `unicode`, `2url`... (default `url html`) |
| `--custom-alert-value value` | what the payload calls in `alert()` (default `1`), to spot your payload in the page |
| `--deep-scan`, `--analyze-external-js` | test every payload even after a hit; analyse external same-origin script bundles |
| `--waf-bypass auto\|force\|off`, `--force-waf name`, `--waf-evasion` | WAF detection and payload mutation, a pinned WAF product, slow stealthy pacing |
| `--ignore-return 302,403` | skip responses with these HTTP status codes |
| `-H "Cookie: ..."`, `--cookies`, `--user-agent` | authenticated scans |
| `-b URL`, `--custom-blind-xss-payload payload` | blind XSS with any collector you can read: a public one or a listener you run; the second flag sets a payload of your own |
| `--poc-type curl\|httpie\|http-request` | print a reproduction command for every finding |
| `-X POST -d` / `-i raw-http file` / `-i pipe` / `-i har file` | POST body, raw request file, URLs on stdin, HAR file |

Summary kinds: `vulnerable` (severity, confidence, payload, evidence), `reflected-only` (input is echoed but not in an executable position: not a finding), `dom-static`, `informational`.

### 3. XSStrike: reflection context, filters and WAF (when dalfox found nothing or the input is filtered)

```bash
xsstrike -u "https://host.example.com/search?q=test" --skip --skip-dom --console-log-level GOOD --log-file xsstrike.log --file-log-level INFO
python3 ${SKILL_DIR}/scripts/summarize_xsstrike.py xsstrike.log --top 10
xsstrike -u "https://host.example.com/page" --path --skip --log-file xsstrike-path.log --file-log-level INFO
xsstrike --crawl -l 2 --seeds live_urls.txt --skip --skip-dom --log-file xsstrike-crawl.log --file-log-level INFO
xsstrike -u "https://host.example.com/search?q=test" --skip --skip-dom -f payloads.txt --log-file xsstrike-custom.log --file-log-level INFO
```

| XSStrike flag | Meaning |
|---|---|
| `--skip` | never prompt; required without a TTY |
| `--skip-dom` | skip the DOM vulnerability check (slow and rarely useful) |
| `--console-log-level GOOD` | print only successful payloads |
| `--log-file` / `--file-log-level INFO` | full log: parameter names, reflection counts, efficiency, confidence, WAF detection |
| `--data` (with `--json` for JSON bodies) / `--path` | POST body / inject into the URL path |
| `-f payloads.txt` | start from your own payload file instead of the built-in set |
| `--headers "Cookie: ..."`, `--proxy URL`, `--timeout S`, `--delay S` | authenticated scans, recording proxy, pace |
| `--fuzzer` | find reflecting parameters (slow, about 90s per URL; prefer `dalfox --only-discovery`) |
| `--crawl -l N --seeds file` | crawl from seed URLs to depth N, one vector per page |
| `--blind` | inject a blind XSS payload while crawling; point XSStrike's blind payload at a collector you can read |

XSStrike does not execute JavaScript. Every payload is a candidate: `confidence` stays at 10 even for trivial reflections, so rank by `efficiency` and prefer the shortest payload. Parse the log file, not the console: the console in `GOOD` mode omits parameter names.

### 4. Work a filter

When dalfox reports `reflected-only` or XSStrike reports `WAF: Online` or "payload filtered", the input is reflected but something strips or rejects the dangerous part.

1. Read what is blocked: the dalfox JSON `filter` field lists the `allowed` and `blocked` characters of the reflection; XSStrike's log names the WAF product and the payload that tripped it. dalfox's own `--waf-bypass auto` already mutates payloads for a detected WAF; `--waf-evasion` slows the pace.
2. Pick the branch that fits the reflection context: HTML tag content (event handlers on unusual tags: `<svg onload>`, `<details open ontoggle>`, `<body onpageshow>`), attribute value (`onfocus=alert(1) autofocus`, closing the attribute with `"` or a backtick), inside `<script>` (`-alert(1)-`, `</script><script>alert(1)</script>`), URL context (`javascript:alert(1)`), encoded contexts (`&#x3C;svg onload=alert(1)>`, `%3Csvg%2Fonload%3Dalert(1)%3E`). XSStrike's generated list is already sorted by efficiency for the context.
3. Feed the candidates through dalfox (`--custom-payload payloads.txt --only-custom-payload -e url,html,base64,unicode`) or the browser, one at a time: the first payload that executes in a real browser is the finding. `/opt/streetz/wordlists/fuzzing/XSS-Jhaddix.txt`, `XSS-Vectors-Mario.txt` and `XSS-Fuzzing.txt` are ready-made candidate lists.

### 5. Confirm in a browser

The strongest evidence is execution. With the playwright-cli skill: `playwright-cli -s=<intent id> open --browser chromium "<url with the payload>"`, check that the payload executed (dialog event or injected DOM marker) with `playwright-cli -s=<intent id> eval`, take `playwright-cli -s=<intent id> screenshot`, then close the session, and note the observation.

### 6. Capture request evidence

Re-request the payload URL with `curl` once. When traffic capture is enabled the exchange is recorded and can be bound to the finding. XSStrike (Python) and curl are recorded automatically; dalfox only with `--proxy`. Keep the response snippet that shows the unescaped payload.

## Write back

- `report_finding` after confirmation in a browser, or when the raw HTTP response visibly contains the payload in an executable position (unescaped `<script>`, inside an event handler or `javascript:` URL): `vulnclass` `Cross-Site Scripting (Reflected)` or `(DOM)`, `severity` medium by default, high when an administrator or session context is affected, `summary` with URL and parameter, `evidence` = payload, the reflection snippet and the browser observation, `traffic_refs` for the proof request, `intent_id`. A filter that was bypassed is part of the evidence.
- `record_fact`: reflected-only parameters, blocked characters, the WAF product and the payloads it rejects.
- Register newly found endpoints and parameters with `insert_assets` (`endpoint` with `params`).

## Rules

- Blind XSS callbacks may go to any collector you can read, a public one or a listener you run. Record the collector URL and the callback in the evidence.
- On 429 or CAPTCHA, lower the request rate and continue; stop only when [Operational constraints] require it.
- Never put working payloads into finding titles or summaries that the UI renders as Markdown; keep them in `evidence`.
