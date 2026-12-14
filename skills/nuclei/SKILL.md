---
name: nuclei
description: Template-based vulnerability scanning with nuclei, templates preinstalled. Use to check live web hosts for known CVEs, exposures, misconfigurations, default logins and missing security headers, with machine-readable output, measured time budgets and a triage workflow that turns matches into verified findings.
---

# Nuclei Scanning

nuclei matches thousands of community templates against live hosts. Its output is a list of leads: every result is reproduced, and the exploitable ones are worked further before it is reported.

## Before you run

1. Use only hosts from your live list that are inside the task's authorized scope. Never follow links to new hosts.
2. If `[OPSEC Guidelines]` are present in your system prompt, nuclei counts as large-scale scanning and is forbidden unless the task explicitly allows it. Say so in your result.
3. `streetz-tools` shows the installed version. Templates are baked into the image at `/root/nuclei-templates` (about 14,000). `nuclei -update-templates` refreshes them, needs Internet and is only for operator-approved updates.
4. Bash has no stdin. Full runs exceed the default 120s limit: pass `timeout_ms: 600000` or run with `run_in_background: true` and read the output file afterwards.

## Standard flags (use on every run)

| Flag | Why |
|---|---|
| `-duc` | no update check: templates are baked into the image and the update endpoint is blocked. |
| `-headless -system-chrome` | DOM-based templates need a browser and the image ships only the Chromium of the `playwright-cli` skill. Make it findable once per container, then run with both flags: `ln -sf "$(ls -d ~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome \| head -1)" /usr/bin/chromium`. If nuclei still cannot start a browser, `nuclei -h \| grep -i chrome` shows what the installed version offers. |
| `-rl 50 -c 10 -timeout 5 -retries 1` | request rate and timeouts that suit shared targets; raise `-rl` on lab or dedicated hosts. |
| `-jsonl -silent -o nuclei.jsonl` | machine-readable results, clean stdout |
| out-of-band checks are on by default | nuclei registers with its public Interactsh server, so blind templates (SSRF, blind command injection, blind RCE) run without further setup. When engagement data must not reach a third party, run your own Interactsh server and pass `-iserver <url> -itoken <token>`; `-no-interactsh` switches the checks off. |

No template class is excluded: `dos` and `code` templates run when the selection includes them.

Never add `-proxy`, even when traffic recording is on: nuclei's raw-socket templates (`unsafe: true`, common in the exposure and misconfig categories) get no reply through an HTTP proxy and nuclei hangs until Bash kills it (measured: the same run finishes in 41 s directly and never returns through the recording proxy). Its requests are therefore not recorded; every reported issue is confirmed with a `curl -i` request, which is recorded and becomes the `traffic_refs` evidence.

## Time budget (measured on one small host)

| Template selection | Duration | Use |
|---|---|---|
| `-tags exposure,misconfig,panel,default-login,technologies` | ~70s | fast profile per host |
| `-tags cve` | ~80s | known product CVEs |
| `-tags fuzz,brute-force` | 1-3 min | filter bypass and credential templates; heavy on the target |
| `-severity critical,high,medium` | ~2.5 min | severity-driven sweep |
| no filter (all templates) | ~3.5 min | complete run, background only |

## Commands

```bash
nuclei -list live_urls.txt -tags exposure,misconfig,panel,default-login,technologies -duc -rl 50 -c 10 -timeout 5 -retries 1 -jsonl -silent -o nuclei-fast.jsonl
nuclei -list live_urls.txt -severity critical,high,medium -duc -rl 50 -c 10 -timeout 5 -retries 1 -jsonl -silent -o nuclei-sev.jsonl
nuclei -u https://host.example.com -id CVE-2024-1234 -duc -jsonl -silent -o nuclei-one.jsonl
nuclei -list live_urls.txt -t /root/nuclei-templates/http/cves/2024/CVE-2024-1234.yaml -duc -jsonl -silent -o nuclei-one.jsonl
nuclei -u https://host.example.com -tags ssrf,oop,rce -duc -jsonl -silent -o nuclei-oob.jsonl
nuclei -u https://host.example.com -iserver https://oast.example.com -itoken "$TOKEN" -tags ssrf,oop,rce -jsonl -silent -o nuclei-oob-private.jsonl
nuclei -u https://host.example.com -tags dos -duc -jsonl -silent -o nuclei-dos.jsonl
nuclei -l live_urls.txt -headless -system-chrome -duc -jsonl -silent -o nuclei-headless.jsonl
```

`live_urls.txt` comes from the web-recon skill (`run_recon.py` or `summarize_recon.py --urls-out`). `--jsonl` files are merged by the summarizer, so run several profiles into separate files and summarize them together.

Find templates for a product you fingerprinted:

```bash
ls /root/nuclei-templates/http
grep -rli "wordpress" /root/nuclei-templates/http/misconfiguration | head
```

## Summarize

```bash
python3 ${SKILL_DIR}/scripts/summarize_nuclei.py nuclei-*.jsonl --min-severity info
python3 ${SKILL_DIR}/scripts/summarize_nuclei.py nuclei-sev.jsonl --min-severity medium --show-curl --show-description
python3 ${SKILL_DIR}/scripts/summarize_nuclei.py nuclei-*.jsonl --json
```

It deduplicates by template, endpoint and matcher and prints severity-ordered results with CVE ids, CVSS scores, extracted values and an optional reproduction `curl` command.

## Triage: from match to finding

nuclei reports matches, including false positives. A generic test page has matched a "Timesheet Next Gen XSS" CVE template just because a parameter was reflected.

1. **CVE and exploit-class matches**: re-send the `--show-curl` command. A finding is confirmed only when the response actually shows the vulnerable behaviour (the injected value executed, the vulnerable endpoint returned the expected content). Confirmed issues with real impact go to the sqlmap, xsstrike or web-inject skills for the next step (dump data, execute a command, prove script execution) and become findings with that evidence. If you cannot confirm it, `record_fact` with confidence `inferred` and state why.
2. **Default logins** (`default-login` templates verify a credential pair with a single request): a match means the login works. Confirm it once with `curl -i` (recorded), record the credential pair via `record_intelligence`, and report it as critical. After logging in, work the panel as the goal requires and record what it gives access to.
3. **Exposures and misconfigurations** (missing security headers, cookies without `HttpOnly`/`Secure`, exposed `.git`, `.env`, directory listings, panel pages): confirm with one `curl -i` request. Exposed source control, backups and credentials are high-impact leads: pull the file, store it in the Intent directory and check for reusable secrets (`record_intelligence`). Missing headers are hardening findings: report them when the task asks for them, otherwise `record_fact`.
4. **Panels and technologies**: `insert_assets` the panel URL and product version; the version drives the `-tags cve` run and manual exploit search.

## Write back

- `report_finding` only for reproduced issues: `vulnclass` (for example `Exposure`, `Default Credentials`, `Missing Security Header`, `CVE-2024-1234`), `severity` as verified (downgrade info-level hardening items to `low`, upgrade confirmed default logins and exposures to `critical`/`high`), `summary` with host and path, `evidence` = the reproduction request plus the proving response lines, `traffic_refs` with the recorded request IDs in roles `baseline`/`proof`, `intent_id`.
- `record_fact` for unverified matches, coverage gaps and "no findings" results, with the command and the count of templates run.

## Rules

- On 429, CAPTCHA or WAF block pages, lower `-rl`, continue with the remaining templates and record the protection as a fact. Stop only when [Operational constraints] require it.
- A `dos` template match is a finding when the task includes availability testing: report the template id and the observed effect.
- Summarize; never paste raw JSONL into facts or findings.
