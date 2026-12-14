# Streetz Security Model

This document describes the security model of the clean edition: what the software protects, what
it deliberately does not, the threat model, and every hardening control implemented in this
edition. The audit that produced these controls is documented in [AUDIT.md](AUDIT.md).

## 1. Authorized Use

Streetz drives real exploitation tooling. Using it against systems without authorization is illegal
in most jurisdictions. The conditions of use:

- Only test systems you own, or where you hold explicit, documented authorization (scope, rules of
  engagement, time windows).
- You are solely responsible for compliance with computer-misuse, data-protection, and
  telecommunications laws applicable to you and your targets.
- The built-in guardrails (interception rules, asset deny lists, scope enforcement) are safety nets,
  not authorization. Default asset interception denies government and education domain suffixes;
  keep them enabled unless your authorization explicitly covers such assets.
- The first sign-in requires accepting a usage notice; the software records tool executions,
  approvals, and traffic precisely so operators can demonstrate what was done.

## 2. Trust Model

| Actor / input | Trust level | Notes |
| --- | --- | --- |
| Operator (admin) | Fully trusted | Single account, username `Streetz`. Can run arbitrary tool commands through agents by design. |
| LLM providers | Trusted with prompts | Configure only endpoints you control or trust. All prompts, findings, and target data you send go to the configured endpoint(s). |
| LLM output | Untrusted | Rendered as Markdown with external image auto-loading disabled; executed only through the tool pipeline with interception/approval gates. |
| Target content (pages, banners, finding text) | Untrusted | Displayed safely; treated as potential prompt injection. The interception judge and approval flows snapshot inputs so humans can verify. |
| Skills, MCP servers, custom tools | Operator-vetted | These run code / receive traffic; only install ones you have reviewed. |

## 3. Authentication and Sessions

Implementation: `server/auth.go`, `server/login_limit.go`, `server/basic_auth.go`.

- **Single admin account.** The username is always `Streetz`; the password is stored as a bcrypt hash
  in the `settings` table (`auth.password_hash`). Password policy: at least 8 characters, at most
  72 bytes (bcrypt input limit).
- **First-run setup.** `POST /api/auth/init` sets the password exactly once (atomic
  insert-if-absent), preventing race-based re-initialization.
- **JWT sessions.** HS256-signed tokens, 7-day expiry. Verification is strict: `HS256` only,
  `exp` required, `sub` must equal `Streetz`. The signing key is a 32-character random string in
  `jwt.key` (0600), written next to the executable — deliberately outside the `data/` workspace so
  it is not exposed through file-preview features.
- **Session revocation.** Every token carries a `ver` claim that must match the persisted
  `auth.token_version` setting. Changing the password rotates the version server-side and returns a
  fresh token; resetting the password with `reset-password.sh` rotates it in the database — restart
  the service afterwards so the running process reloads it. Revocation is immediate and global.
- **Token transport.** `Authorization: Bearer`, or the `streetz_token` cookie. The query string
  `?token=` is accepted **only** for `GET` requests with `Accept: text/event-stream` (browser
  `EventSource` cannot set headers), and rejected on every other endpoint.
- **Login rate limiting.** Per source IP (from `RemoteAddr`): 10 failed attempts in a 10-minute
  window return HTTP 429 with `Retry-After`. The tracker is bounded (4096 IPs) and clears on
  success. Deployments behind a reverse proxy should not rely on this as the only control — see
  the trusted-proxy note under the MCP server.
- **Timing hardening.** Username comparison is constant time, and bcrypt verification runs
  unconditionally even when the username is wrong, preventing username-oracle and early-exit
  timing leaks. Failed logins return a generic error.
- **Optional HTTP Basic Auth gate.** An additional browser-native credential check in front of the
  whole app (including `/api/health`), configurable in Settings. Password stored as bcrypt; the
  username must be non-empty, at most 128 bytes, and contain no colon or control characters.
  After passing, a 12-hour `HttpOnly` session cookie (`streetz_basic_auth`, `SameSite=Strict`,
  `Secure` when TLS or `X-Forwarded-Proto: https`) avoids repeated prompts; saving the config
  rotates its signing revision, invalidating cookies issued by other browsers. The realm is
  `Restricted`; responses carry `X-Streetz-Auth: basic` so the frontend can re-authenticate in-page.
  `/mcp` is deliberately **not** covered (a single `Authorization` header cannot carry both Basic
  credentials and a bearer token); restrict `/mcp` with its IP allowlist instead.
- **Password reset.** `reset-password.sh` writes a new bcrypt hash via `pgcrypto` and rotates the
  token version; the password is passed through an environment variable, never argv.

## 4. Network and Deployment Defaults

- **Loopback by default.** The standalone binary listens on `127.0.0.1:8787` (UI/API) and
  `127.0.0.1:8788` (recording proxy). Docker passes `-addr :8787 -proxy :8788` inside the
  container, but `docker-compose.yml` publishes only `127.0.0.1:8787` and `127.0.0.1:8788` on the
  host. Exposing the UI beyond loopback requires a deliberate change; prefer an HTTPS reverse
  proxy ([DEPLOYMENT.md](DEPLOYMENT.md)).
- **Pinned supply chain.** Node base image `node:22.23.5-bookworm-slim`; `@playwright/mcp@0.0.86`
  and `@playwright/cli@0.1.25` pinned in the Dockerfile; `server/mcpdiscover.go` rewrites bare
  `npx @playwright/mcp` invocations to the same pinned version (or a locally installed
  `playwright-mcp` binary) so agents cannot silently float to newer releases.
- **`TZ=UTC`** in the image and compose file for consistent logs and schedules.
- **Self-update restrictions** (`selfupdate/github.go`): disabled unless `STREETZ_UPDATE_REPO`
  (format `owner/repo`) is set; HTTPS enforced; hosts restricted to
  `api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`,
  `raw.githubusercontent.com`; redirects re-checked; archive integrity verified against the
  release's `SHA256SUMS` before staging; failed boot loops roll back.
- **No outbound dependencies on upstream infrastructure.** No telemetry, license servers, or
  phone-home endpoints exist (see [AUDIT.md](AUDIT.md)).

## 5. Subprocess Isolation

### Environment scrubbing (`internal/toolguard/env.go`)

Every Bash tool, custom command, Python script, and stdio MCP server subprocess receives a
sanitized environment. Stripped by prefix: `STREETZ_`, `POSTGRES_`, `PG`, `DATABASE_URL`, `AWS_`,
`AZURE_`, `GOOGLE_`, `GCP_`, `OPENAI_`, `ANTHROPIC_`, `GEMINI_`, `DEEPSEEK_`. Stripped by exact
name: `KUBECONFIG`, `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `DOCKER_AUTH_CONFIG`, `NETRC`. Stripped by
suffix: `_API_KEY`, `_SECRET`, `_PASSWORD`, `_PASSWD`, `_TOKEN`, `_CREDENTIAL`, `_CREDENTIALS`,
`_PRIVATE_KEY`, `_DSN`. This prevents a model-directed command (or a malicious skill/MCP server)
from reading your database password, cloud keys, or LLM API keys out of the environment.

### Resource and output limits (`internal/toolguard/config.go`)

- Default per-command limits: 2048 MiB memory, 120 s timeout, 256 PIDs; an explicit `timeout_ms`
  is capped at 600 s (or the configured default, if higher).
- Memory enforcement: on Linux with delegated cgroup v2 (`STREETZ_TOOL_CGROUP_PARENT`), kernel
  memory/PID limits; otherwise a process-tree RSS+swap watchdog; `0` disables the memory cap.
- Output capture is capped (50 MiB) and truncated before entering model context, preventing
  context-flooding via tool output.
- The judge/approval layer can deny or hold dangerous commands before they run; intercepted input
  matching also covers decoded nested JSON values, so escaped newline/tab tricks do not bypass
  string rules.

### Approvals and what the platform still blocks (`db/lab_tools.go`)

Five built-in `ask` rules used to pause the tool call until an operator approved: sqlmap host/file/registry/privilege operations (`--os-shell`, `--os-pwn`,
`--os-cmd`, `--file-read/write`, `--reg-*`, `--priv-esc`, `--udf-inject`, `--dns-domain`,
`--risk 3`), sqlmap data access (`--dump`, `--dump-all`, `--sql-query`, `--sql-file`), nuclei runs
that select `dos`, `fuzz`, `brute-force` or `headless` templates, brute-force/exploitation tools
(hydra, medusa, patator, ncrack, crowbar, hashcat, john, msfconsole, msfvenom, zmap, masscan,
responder, bettercap, ettercap, mitm6) and nmap `--script` with `exploit`, `intrusive` or `vuln`.
They are no longer seeded: on upgrade `disableRetiredApprovalRules` turns them off once
(`lab_approval_rules_retired_v1`). The rows remain, so an operator can re-enable one, tighten its
pattern or add new `ask` rules in **System > Interception rules**; an enabled `ask` rule still waits
300 seconds and is denied on timeout.

The patterns anchor on the command position (start of the command, after `;`, `&&`, `|`, a
substitution, or a wrapper such as `sudo`, `timeout`, `env`, `python3 /path/sqlmap.py`), so findings
or facts that merely mention a tool do not raise prompts.

Offensive tooling therefore runs unattended: sqlmap whole-table dumps, password hashes, custom
queries, file reads and OS commands; credential lists without an attempt cap; nuclei CVE, fuzz,
brute-force, DoS, headless and out-of-band template classes; nmap `--script vuln,exploit`; and the
exploitation helpers of the web skills. What remains enforced, each as a rule you can
inspect and switch off: deny rules for destructive commands (`rm -rf` on system paths,
`mkfs`, `dd` to a disk, fork bombs, shutdown, kill-all, disk wipe, firewall flush), for data-wipe
statements (`DROP`, `TRUNCATE`, MongoDB `drop`, Redis `FLUSH`) and for deletion over HTTP
(`DELETE` requests, deletion-like paths); the
asset deny lists with the `.gov`/`.edu` defaults and the per-task allow/deny rules checked
when intents are dispatched and assets are inserted; environment scrubbing and per-command
resource limits. The exfiltration-pipe rule is seeded disabled. These are guardrails against
accidental damage, not a sandbox: a determined model can obfuscate any command, which is why scope is enforced
separately and every execution is audited.

### Lab tool layer supply chain (`docker/lab-tools.sh`)

The offensive tools in the image are installed at build time from pinned sources: ProjectDiscovery
releases and ffuf/dalfox are downloaded by exact version and verified with SHA256 before
installation; sqlmap and XSStrike are git clones pinned to a commit; Python dependencies are
installed with `pip --require-hashes`; whatweb, wafw00f, gobuster, dirb and dnsrecon come from
Debian packages; nuclei templates are fetched once during the build. Nothing is downloaded at
runtime except an explicit `nuclei -update-templates` by an operator. The sqlmap and XSStrike
wrappers run the pinned clones, not distribution packages, so the versions documented in the skills
are the versions in the image.

## 6. Frontend Hardening

`web/src/components/markdown.tsx`:

- LLM-rendered Markdown **never auto-loads external images.** Only three authenticated forms
  render as `<img>`: `workspace://...`, `findings/screenshots/...`, and `/api/workspace/preview?...`
  — fetched via an authenticated endpoint with the bearer token. External `http(s)://` image
  references render as clickable links with `rel="noopener noreferrer"`. This blocks IP leakage and
  beacon-based exfiltration via report content.
- `defaultUrlTransform` sanitizes all other URLs; links open in new tabs with `noopener`.

`web/src/lib`: the bearer token is attached only to same-origin API calls; SSE is same-origin by
default; mock mode (`NEXT_PUBLIC_MOCK=1`) never performs real requests.

## 7. Egress Controls

- **Webhook/notification delivery** (`notify/http.go`): dial-time SSRF protection with DNS
  rebinding coverage; loopback and link-local targets refused unless `STREETZ_NOTIFY_ALLOW_LOCAL=1`;
  cross-host redirects rejected; credentials never appear in stored error strings (URLs are
  redacted to scheme://host).
- **Repeater** (`server/repeater.go`): localhost/link-local targets refused unless
  `STREETZ_REPEATER_ALLOW_LOCAL=1` — prevents the tool from being repurposed against the Streetz host
  or nearby services.
- **MCP clients** may optionally skip TLS verification per server (operator choice for self-signed
  endpoints); stdio MCP subprocesses inherit the scrubbed environment.
- **Outbound User-Agent policy** ([HTTP_USER_AGENT.md](../HTTP_USER_AGENT.md)) removes tool
  fingerprints from target-facing traffic; control-plane traffic to your LLM/MCP/notification
  endpoints is not fingerprint-hidden.
- **Lab tool telemetry.** The ProjectDiscovery tools in the image (httpx, nuclei, katana,
  subfinder) report version, OS, architecture and a machine ID to `api.pdtm.sh` on every start and
  offer no working opt-out (`PD_DISABLE_TELEMETRY` is ignored by these builds). `start.sh` inside
  Docker and the `extra_hosts` entry in docker-compose.yml map that host to `0.0.0.0`, so the call
  fails immediately; the tools are unaffected. Standalone Linux deployments that want the same
  guarantee should block the host at the firewall or in `/etc/hosts`.

## 8. MCP Server Exposure

When enabled (Settings), `/mcp` is a stateless Streamable HTTP JSON endpoint for external agents:

- Dedicated `streetz_mcp_...` bearer tokens; scopes `read`, `task:create`, `task:control`; optional
  company restriction, unfinished-task cap, hourly task-creation cap, expiry, immediate revocation.
- Every call is audited (token, tool, arguments, outcome, source address; last 20,000 entries),
  including denied calls.
- Source IP/CIDR allowlist checked before the token; behind a reverse proxy, configure trusted
  proxies so the real client IP is taken from `X-Forwarded-For` (rightmost non-trusted entry).
- No CORS headers; browser cross-origin requests carrying `Origin` are rejected with 403.
- `/mcp` bypasses HTTP Basic Auth (header conflict) — use the allowlist for network-level
  restriction, and HTTPS whenever tokens cross untrusted networks.

## 9. Secrets at Rest

| Secret | Location | Notes |
| --- | --- | --- |
| Admin password | `settings.auth.password_hash` (bcrypt, cost from backend default) | Never logged; reset via script rotates tokens. |
| JWT signing key | `jwt.key` beside the binary (0600) | Auto-generated 32 random alphanumerics. |
| LLM API keys | `llm_profiles` table | Masked in UI responses; excluded from MCP server listings; stripped from subprocess environments. |
| MCP server tokens | `api_tokens` table (hash) | Plaintext shown once at creation; only prefix stored for display. |
| Postgres password | `.env` / `config.json` | Scrubbed from subprocess env (`POSTGRES_*`, `PG*`, `DATABASE_URL*`). |
| Backup archives | Downloaded file | Contain the database and data dir but exclude `jwt.key` and server logs; store them securely. |

## 10. Threat Model Summary

| Threat | Mitigation |
| --- | --- |
| Internet-exposed admin UI | Loopback defaults, loopback-only compose publishing, optional Basic Auth, login rate limiting, HTTPS guidance. |
| Stolen session token | 7-day expiry, token-version revocation on password change/reset, `HttpOnly`/`Secure`/`SameSite` cookie handling. |
| Brute-force login | 10 failures / 10 min per IP with 429 + `Retry-After`. |
| Credential theft by agent-run commands | Subprocess environment scrubbing; secrets never in argv; masked storage. |
| Malicious / jailbroken LLM behavior | Command interception rules, LLM judge with human approval, asset deny/allow lists, scope enforcement, resource and timeout caps, full audit trail. |
| Data exfiltration via rendered content | External image auto-loading disabled; authenticated-only image rendering; `noopener` links. |
| SSRF via notifications / Repeater | Dial-time loopback/link-local refusal with explicit opt-in env vars; redirect and DNS-rebinding checks. |
| Supply-chain drift | Pinned Node image and Playwright MCP/CLI versions; update downloads restricted to GitHub over HTTPS with checksum verification; opt-in update source. |
| Compromised backup archive | Restore validates schema compatibility and version; password/token rotation on migration; `jwt.key` excluded from backups. |

## 11. Deliberate Legacy Compatibility Patterns

A minimal set of matchers still contains non-English string markers. They exist **only** to parse
external, historical, or provider-side text — no UI label, prompt, API error, or log message in
this edition is written in any language other than English:

- **LLM quota/billing error classification** (`agent/provider.go`, one string list): some
  international LLM providers return quota/balance-exhaustion messages in their own language; these
  markers let task failover detect that case. Matching is input classification, not output.
- **ICP filing number parsing** (`db/company_scope.go`, one regex term): scope text pasted from
  Chinese-registrar pages contains the filing marker; the parser recognizes it alongside `icp` and
  `web filing` so authorization scope is not silently dropped.
- **Frontend parsers for pre-existing records** (18 regex/matcher lines across
  `web/src/lib/chat-mentions.ts`, `web/src/lib/company-scope.ts`,
  `web/src/app/(main)/function/findings/_components/findings-table.tsx`,
  `web/src/app/(main)/function/findings/detail/page.tsx`,
  `web/src/app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx`,
  `web/src/components/finding-reproduction-panel.tsx`,
  `web/src/components/approval-records.tsx`, `web/src/components/transcript.tsx`): they recognize
  headings, `[Model]` verdict prefixes, tool-call summaries, technology keywords, and mention
  aliases that older LLM-generated findings, transcripts, and approval records (and transcripts
  produced by other-language providers) may contain, so historical data remains readable and
  deduplication still works after the English-only migration.

All of these are fail-open *parsers* — if the marker language disappears, matching simply falls
back to the English equivalents; nothing is granted privileges by containing any particular text.
They are listed here for transparency and can be removed once no legacy records remain.

## 12. Vulnerability Reporting

Report security issues privately to the maintainers of your distribution source. Include
reproduction steps, affected commit, and impact assessment. Do not open public issues for
unreleased vulnerabilities. Given the tool's nature, always state that your report concerns this
codebase and not activity against third-party systems.
