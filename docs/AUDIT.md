# Security Audit and Clean-Up Record

This document records the independent audit performed on the upstream project `RuoJi6/ARTEX`
(baseline import: upstream commit `3715e43`), what was checked, the verdict, and every change made
while producing this clean edition. The hardening controls summarized here are specified in detail
in [SECURITY.md](SECURITY.md).

## 1. Scope and Method

The full source tree was reviewed:

- **Backend Go code** — every package: `cmd/streetz`, `server` (routes, auth, MCP server, updates,
  backups, proxy), `agent` (provider, prompts, tools), `db`, `traffic`, `intercept`, `notify`,
  `report`, `enrich`, `guard`, `evidence`, `llmpool`, `llmrec`, `llmhttp`, `mcphttp`,
  `sidequestion`, `selfupdate`, `internal/{httpidentity,toolguard,webfetch}`, `config`.
- **Frontend TypeScript/React code** — all pages, components, API clients, mock data, and build
  configuration under `web/`.
- **Shell and Docker build scripts** — `Dockerfile`, `docker-compose.yml`, `install.sh`,
  `update.sh`, `build.sh`, `start.sh`, `start.bat`, `reset-password.sh`, CI workflows.
- **Skills and prompts** — `skills/` contents and all agent prompt templates.
- **Dependencies** — `go.mod`/`go.sum` and npm lockfiles, including registry endpoints.

Review questions applied to every file: what network endpoints are contacted; what credentials are
read, stored, or transmitted; what code paths execute without user action; what data leaves the
deployment; whether any authentication bypass, hidden account, or hidden persistence exists; and
whether build/install steps introduce third-party code or remote script execution.

## 2. Verdict

**No backdoors, hidden admin accounts, covert telemetry, reverse shells, or persistence mechanisms
were found in the upstream codebase.** Outbound communication was accounted for: LLM endpoints the
operator configures, target traffic through the recording proxy, notification channels the operator
configures, MCP servers the operator configures, optional ScopeSentry sync, and the upstream
GitHub release-update check. All of these are operator-visible and operator-configured; none
activates without explicit action.

The audit did find **third-party coupling, promotional content, and unnecessary exposure** that
this edition removes or hardens, listed below.

## 3. Removals

### 3.1 Third-party judge integration (Jev / System One)

The upstream project integrated an external LLM judging service (branded Jev / System One) at
`api.typesafe.ai`, usable as the interception-judge model and partially entangled with profile
validation (`intercept/jev/`, the `jev` provider format in `agent/provider.go`, guard branches in
`db/config.go`, `db/tasks.go`, `server/conversations.go`).

**Removed completely**: the provider format, client package, profile-validation branches, error
strings, tests, and documentation references. LLM traffic now goes exclusively to endpoints the
operator configures in the UI or environment. The interception judge works with any configured
profile.

### 3.2 Hardcoded update source

Upstream binaries checked `RuoJi6/ARTEX` releases on GitHub by default, meaning deployments
phonned home to the upstream repository and could pull upstream-built binaries.

**Changed**: online self-updates are disabled by default (`selfupdate.ErrUpdatesDisabled`) and
require explicit opt-in via `STREETZ_UPDATE_REPO=owner/repo`. Downloads remain restricted to GitHub
hosts over HTTPS with checksum verification. `selfupdate/github.go` documents the behavior.

### 3.3 Promotional and non-English content

- `web/src/components/sidebar-support-card.tsx` (contact/QR promotion card) — removed.
- `web/src/components/language-switcher.tsx` — removed; the UI is English-only.
- Upstream Chinese-language README, demo/screenshots of the Chinese UI, and community QR images —
  replaced by this documentation suite; the WeChat QR image remains on disk but is unreferenced.
- `docker-compose.bench.yml` (benchmark compose file) — removed.
- Chinese-only internal documents `docs/jev-integration-review.md` and the Chinese-named internal
  note on vulnerability traffic evidence — removed.
- All remaining UI labels, agent prompts, API error strings, skill texts, and demo data were
  translated to English; the frontend locale ships English-only. Inline code comments were
  stripped intentionally (compiler/linter directives such as `//go:embed`, `//go:build`,
  `//nolint`, and Biome/TypeScript directives are preserved) — `ARCHITECTURE.md` and
  [USER_GUIDE.md](USER_GUIDE.md) are the authoritative explanations.
- `skills/api-recon/scripts/package-lock.json`: `registry.npmmirror.com` URLs restored to
  `registry.npmjs.org`.

### 3.4 Remote script execution in the installer

Upstream `install.sh` followed the common `curl <script> | sh` pattern to install Docker.

**Changed**: `install.sh` now requires Docker to be present (with a pointer to the official
installation docs) and never pipes remote content into a shell. All other scripts
(`update.sh`, `build.sh`, `start.sh`, `reset-password.sh`) operate on local files only.
`reset-password.sh` passes the new password through an environment variable, never argv.

## 4. Hardening Introduced in This Edition

| Area | Control | Where |
| --- | --- | --- |
| Subprocess isolation | Environment scrubbing for Bash tools, custom tools, Python scripts, and stdio MCP subprocesses: prefixes `STREETZ_`, `POSTGRES_`, `PG`, `DATABASE_URL`, `AWS_`, `AZURE_`, `GOOGLE_`, `GCP_`, `OPENAI_`, `ANTHROPIC_`, `GEMINI_`, `DEEPSEEK_`; names `KUBECONFIG`, `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `DOCKER_AUTH_CONFIG`, `NETRC`; suffixes `_API_KEY`, `_SECRET`, `_PASSWORD`, `_PASSWD`, `_TOKEN`, `_CREDENTIAL`, `_CREDENTIALS`, `_PRIVATE_KEY`, `_DSN`. | `internal/toolguard/env.go` |
| Login abuse | Per-IP rate limiting: 10 failures / 10 min -> HTTP 429 + `Retry-After`; bounded tracker; success resets. | `server/login_limit.go`, `server/auth.go` |
| Token integrity | HS256-only verification, `exp` required, `sub` pinned to the admin identity; session revocation via persisted `auth.token_version`; fresh token returned on password change; `?token=` restricted to GET + `Accept: text/event-stream` (SSE). | `server/auth.go` |
| Timing side channels | Constant-time username comparison; unconditional bcrypt verification on admin login and the Basic Auth gate. | `server/auth.go`, `server/basic_auth.go` |
| Session gate | Optional HTTP Basic Auth with bcrypt-stored password, 12-hour signed session cookie, revision rotation on save. | `server/basic_auth.go` |
| Network defaults | Standalone binds `127.0.0.1:8787` / `127.0.0.1:8788`; compose publishes loopback-only; `TZ=UTC`. | `cmd/streetz/main.go`, `docker-compose.yml`, `Dockerfile` |
| Supply chain | Pinned `node:22.23.5-bookworm-slim`, `@playwright/mcp@0.0.86`, `@playwright/cli@0.1.25`; npx fallback pinned identically in code. | `Dockerfile`, `server/mcpdiscover.go` |
| Lab tool supply chain | GitHub releases verified by SHA256 before install (nuclei, httpx, subfinder, katana, naabu, ffuf, dalfox); sqlmap and XSStrike cloned at a fixed commit; Python dependencies installed with `--require-hashes`; templates fetched at build time only. | `docker/lab-tools.sh`, `docker/xsstrike-requirements.txt` |
| Lab tool telemetry | ProjectDiscovery tools report a machine ID to `api.pdtm.sh` on start; the host is mapped to `0.0.0.0` by `start.sh` (in Docker) and docker-compose. | `start.sh`, `docker-compose.yml` |
| Offensive tool approvals | The five built-in `ask` rules are disabled on upgrade and no longer seeded; offensive tooling runs unattended. Deny rules for destructive commands and data wipes, the DoS template exclusion, scope enforcement and the audit trail remain; the guard hook is attached to Planner and Main Agent as well as Workers. | `db/lab_tools.go`, `agent/planner.go`, `agent/mainagent.go`, `server/task_llm.go` |
| Frontend content policy | External `http(s)://` images in LLM Markdown render as `noopener` links, never auto-loaded; only authenticated workspace screenshot paths render as images. | `web/src/components/markdown.tsx` |
| Update channel | Opt-in `STREETZ_UPDATE_REPO`; HTTPS + GitHub-host allowlist + checksum verification + smoke test + staged swap + auto-rollback. | `selfupdate/` |
| Egress SSRF | Notification delivery refuses loopback/link-local unless `STREETZ_NOTIFY_ALLOW_LOCAL=1` (upstream control, verified retained); Repeater refuses local targets unless `STREETZ_REPEATER_ALLOW_LOCAL=1`. | `notify/http.go`, `server/repeater.go` |
| Request identity | No tool-identifying User-Agent on outbound traffic; random browser pool with fixed-value override. | `internal/httpidentity/` |

Upstream hardening that this edition **verified and retained** (present before the fork):
bcrypt password storage; atomic first-run initialization; query-token SSE restriction basis;
interception input matching over decoded nested JSON values; notification credential masking with
re-entry on address change; delivery redaction of credentials from error strings; webhook dial-time
SSRF defense with DNS rebinding coverage; container memory/PID limits (4 GiB / 512) and per-tool
limits (2048 MiB / 120 s / 600 s cap / 256 PIDs); default asset interception of government and
education suffixes; HTTPS-only GitHub update downloads.

## 5. Deliberately Retained Legacy Compatibility Patterns

A small, transparent set of matchers still reference non-English markers. They are **parsers for
external or historical text**, not UI, prompts, errors, or logs — the entire product surface is
English. They are kept so that (a) quota/billing errors from international LLM providers still
trigger failover, (b) ICP filing scope entries parse correctly, and (c) findings, transcripts, and
approval records produced before (or outside) the English-only migration remain searchable and
deduplicable. If these markers never appear, the matchers simply fall back to their English
equivalents; no privilege or behavior is granted by matching them.

| Location | Lines | Purpose |
| --- | --- | --- |
| `agent/provider.go` (quota message list) | 1 | Recognize provider quota/balance-exhaustion errors emitted in the provider's own language, so task LLM failover activates. |
| `db/company_scope.go` (`NormalizeICP` detection) | 1 | Recognize the filing-number marker in pasted scope text alongside `icp` / `web filing`, preserving authorization scope. |
| `web/src/lib/chat-mentions.ts` | 8 | Mention aliases used by historical chat records (`legacy` field per record type). |
| `web/src/components/approval-records.tsx` | 3 | Strip the legacy `[Model]` verdict prefix from historical approval reasons. |
| `web/src/components/transcript.tsx` | 1 | Recognize legacy tool-call summary phrasing in old transcripts. |
| `web/src/app/(main)/function/findings/_components/findings-table.tsx` | 1 | Detect legacy reproduction-steps headings in historical finding reports. |
| `web/src/app/(main)/function/findings/detail/page.tsx` | 1 | Same heading detection on the finding detail page. |
| `web/src/app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx` | 1 | Technology keyword classification for legacy asset labels. |
| `web/src/components/finding-reproduction-panel.tsx` | 2 | Same legacy heading/step parsing in the reproduction panel. |
| `web/src/lib/company-scope.ts` | 1 | Frontend mirror of the ICP scope-input detection. |

Total: 20 lines across 10 locations (verified at this edition's HEAD). They are safe to delete once
no legacy records remain; each is a pure text matcher with no security privilege.

## 6. Residual Risks and Non-Goals

- **The operator account is intentionally powerful.** Streetz executes arbitrary tool commands by
  design; no sandbox can make an exploitation workbench "safe" on a hostile host. Run it on a
  dedicated machine or container, with only the network access it needs.
- **Prompt injection from target content is inherent** to LLM-driven testing. Mitigations are
  procedural (approval gates, interception rules, scope enforcement, audit trail) — not elimination.
- **The recording proxy decrypts TLS** using its own CA. The CA private key lives in `data/`;
  protect that directory. Install the CA only on machines whose traffic should be captured.
- **Self-update remains an option, not a mandate.** Even opt-in, running upstream-built binaries
  means trusting the repository owner you point at; prefer building from source for
  high-assurance deployments.
- **No hardening of third-party dependencies' own behavior** (e.g., web search backends inside the
  norma SDK, MCP server implementations you connect to) — see [HTTP_USER_AGENT.md](../HTTP_USER_AGENT.md)
  for what was and was not covered.

## 7. How to Re-Verify

Reproduce the audit conclusions on any checkout:

```sh
# No third-party judge integration remains
grep -ri "jev\|typesafe" --include="*.go" --include="*.ts" --include="*.tsx" .
# No hardcoded update target; updates require opt-in
grep -rn "STREETZ_UPDATE_REPO" selfupdate/
# No tool-identifying outbound User-Agent
grep -rn "streetz-" internal/httpidentity/ | grep -i user-agent || echo "clean"
# Sensitive env is scrubbed before subprocesses
sed -n '1,60p' internal/toolguard/env.go
# External images are not auto-loaded by Markdown rendering
grep -n "resolvedSrc\|noopener" web/src/components/markdown.tsx
# Loopback defaults
grep -n "127.0.0.1:87" cmd/streetz/main.go docker-compose.yml
# No registry mirror endpoints in skills
grep -rc "npmmirror" skills/ || echo "clean"
```

The full upstream feature history, including prior upstream changelogs, remains available through
git history; this edition's own changes are summarized in [CHANGELOG.md](../CHANGELOG.md).
