# Streetz Configuration Reference

Every environment variable, command-line flag, config file field, and build-time setting in the
clean edition, verified against the source. In-app settings are covered at the end.

Precedence rules:

- **Database**: `STREETZ_PG_DSN` env var > `config.json` `database` section (field-by-field or a
  single `database.dsn`; `dsn` wins when both are present) (`config/config.go`).
- **Config file path**: `STREETZ_CONFIG` env var > `config.json` in the working directory >
  `config.json` beside the executable (`config/config.go`).
- **Skill directory**: `STREETZ_SKILL_DIR` env var > `config.json` `skill_dir` > `skills/` beside the
  executable.
- **User-Agent**: explicit request headers (including explicit empty) > `STREETZ_HTTP_USER_AGENT` >
  random browser pool (`internal/httpidentity`).
- **LLM role resolution**: agent-specific binding > task profile chain > global pool/default.

## 1. Command-Line Flags (`cmd/streetz/main.go`)

| Flag | Default | Description |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8787` | HTTP listen address for the UI, REST API, and SSE. Loopback by default. |
| `-proxy` | `127.0.0.1:8788` | Traffic recording proxy listen address. Empty string disables the proxy. |
| `-data` | `data/` beside the executable | Data directory for SQLite stores (traffic, evidence) and other runtime files. |

`start.sh` / `start.bat` pass any extra arguments through to the binary, e.g.
`./start.sh -addr :8787 -proxy :8788`. The Docker image `CMD` is
`["-addr", ":8787", "-proxy", ":8788"]`.

Exit codes: `0` normal shutdown; `75` restart requested (staged self-update) — the supervisor
relaunches; `1` startup aborted (e.g., a pending backup restore is incomplete).

## 2. Config File (`config.json`)

Path resolution: `STREETZ_CONFIG` overrides; otherwise `config.json` is looked up in the current
working directory, then next to the executable. See `config.example.json` for a commented template
(the example file itself contains comments in the `_comment*` keys; only the documented fields are
read).

```json
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "streetz",
    "password": "",
    "dbname": "streetz",
    "sslmode": "disable"
  },
  "skill_dir": ""
}
```

| Field | Default | Description |
| --- | --- | --- |
| `database.dsn` | empty | Full PostgreSQL connection string. When non-empty, the individual fields below are ignored. |
| `database.host` | `127.0.0.1` (when built into a DSN) | Database host. |
| `database.port` | `5432` | Database port. |
| `database.user` | — | Database role. |
| `database.password` | — | Role password. |
| `database.dbname` | — | Database name. |
| `database.sslmode` | `disable` | libpq sslmode (`disable`, `require`, ...). |
| `skill_dir` | `skills/` beside the executable | Root directory containing one subdirectory per skill (each with `SKILL.md`). Relative paths resolve against the working directory. |

The DSN assembled from fields is
`postgres://user:password@host:port/dbname?sslmode=<sslmode>`. Log output redacts the password
(`config.Redact`).

## 3. Environment Variables

### 3.1 Core runtime

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_PG_DSN` | unset | PostgreSQL connection string; overrides `config.json`. | `config/config.go` |
| `STREETZ_CONFIG` | unset | Explicit path to the config file. | `config/config.go` |
| `STREETZ_SKILL_DIR` | unset | Explicit skill root directory. | `config/config.go` |

### 3.2 LLM bootstrap

These seed the default provider used when no profile is configured in the UI; profile-level
settings in the UI take precedence for tasks.

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_LLM_PROVIDER` | unset | `anthropic`, `openai`, `openai-responses`, or `gemini`. | `agent/provider.go` |
| `ANTHROPIC_API_KEY` | unset | API key for the Anthropic format. | `agent/provider.go` |
| `OPENAI_API_KEY` | unset | API key for the OpenAI formats. | `agent/provider.go` |
| `GEMINI_API_KEY` | unset | API key for the Gemini format. `GOOGLE_API_KEY` is accepted as a fallback. | `agent/provider.go` |
| `STREETZ_LLM_BASE_URL` | provider default | Override the endpoint base URL (e.g., an OpenAI-compatible server or gateway). | `agent/provider.go` |
| `STREETZ_LLM_MODEL` | provider default | Model identifier. | `agent/provider.go` |
| `STREETZ_LLM_PROXY` | unset | Dedicated proxy for LLM traffic (`http://`, `https://`, `socks5://`, `socks5h://`, with optional user:pass). Empty means direct connection (no fallback to `HTTP_PROXY`/`HTTPS_PROXY`). | `agent/provider.go` |
| `STREETZ_LLM_STREAM` | `1` | Set to a falsy value (`0`, `false`, `off`, `no`) to disable streaming for the env-seeded provider. | `agent/provider.go` |
| `STREETZ_LLM_CONTEXT_WINDOW_K` | unset (`200`) | Context window in thousands of tokens (used range 32–1000). Set it to the model's window, e.g. `131` for a 131072-token model, so compaction starts before the model's limit. | `agent/provider.go` |
| `STREETZ_LLM_MAX_TOKENS` | unset | Maximum output tokens per response, e.g. `32768`. Unset leaves the limit to the model server. | `agent/provider.go` |

Note for Docker: `.env.example` lists `GEMINI_API_KEY`, but `docker-compose.yml` forwards only
`ANTHROPIC_API_KEY` and `OPENAI_API_KEY`; add a `GEMINI_API_KEY: ${GEMINI_API_KEY:-}` entry to the
compose `environment:` block if you use Gemini via env vars.

### 3.3 Tool sandbox (`internal/toolguard/config.go`)

| Variable | Default | Description |
| --- | --- | --- |
| `STREETZ_TOOL_MEMORY_LIMIT_MB` | `2048` | Per-command memory limit in MiB. `0` (or `off`/`false`/`disabled`/`none`) disables the memory cap. |
| `STREETZ_TOOL_TIMEOUT_S` | `600` | Default wall-clock timeout per tool command, in seconds (also the cap for an explicit `timeout_ms`). Must be > 0. |
| `STREETZ_TOOL_PIDS_LIMIT` | `256` | PID limit applied where cgroup v2 delegation is available. `0` disables. |
| `STREETZ_TOOL_CGROUP_PARENT` | unset | Linux only: a delegated cgroup v2 parent under which per-command subgroups are created. Empty uses the service's own cgroup. |

An explicit per-call `timeout_ms` is capped at 600 s (or at `STREETZ_TOOL_TIMEOUT_S` if you raised
it above 600). Output per command is capped at 50 MiB before truncation. Startup logs and
`GET /api/system/metrics` (`limits` field) report the effective values.

### 3.4 Network identity and egress

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_HTTP_USER_AGENT` | unset (random pool) | Fixed User-Agent for Streetz's own outbound requests. Trimmed; printable ASCII only; invalid/empty values fall back to the 20-sample random browser pool. See [HTTP_USER_AGENT.md](../HTTP_USER_AGENT.md). | `internal/httpidentity/useragent.go` |
| `STREETZ_NOTIFY_ALLOW_LOCAL` | unset | Set to `1` to allow notification/webhook delivery to loopback and link-local targets (needed for local SMTP relays or local webhook receivers). | `notify/http.go` |
| `STREETZ_REPEATER_ALLOW_LOCAL` | unset | Set to `1` to allow the request Repeater to target localhost/link-local addresses. | `server/repeater.go` |

### 3.5 Shodan

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_SHODAN_API_KEY` | unset | Shodan API key for the `shodan_*` tools. Used when no key is saved in **System > Settings > Shodan**; the settings value wins when both exist. The key is never returned by the API, included in prompts or passed to tool subprocesses. | `server/shodan.go` |

### 3.6 Updates

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_UPDATE_REPO` | unset | Opt-in for online self-updates, format `owner/repo`. When unset, update checks are disabled (`selfupdate.ErrUpdatesDisabled`). Downloads are restricted to GitHub hosts over HTTPS and verified against `SHA256SUMS`. | `selfupdate/github.go` |
| `STREETZ_SELFUPDATE_SMOKE` | unset | Internal only: set by the updater itself during the post-swap smoke test. Do not set manually. | `selfupdate/bootstrap.go` |

### 3.7 Side questions

| Variable | Default | Description | Verified in |
| --- | --- | --- | --- |
| `STREETZ_BTW_MAX_OUTPUT_TOKENS` | provider default | Output token cap for `/btw` side-question answers; accepted range 256-32768, other values are ignored. | `server/side_questions.go` |

### 3.8 Standard environment honored

`TZ` — the Docker image and compose file default it to `UTC`; it affects log timestamps and
schedule rendering. `HTTP_PROXY`/`HTTPS_PROXY` are intentionally **not** used by LLM traffic
(use `STREETZ_LLM_PROXY` or per-profile proxy settings); Go's default transport proxy behavior may
still apply to unrelated standard-library calls, so prefer explicit Streetz knobs.

## 4. Docker Compose / `.env` Variables

From `docker-compose.yml` and `.env.example`:

| Variable | Default (`*.env.example`) | Description |
| --- | --- | --- |
| `STREETZ_IMAGE` | `streetz` | Image repository. The clean edition defaults to a locally built image; set to a registry path if you publish one. |
| `STREETZ_TAG` | `local` | Image tag. |
| `POSTGRES_USER` | `streetz` | PostgreSQL superuser name (compose + healthcheck). |
| `POSTGRES_PASSWORD` | **required** | PostgreSQL password; compose fails to start without it. |
| `POSTGRES_DB` | `streetz` | Database created on first start. |
| `TZ` | `UTC` | Timezone in both containers. |
| `ANTHROPIC_API_KEY` | empty | Forwarded into the streetz container. |
| `OPENAI_API_KEY` | empty | Forwarded into the streetz container. (`GEMINI_API_KEY` exists in `.env.example` but is not forwarded by the compose file by default — see 3.2.) |
| `STREETZ_LLM_PROVIDER` / `STREETZ_LLM_MODEL` / `STREETZ_LLM_BASE_URL` / `STREETZ_LLM_PROXY` / `STREETZ_LLM_CONTEXT_WINDOW_K` / `STREETZ_LLM_MAX_TOKENS` | empty | Forwarded; see 3.2. |
| `STREETZ_HTTP_USER_AGENT` | empty | Forwarded; see 3.4. |
| `STREETZ_SHODAN_API_KEY` | empty | Forwarded; see 3.5. Set it in `.env` (git-ignored) rather than in the compose file. |
| `STREETZ_TOOL_MEMORY_LIMIT_MB` | `2048` | Forwarded; see 3.3. |
| `STREETZ_TOOL_TIMEOUT_S` | `600` | Forwarded; see 3.3. |
| `STREETZ_TOOL_PIDS_LIMIT` | `256` | Forwarded; see 3.3. |
| `STREETZ_MEMORY_LIMIT` | `4g` | Compose `mem_limit` **and** `memswap_limit` for the streetz container (swap disabled by equality). |
| `STREETZ_PIDS_LIMIT` | `2048` | Compose `pids_limit` for the streetz container: the server, every tool process and every browser the agents open count against it together (one Chromium takes about 150). When it is reached the backend stops with `fatal error: newosproc` and restarts itself. PostgreSQL is not limited by these. |

Published ports are fixed at `127.0.0.1:8787:8787` and `127.0.0.1:8788:8788`; bind mounts are
`./data:/app/data` and `./skills:/app/skills`; `host.docker.internal` maps to the host gateway.
The container command is `-addr :8787 -proxy :8788`.

The `STREETZ_UPDATE_REPO` variable is **not** in the compose environment by default; add it to the
`environment:` block if you intentionally enable online updates in Docker.

## 5. Frontend Build-Time Variables (`web/`)

These are baked in by `next build` / `next build:static` and have no runtime effect:

| Variable | Default | Description |
| --- | --- | --- |
| `NEXT_PUBLIC_MOCK` | unset | `1` builds/ran the UI with mock data only (`web/src/lib/mock/`) — demo mode, no backend calls. |
| `NEXT_PUBLIC_SSE_BASE` | same-origin | Base URL for SSE connections; only needed when the event stream must come from a different origin than the page. |
| `NEXT_EXPORT` | unset | Set to `1` by the `build:static` script to request the static export consumed by `go:embed`. |

## 6. Build Script Variables (`build.sh`)

| Variable | Default | Description |
| --- | --- | --- |
| `STREETZ_TARGETS` | all supported (release) or current platform | Comma-separated `os/arch` list. |
| `STREETZ_BUILD_VERSION` | `git describe` (stripped `v`) | Version embedded via `-X main.version` and used in archive names. |
| `STREETZ_OUTPUT` | `dist/streetz-<os>-<arch>/streetz` | Binary path in single-target mode. |
| `STREETZ_OUTPUT_DIR` | `dist` | Output directory. |
| `STREETZ_PACKAGE_DIR` | `STREETZ_OUTPUT_DIR` | Release archive directory. |
| `STREETZ_COMPRESS` | `off` | UPX mode: `off`, `auto`, or `required` (`--upx` sets `required`, `--no-compress` disables). |
| `STREETZ_UPX_ARGS` | `--best --lzma` | Arguments passed to UPX. |
| `STREETZ_SKIP_FRONTEND` | `0` | `1` reuses an existing `server/webui/dist`. |
| `STREETZ_SKIP_NPM_CI` | `0` | `1` skips `npm ci` during the frontend rebuild. |
| `STREETZ_GOSUMDB` | `sum.golang.org` | Go checksum database. |

Flags: `--release` (all targets + zips + `SHA256SUMS`), `--target os/arch`, `--upx`,
`--no-compress`, `--help`.

## 7. In-App Settings (Database-Backed)

Configured in the UI and persisted in the `settings` table / dedicated tables; listed here because
there is no config-file equivalent:

- **LLM profiles** (`llm_profiles` table): format, base URL, model, API key, streaming, context
  window, output token limit + field name, retries/backoff per layer, session header, proxy; global
  active profile; per-task chains; global pool rotation/health.
- **HTTP Basic Auth gate** (`settings` key `auth.http_basic`): enabled, username, bcrypt hash,
  revision (rotated on save to invalidate old session cookies).
- **Auth** (`settings`): `auth.password_hash` (admin bcrypt), `auth.token_version` (session
  revocation).
- **MCP server** (`/mcp`): enable flag, tokens with scopes/company limits/quotas/expiry, source IP
  allowlist, trusted proxies, call audit (last 20,000 calls).
- **Worker concurrency**: global worker count and named worker pools; optional global task
  concurrency limit; per-task overrides.
- **Traffic & security**: traffic recording on/off, LLM recording on/off, global egress proxy,
  proxy pool with health/auto-reconnect, custom IP echo service, experimental compaction mode,
  task intelligence recording. Traffic recording is off by default; enable it for lab tasks so
  scanner requests are stored and can be bound to findings (see "What gets recorded" in
  [USER_GUIDE.md](USER_GUIDE.md)).
- **Lab tool declarations** (`tools` rows with `kind=shell`, seeded once by the
  `lab_shell_tools_v1` flag): one per installed tool, with `exec.binary`. They are announcements,
  not executables; disable a row in **System > Tool** to hide a tool from agents.
- **Notifications**: channels (webhook, Telegram, email, DingTalk, Feishu, WeCom), per-instance
  rate limits and filters, digest schedule, global backlink base URL.
- **Interception**: command rules (string/regex, enable/disable), LLM judge model + failure
  policy, per-task allow/deny rule sets; global asset interception rules with built-in
  government/education denies.
- **Update settings**: update-only proxy (http/https/socks5/socks5h, with credentials); the update
  source itself comes only from `STREETZ_UPDATE_REPO`.

## 8. Quick Recipes

Local LLM on `127.0.0.1:8000/v1`, standalone binary:

```bash
export STREETZ_PG_DSN='postgres://streetz:pw@127.0.0.1:5432/streetz?sslmode=disable'
export STREETZ_LLM_PROVIDER=openai
export STREETZ_LLM_BASE_URL=http://127.0.0.1:8000/v1
export STREETZ_LLM_MODEL=qwen2.5-32b-instruct
export STREETZ_LLM_CONTEXT_WINDOW_K=131
export STREETZ_LLM_MAX_TOKENS=8192
export OPENAI_API_KEY=none
./start.sh
```

Same via Docker Compose `.env` (host-run server; `host.docker.internal` is the container-side name for the host's `127.0.0.1`):

```dotenv
POSTGRES_PASSWORD=long-random-password
STREETZ_LLM_PROVIDER=openai
STREETZ_LLM_BASE_URL=http://host.docker.internal:8000/v1
STREETZ_LLM_MODEL=qwen2.5-32b-instruct
STREETZ_LLM_CONTEXT_WINDOW_K=131
STREETZ_LLM_MAX_TOKENS=8192
OPENAI_API_KEY=none
```

Loosen tool limits for slow local models:

```dotenv
STREETZ_TOOL_TIMEOUT_S=300
STREETZ_TOOL_MEMORY_LIMIT_MB=4096
STREETZ_TOOL_PIDS_LIMIT=512
```
