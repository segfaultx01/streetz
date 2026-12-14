# Streetz Deployment Guide

Covers Docker Compose, local/standalone binaries, LLM connectivity (including a local
OpenAI-compatible server), reverse proxy and HTTPS, updates, and password reset. Configuration
details live in [CONFIGURATION.md](CONFIGURATION.md); the security rationale for the defaults is in
[SECURITY.md](SECURITY.md).

## Requirements

- **Docker route**: Docker Engine with the compose plugin. No other host dependencies.
- **Standalone route**: Go 1.26+, Node.js 22 + npm (frontend build), and a reachable PostgreSQL
  server (PostgreSQL 16 recommended; the compose file uses `postgres:16-alpine`).
- **Database**: PostgreSQL is always required. The schema is created/migrated idempotently on every
  startup; no manual SQL is ever needed.
- **LLM**: at least one model profile, configured in the UI or via environment variables. Works
  with Anthropic, OpenAI, OpenAI Responses, Gemini, or any OpenAI-compatible server (including
  fully local servers).

## 1. Docker Compose (recommended)

### 1.1 Build the image

The compose file defaults to a locally built image (`streetz:local`), so this edition depends
on no Docker Hub repository. Build once per host architecture:

```bash
STREETZ_OUTPUT=dist/amd64/streetz ./build.sh --target linux/amd64    # arm64: dist/arm64/streetz + linux/arm64
docker build -t streetz:local .
```

The `Dockerfile` expects `dist/<TARGETARCH>/streetz` (built by `build.sh`, hence the explicit
`STREETZ_OUTPUT`), plus `start.sh`, `skills/` and `docker/lab-tools.sh` from the repo. The image
contains:

- common tooling (ripgrep, curl, wget, git, jq, unzip, dig, ping, netcat, telnet, whois, nmap);
- a pinned Node runtime (`node:22.23.5-bookworm-slim`) and pinned Playwright MCP/CLI
  (`@playwright/mcp@0.0.86`, `@playwright/cli@0.1.25`) with Chromium;
- the **lab tool layer** installed by `docker/lab-tools.sh`: nuclei 3.11.1, httpx 1.13.0,
  subfinder 2.17.0, katana 1.9.0, naabu 2.8.0, ffuf 2.3.0, dalfox 3.3.0 (GitHub releases verified by
  SHA256 in the script), sqlmap 1.10.11 and XSStrike 3.1.5 (git clones pinned to a commit),
  whatweb, wafw00f, gobuster, dirb, dnsrecon (Debian packages), and the nuclei templates
  (about 14,000, baked at build time);
- `/usr/local/bin/streetz-tools`, which prints the inventory from the manifest
  `/opt/streetz/lab-tools.json` (`--json` for machine output, `--missing` to exit non-zero when a
  tool is absent).

The build needs Internet access to fetch the pinned releases and templates. To refresh templates
later, run `nuclei -update-templates -no-interactsh` inside the container (operator decision; new
templates are not covered by the skills' measured time budgets).

### 1.2 Configure and start

```bash
cp .env.example .env
```

Edit `.env`:

- `POSTGRES_PASSWORD` — **required** (compose refuses to start without it). Use a long random
  value; `install.sh` can generate one.
- `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` — optional; you can configure keys in the UI instead.
- `STREETZ_LLM_PROVIDER` / `STREETZ_LLM_MODEL` / `STREETZ_LLM_BASE_URL` — optional bootstrap defaults;
  `STREETZ_LLM_CONTEXT_WINDOW_K` (thousands of tokens) and `STREETZ_LLM_MAX_TOKENS` set the model's
  context window and output limit for that bootstrap provider.
- Resource knobs (`STREETZ_MEMORY_LIMIT=4g`, `STREETZ_PIDS_LIMIT=2048`,
  `STREETZ_TOOL_MEMORY_LIMIT_MB=2048`, `STREETZ_TOOL_TIMEOUT_S=120`, `STREETZ_TOOL_PIDS_LIMIT=256`) —
  see [CONFIGURATION.md](CONFIGURATION.md).

```bash
docker compose up -d
docker compose logs -f streetz          # watch startup
```

What runs: `postgres:16-alpine` (data in the `pgdata` volume) and the `streetz` container with
`./data` and `./skills` bind-mounted. The compose file:

- publishes only `127.0.0.1:8787` (UI/API) and `127.0.0.1:8788` (traffic proxy) on the host;
- maps `host.docker.internal` to the host gateway (needed to reach host-local LLM servers);
- applies container limits (`mem_limit`/`memswap_limit` 4g, `pids_limit` 2048 by default; the
  process limit counts the server, the tools and the browsers the agents open together);
- sets `TZ=UTC` and `STREETZ_PG_DSN` automatically.

Open `http://127.0.0.1:8787`, complete `/setup`, and configure an LLM (below). To stop:
`docker compose down` (data persists in `pgdata`, `./data`, `./skills`).

### 1.3 Local LLM from a container

A server on your host at `127.0.0.1:8000/v1` is reachable from the streetz container as
`http://host.docker.internal:8000/v1` (the `extra_hosts` mapping is already in the compose file).
In the UI (**System > LLM**), create an `openai` profile with that base URL; or set
`STREETZ_LLM_BASE_URL=http://host.docker.internal:8000/v1`, `STREETZ_LLM_PROVIDER=openai`, and
`STREETZ_LLM_MODEL=<model>` in `.env` before `docker compose up -d` (`OPENAI_API_KEY` holds the
key the server expects), plus `STREETZ_LLM_CONTEXT_WINDOW_K` and `STREETZ_LLM_MAX_TOKENS` to match
the served model, for example `131` and `8192` for a 131072-token model.

### 1.4 Updating

```bash
docker compose pull streetz        # if you use a registry image (set STREETZ_IMAGE/STREETZ_TAG in .env)
docker compose up -d streetz       # recreates the container; schema migrates on startup
docker image prune -f
```

The compose file's database volume and the `./data` / `./skills` mounts survive recreation. If you
opt in to online binary updates (`STREETZ_UPDATE_REPO`, see section 5), the in-app update swaps the
binary inside the running container; recreating the container returns to the image's binary — pull
a new image to combine both.

## 2. Standalone Binary

The wordlists come from the same layer (`docker/wordlists.sh`: 36 SecLists files at a pinned commit, each checked with SHA256, in `/opt/streetz/wordlists`).

The Shodan key is read from `.env` (`STREETZ_SHODAN_API_KEY`) by the compose file, or set it in **System > Settings > Shodan** after the first start. Keep the key out of the compose file and out of git: `.env` is ignored.

The lab tool layer (sqlmap, nuclei, XSStrike, the ProjectDiscovery tools, ...) and `streetz-tools`
exist only in the Docker image. A standalone binary ships the same skills, but the four lab skills
(`web-recon`, `nuclei`, `sqlmap`, `xsstrike`) only work after you install those tools yourself on
the server's `PATH`; until then the server does not advertise them to agents, because a seeded tool
declaration is only listed while its binary exists.

### 2.1 Release packages

```bash
./build.sh --release
# dist/streetz-<version>-linux-amd64.zip (and arm64, darwin amd64/arm64, windows amd64) + SHA256SUMS
```

Each zip contains `streetz` (or `streetz.exe`), `start.sh` (or `start.bat`), `skills/`, and
`config.example.json`. Unpack, then:

```bash
cp config.example.json config.json    # fill in the database section (see CONFIGURATION.md)
./start.sh                            # or start.bat on Windows
```

**Always start via `start.sh` / `start.bat`.** They are the supervisor that restarts on crash,
applies staged in-app updates (exit code 75), and forwards signals. Running `./streetz` directly
skips update swaps.

Defaults: UI/API on `127.0.0.1:8787`, traffic proxy on `127.0.0.1:8788`, data in `data/` beside
the binary. Override with `-addr`, `-proxy`, `-data` (the supervisor passes extra arguments
through: `./start.sh -addr :8787 -proxy :8788`).

For background operation: `nohup ./start.sh >streetz.log 2>&1 &` or a systemd unit running
`start.sh` as the `ExecStart` program.

### 2.2 Local LLM (standalone)

With an OpenAI-compatible server on the same host:

```bash
export STREETZ_LLM_PROVIDER=openai
export STREETZ_LLM_BASE_URL=http://127.0.0.1:8000/v1
export STREETZ_LLM_MODEL=your-model
export OPENAI_API_KEY=whatever-your-server-requires   # or configure in the UI
./start.sh
```

Or create the profile in the UI with base URL `http://127.0.0.1:8000/v1` — nothing else changes.
Any server implementing Chat Completions works (llama.cpp `server`, vLLM, Ollama with
`/v1`, LM Studio, text-generation-webui, LiteLLM, etc.). If the model is weak, lower task
parallelism and expect more approval prompts; the harness retries and fails over per
[USER_GUIDE.md](USER_GUIDE.md#2-configure-llms).

### 2.3 Manual build (no packaging)

```bash
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o streetz ./cmd/streetz
./start.sh
```

Without `-tags embedui` the binary serves the API only and expects the Next.js dev server
(`cd web && npm run dev`) — `./dev.sh` runs backend, proxy, and frontend together for development.

## 3. Reverse Proxy and HTTPS

The UI, REST API, and SSE all come from one port (default 8787), same-origin — no extra frontend
configuration is needed for proxied deployments. Keep 8787/8788 off the public internet and expose
only 443.

Nginx example (SSE requires buffering off and long timeouts; the backup endpoints need large
upload/download limits):

```nginx
server {
    listen 443 ssl;
    server_name streetz.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE essentials: no buffering, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }

    # One-click backup / restore: stream large bodies without the 1m default limit
    location /api/system/backup/ {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        client_max_body_size 0;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

Notes:

- Only set `NEXT_PUBLIC_SSE_BASE` if SSE must use a different origin than the page; it is a
  build-time variable baked into the static export (`cd web` before `npm run build:static`).
  Same-origin deployments need nothing.
- Behind a proxy, per-IP login limiting and the MCP server's IP allowlist see the proxy address.
  Configure the MCP server's trusted-proxy list so real client IPs are taken from
  `X-Forwarded-For` ([SECURITY.md](SECURITY.md#8-mcp-server-exposure)).
- Health checks: `GET /api/health` requires passing Basic Auth when that gate is enabled (it
  returns only `{"ok":true}`); `GET /api/version` requires an admin session. Unauthenticated
  probes should use `/api/health` with Basic Auth credentials if the gate is on.

## 4. Ports and Binding Summary

| Listener | Standalone default | In Docker (container) | Published on host |
| --- | --- | --- | --- |
| UI + REST + SSE (`-addr`) | `127.0.0.1:8787` | `:8787` | `127.0.0.1:8787` |
| Traffic recording proxy (`-proxy`) | `127.0.0.1:8788` | `:8788` | `127.0.0.1:8788` |
| PostgreSQL | external / your own | `postgres:5432` (compose network only) | not published |

Changing `-addr`/`-proxy` also requires matching changes in the reverse proxy and, for Docker, the
compose `ports:` entries and the proxy port configured in Settings.

## 5. Updates

Three mechanisms, all safe for data (migrations are idempotent on startup; backups are still
advised):

1. **In-app** (Settings > Version & updates): disabled by default. Set
   `STREETZ_UPDATE_REPO=owner/repo` (the repository must publish release zips named
   `streetz-<version>-<os>-<arch>.zip` with a `SHA256SUMS`) to enable checks. The flow: download,
   verify checksums, smoke-test, stage, restart via the supervisor, settle; three failed boots roll
   back automatically. Dev/self-built binaries without a real version cannot self-update. An
   update-only proxy (http/https/socks5/socks5h) can be configured in the same card.
2. **Docker**: pull a new image and recreate the container (section 1.4).
3. **Manual**: rebuild (`./build.sh`) or unpack a new release over the old one, keep `config.json`,
   `data/`, and `skills/`, restart.

## 6. Backup, Restore, and Migration

Use Settings > System & account > Backup & migration (see
[USER_GUIDE.md](USER_GUIDE.md#16-settings)): one `streetz-backup-<timestamp>.tar.zst` containing a
consistent database snapshot, the data directory (workspaces, sessions, evidence, traffic, CA,
archives) and skills. Restoring on a new host: install the same-or-newer Streetz version, start it,
upload the archive; the server validates, restarts, and swaps everything atomically. Restores
replace **all** current data. Files under `./data`, the `pgdata` volume, and `./skills` are the
complete state of a deployment.

## 7. Password Reset

The username is always `Streetz`. `reset-password.sh` works for both deployment styles:

```bash
./reset-password.sh                          # reads config.json or STREETZ_PG_DSN, prompts twice
./reset-password.sh -p 'NewPass!'            # non-interactive
./reset-password.sh -m docker                # exec psql inside the compose postgres service
./reset-password.sh -m docker -c postgres --exec compose
./reset-password.sh --dsn postgres://streetz:pw@127.0.0.1:5432/streetz
```

The script writes a new bcrypt hash (via `pgcrypto`) and rotates `auth.token_version`, revoking all
existing sessions. **Restart the service afterwards** so the running process reloads the new token
version; then sign in with the new password. If you also use the optional HTTP Basic Auth gate and
forgot *its* password, sign in to Streetz and reconfigure it in Settings, or disable it by setting
`auth.http_basic`'s `enabled` to `false` in the `settings` table and restarting.

## 8. Health, Logs, and Troubleshooting

- `GET /api/health` — liveness (returns `{"ok":true}`); respects the Basic Auth gate when enabled.
- `docker compose logs -f streetz` or the supervisor's log file — startup lines show the config file
  in use, skill directory, tool limits, and listening address.
- Startup fails with a database error: check `STREETZ_PG_DSN` / `config.json` (the log names which
  source was tried). Startup aborts with a restore message: a backup restore is mid-swap; do not
  delete `data/`, just restart to let it finish or roll back.
- Traffic proxy unreachable from agents: it binds per `-proxy` (loopback standalone); tasks need it
  enabled in Settings > Traffic & security.
- Browser cannot reach the UI when bound to loopback: that is the default; connect locally or put a
  reverse proxy in front — do not rebind to `:8787` on a public interface without TLS and the
  Basic Auth gate.

## 9. Uninstall

Docker: `docker compose down` (add `-v` to delete the `pgdata` volume), then remove `./data`,
`./skills`, `.env`, and the image. Standalone: stop the supervisor and delete the directory
(`data/` holds all local state; drop the PostgreSQL database separately).
