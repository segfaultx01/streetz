<div align="center">

# Streetz

An LLM-driven, autonomous penetration-testing workbench for **authorized** security assessments.
Go 1.26 backend + English-only Next.js 16 / React 19 frontend, compiled into a single binary, backed by PostgreSQL.

</div>

---

## Authorized Use Notice

Streetz is a dual-use security tool. You may run it **only** against systems you own or have explicit,
written permission to test. You are responsible for complying with every law, regulation, and
contract that applies to you and to the targets you configure. The maintainers do not authorize any
illegal use, and assume no liability for what you do with this software. By installing or running
Streetz you accept these terms. See [docs/SECURITY.md](docs/SECURITY.md) for the full security model.

The application itself also requires accepting a usage notice before the first sign-in, and ships
with default asset-interception deny rules for government and education domain suffixes.

## What This Edition Is

This is a **cleaned and hardened English edition** of the upstream project
([Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX), as forked and extended at
`RuoJi6/ARTEX`). The full source tree was independently audited; third-party integrations,
promotional content, and Chinese-language material were removed, and a set of security hardening
controls was added. The complete audit record lives in [docs/AUDIT.md](docs/AUDIT.md). Highlights:

- **No third-party judge service.** The external LLM judge integration (Jev / System One at
  `api.typesafe.ai`) is removed. All LLM traffic goes only to endpoints you configure.
- **No hardcoded update source.** Online self-updates are disabled by default and require explicit
  opt-in via `STREETZ_UPDATE_REPO=owner/repo`. Downloads are restricted to GitHub over HTTPS.
- **English-only.** All UI labels, agent prompts, API errors, skills, and documentation are English.
  Inline code comments were intentionally stripped; `docs/ARCHITECTURE.md` is the authoritative
  guide to the codebase.
- **Hardened by default.** Loopback-only listen addresses, per-IP login rate limiting, strict JWT
  checks with server-side session revocation, subprocess environment scrubbing, pinned base images
  and pinned MCP tool versions, and no auto-loading of external images from LLM-rendered Markdown.
  The full control list is in [docs/SECURITY.md](docs/SECURITY.md).

## Feature Overview

- **Autonomous multi-agent exploration.** A planner decomposes goals into intents; N workers execute
  them with real tools (Bash, HTTP, browser automation via Playwright MCP, custom tools) and write
  results back to shared graphs. Humans stay in the loop through chat, approvals, and per-task
  intervention.
- **Dual-graph model.** A global *asset graph* (root domains, subdomains, IPs, services, endpoints,
  companies, scope) plus a per-task *exploration graph* (goals, intents, facts, findings, hints,
  provenance edges), linked by anchors that power per-asset test-coverage views.
- **Recorded traffic.** A built-in MITM recording proxy (with its own CA) captures every HTTP
  exchange into a full-text searchable SQLite store; a request Repeater replays and mutates them.
- **Findings workflow.** AI-deduplicated vulnerability groups, unified reports, severity/status
  triage, automated retesting sessions, evidence (traffic, screenshots, files), and Markdown /
  CSV / JSON export.
- **Offensive tooling without approval friction.** Detection and exploitation (sqlmap dumps, OS
  commands, nuclei CVE and fuzz classes, nmap exploit scripts, the exploitation helpers of the web
  skills) run unattended. Deny rules for destructive commands and data wipes, the DoS template
  exclusion, scope enforcement, command interception applied to every agent, optional LLM-judged
  approvals with human review, global and per-task asset deny/allow lists, and per-tool memory and
  timeout limits remain, each as an editable rule or setting.
- **Shodan inside the agents.** `shodan_host`, `shodan_search`, `shodan_count`, `shodan_domain`
  and `shodan_dns` give planners and workers ports, banners, versions and CVE tags before active
  scanning; the key lives in Settings or `STREETZ_SHODAN_API_KEY` and never reaches a prompt.
- **Pinned lab tools and matching skills.** The image ships sqlmap, XSStrike, dalfox, nuclei (with
  templates), httpx, subfinder, naabu, katana, ffuf, nmap, whatweb, wafw00f, gobuster, dirb and
  dnsrecon; `streetz-tools` lists versions. The `web-recon`, `nuclei`, `sqlmap` and `xsstrike`
  skills give agents scoped pipelines, non-interactive flags, output summarizers and evidence rules.
  Agents are told about a tool only while its binary is actually installed.
- **Platform features.** Scheduled tasks, notification channels (webhook, Telegram, email, and
  major IM bots), agent/skill/custom-tool management, MCP client and server support, LLM failover
  chains and pooling, usage accounting, task archives, one-click backup and migration.

## Quick Start (Docker Compose)

Requirements: Docker with the compose plugin. PostgreSQL runs as a second container; no other
services are needed.

```bash
git clone <your-fork-or-mirror-of-this-clean-edition>
cd streetz
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD (required). Optionally set ANTHROPIC_API_KEY /
# OPENAI_API_KEY, or leave them empty and configure an LLM in the UI afterwards.
docker compose up -d
```

Then:

1. Open `http://127.0.0.1:8787` (the compose file publishes the UI and the traffic proxy on
   loopback only).
2. Complete first-run setup at `/setup`: accept the usage notice and set the administrator
   password. The username is always `Streetz`.
3. Open **System > LLM** and add a model profile (see below).

### Using a Local LLM

Streetz speaks Anthropic, OpenAI Chat Completions, OpenAI Responses, and Gemini formats, so any
OpenAI-compatible server works; for Chat Completions it also reads tool calls that a server passes
through as DeepSeek markup text. For example, with a local server on `127.0.0.1:8000/v1`:

- In **System > LLM**, add a profile with format `openai`, base URL `http://127.0.0.1:8000/v1`,
  your model name, and any non-empty API key if the server requires one.
- Or set environment variables before starting: `STREETZ_LLM_PROVIDER=openai`,
  `STREETZ_LLM_BASE_URL=http://host.docker.internal:8000/v1`, `STREETZ_LLM_MODEL=<model>`, and
  optionally `STREETZ_LLM_CONTEXT_WINDOW_K` / `STREETZ_LLM_MAX_TOKENS` for the model's limits.
  (From inside a container, `127.0.0.1` is the container itself; the compose file already maps
  `host.docker.internal` to the host gateway.)

The compose file defaults to a locally built image (`streetz:local`). Build it once with
`STREETZ_OUTPUT=dist/amd64/streetz ./build.sh --target linux/amd64` (or `dist/arm64/streetz` with
`linux/arm64`) and then `docker build -t streetz:local .` — see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
for the exact commands and all alternatives.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Every workflow: LLM setup, companies and scope, tasks, monitoring, findings, traffic, agents, skills, MCP, notifications, settings. |
| [docs/TUTORIAL_FIRST_ENGAGEMENT.md](docs/TUTORIAL_FIRST_ENGAGEMENT.md) | Engagement tutorial for any web target, worked through on OWASP Juice Shop in a local container: reaching the target, learning enough to write a goal, settings, a goal template, pilot task, full run, steering, troubleshooting. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Codebase and runtime architecture: package map, dual-graph model, engine loop, frontend, supporting subsystems. |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Docker Compose, standalone binaries, local LLM setup, reverse proxy and HTTPS, updates, password reset. |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Complete reference of every environment variable, CLI flag, config file field, and in-app setting. |
| [docs/SECURITY.md](docs/SECURITY.md) | Security model, threat model, authentication, hardening controls, responsible-use policy. |
| [docs/AUDIT.md](docs/AUDIT.md) | Independent audit of the upstream project: scope, verdict, every change made in this edition. |
| [HTTP_USER_AGENT.md](HTTP_USER_AGENT.md) | How outbound HTTP requests identify themselves (User-Agent policy). |
| [CHANGELOG.md](CHANGELOG.md) | Clean-edition change history. |

## Building From Source

Requirements: Go 1.26+, Node.js 22 with npm, and `rsync`/`zip` for packaging.

```bash
# One-step build for the current platform (frontend + embedded binary):
./build.sh

# Release packages for all supported targets (linux/darwin amd64+arm64, windows amd64):
./build.sh --release
# Output: dist/streetz-<version>-<os>-<arch>.zip plus SHA256SUMS
```

Manual equivalent:

```bash
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o streetz ./cmd/streetz
./start.sh        # supervises the binary; required for in-app updates
```

The frontend is only embedded with `-tags embedui`; without it the binary serves API-only and
expects the Next.js dev server (`cd web && npm run dev`, proxied to the backend on `127.0.0.1:8787`,
UI on `http://localhost:5173`) — `./dev.sh` starts both.

## Development

```bash
./dev.sh     # backend :8787, traffic proxy :8788, frontend :5173
go test ./...
cd web && npm run check        # Biome lint/format
cd web && NEXT_PUBLIC_MOCK=1 npm run dev   # UI demo with mock data, no backend
```

## License

Forked from [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX), with upstream history preserved.
Released under the **GNU Affero General Public License v3.0**; see [LICENSE](LICENSE). If you modify
this project and offer it as a network service, you must release the corresponding source to your
users under the AGPL-3.0. Any contribution you submit is made available under both the AGPL-3.0 and
the project's commercial licensing terms. For commercial licensing inquiries, contact
[business@chainreactors.ai](mailto:business@chainreactors.ai).

The AGPL-3.0 governs redistribution, not usage. The Authorized Use Notice above is an additional
condition of use: Streetz may only be used for authorized testing.
