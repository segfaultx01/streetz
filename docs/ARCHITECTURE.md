# Streetz Architecture Guide

This edition intentionally ships without inline code comments (compiler and linter directives such
as `//go:embed`, `//go:build`, and `//nolint` are preserved). This document is the authoritative map
of the codebase and runtime so developers can navigate the Go + Next.js sources without them.

## 1. Repository Layout

```
streetz/
  cmd/streetz/          Entry point: flags, supervisor handshake, self-update bootstrap
  server/             HTTP API, engine, manager, auth, MCP server, backups, updates (~110 files)
  agent/              LLM agents: provider, goals, planner, worker, main agent, tools, prompts
  db/                 PostgreSQL access layer (pgx) + embedded schema.sql
  traffic/            MITM-recorded traffic store (SQLite + FTS, evidence, archive)
  intercept/          Command interception rules, review context, LLM-judge plumbing
  notify/             Notification channels (webhook, Telegram, email, DingTalk, Feishu, WeCom)
  report/             Finding report generation/export
  enrich/             Async DNS/HTTP asset enrichment engine
  guard/              Tool-call guard bridge (approval hook shared with agents)
  evidence/           Evidence blob store (screenshots, files)
  llmpool/            Global LLM pool: rotation, health, cooldowns
  llmrec/             LLM HTTP request/response recording
  llmhttp/            Shared LLM HTTP client construction (proxy, TLS, session headers)
  llmdsml/            DeepSeek markup (DSML) tool calls delivered as text, converted to tool_use blocks
  mcphttp/            MCP client transports (Streamable HTTP, legacy SSE)
  sidequestion/       /btw side-question service (budgeted off-path model calls)
  selfupdate/         GitHub release check, staging swap, supervisor restart protocol
  internal/
    httpidentity/     Outbound User-Agent policy (shared by all Go HTTP paths)
    toolguard/        Subprocess sandbox: env scrubbing, timeouts, memory, PIDs, cgroup v2
    webfetch/         Hardened fetcher used by the agents' WebFetch tool
  config/             Config file/env resolution (config.json, STREETZ_* vars)
  skills/             Bundled skills: api-recon, playwright-cli, scopesentry,
                      web-recon, nuclei, sqlmap, xsstrike, web-auth, web-access,
                      web-ssrf, web-upload, web-inject, web-exploit, shodan
  docker/             Image build inputs: lab-tools.sh (pinned tool layer),
                      wordlists.sh (pinned SecLists files), streetz-tools.py
                      (inventory), xsstrike-requirements.txt (hashes)
  web/                Next.js 16 / React 19 frontend (English-only)
  server/webui/dist/  Build output embedded into the binary (created at build time)
  data/ (runtime)     jwt.key, SQLite stores, task workspaces, archives, CA material
```

Go module: `streetz`, Go 1.26. Key dependencies: `Autumn-27/norma` v0.4.3 (agent
SDK), `jackc/pgx/v5` (PostgreSQL), `modernc.org/sqlite` (CGO-free SQLite), `go-mitmproxy` v1.9.5
(recording proxy), `golang-jwt/v5`, `golang.org/x/crypto` (bcrypt), `projectdiscovery/dnsx`.

## 2. Process Topology

One process, two listeners, one database:

```
Browser ──HTTP/SSE──> Go server :8787 (UI + REST + SSE)
                        │
                        ├─ Manager  (task/engine/store lifecycle, worker pools, queues)
                        │    └─ Engine per running task
                        │         ├─ plannerLoop (LLM)
                        │         └─ N worker goroutines (LLM)
                        │              └─ tools ──> targets
                        │                   └─> MITM recording proxy :8788 ──> targets
                        ├─ Enrichment engine (DNS/HTTP probes)
                        ├─ Scheduler, notifier, archiver, selfupdate supervisor
                        └─ pgx pool ──> PostgreSQL 16
                                     + SQLite files under data/ (traffic, evidence)
```

The single binary is the deployment unit: the frontend static export is compiled in with
`-tags embedui` (`server/webui_embed.go`; `server/webui_stub.go` returns a clear 404 without the
tag). `docker-compose.yml` runs this binary plus PostgreSQL; standalone installs supply their own
PostgreSQL.

## 3. Entry Point and Lifecycle (`cmd/streetz/main.go`)

- Flags: `-addr` (default `127.0.0.1:8787`), `-proxy` (default `127.0.0.1:8788`, empty disables
  the recording proxy), `-data` (default `data/` next to the executable).
- `toolguard.BackgroundHelper` handles an internal re-exec protocol used for cgroup delegation
  before normal startup.
- `selfupdate.Bootstrap()` applies a staged update if one was left behind by the previous run; it
  may request a restart by returning exit code `75` (`selfupdate.ExitRestart`).
- Pending backup restores (`server.ApplyPendingRestore`) complete before the engine starts; an
  incomplete file swap aborts startup (exit 1) so the supervisor retries safely.
- `server.NewManager` opens stores (PostgreSQL via `config.PostgresDSN()`, SQLite traffic store,
  evidence store), starts the enrichment engine, recording proxy, scheduler, and notifier.
- Shutdown is signal-driven (`SIGINT`/`SIGTERM`) with a 5-second graceful drain; restart requests
  from in-app updates exit with code 75 and the supervisor script relaunches.

`start.sh` / `start.bat` are the supported entry points (also the Docker `ENTRYPOINT`): they
restart the binary on crash with exponential backoff (max 60 s), treat exit code 75 as "apply the
staged update and relaunch", and forward signals. Running `./streetz` directly skips update swaps.

## 4. Dual-Graph Model (`db`)

The system separates "what is the target" from "how far have we tested it":

- **Asset graph (global, shared across tasks).** Tables around `assets`, `companies`,
  `company_scope`, `task_scope`. Node kinds: `root_domain`, `subdomain`, `ip`, `service`, `app`,
  `endpoint`. Parent/child links and dedup keys are computed by the server (`db/assets.go`);
  agents submit raw observations via `insert_assets`. `db/company_scope.go` parses scope input
  (domains, URLs, IPs, CIDRs, ICP filing numbers, keywords) and computes asset ownership.
- **Exploration graph (per task).** Tables `exploration_nodes`, `exploration_anchors`, and activity.
  Node kinds: `goal`, `intent`, `fact`, `finding`, `hint`, plus `digest` (compressed cold nodes).
  Edges (`spawns`, `derived_from`, `yields`, `proves`, ...) form provenance chains.
- **Anchors** connect exploration nodes to assets, powering coverage computation and the coverage
  graph (`db/finding_assets.go`, coverage queries in `db/exploration*.go`).
- **Cold compaction** (`agent/coldgraph.go`): old, inactive intents/facts fold into reversible
  `digest` nodes to keep planner context bounded; `expand_digest` restores them losslessly.
- **Schema migrations.** `db/schema.sql` is `go:embed`-ed and re-executed idempotently on every
  startup (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN` guards, `CREATE INDEX IF NOT EXISTS`) —
  "restart is the migration".

## 5. Agents (`agent/`, norma SDK)

Agent capability comes from the [norma](https://github.com/Autumn-27/norma) SDK (harness,
transcript, tool, permission, memory layers); `agent/` adapts it to Streetz:

- `provider.go` — provider construction for `anthropic` / `openai` / `openai-responses` / `gemini`
  formats; base-URL normalization; quota-aware HTTP client; quota/billing error classification for
  failover (`IsQuotaExhaustedMessage`).
- `goals.go` — goal decomposition and scope extraction (the "goals agent").
- `planner.go` — the planner: reads a graph-overview payload, decides goals, and dispatches
  `intent`s into the frontier. Planners are event-driven and stateless per wake-up; a shared,
  task-persisted todolist lets a multi-step attack chain be dispatched dependency-by-dependency
  across rounds.
- `worker.go` — one worker claims one intent (`claimNext`), executes it with real tools, writes
  facts/assets/findings back with anchors, and stops. Workers can search *other* workers' execution
  traces (`search_all_worker_traces`, `get_worker_trace`) for observations that never became facts.
- `mainagent.go`, `chat.go` — the interactive orchestrator behind Features > Chat, with
  multi-conversation support and `/btw` side questions (`sidequestion/`).
- `tools.go`, `tools_insert.go`, `tools_digest.go`, `toolcatalog.go` — the LLM tool surface:
  graph reads/writes, asset insertion, worker-trace search, task orchestration (`spawn_task`,
  `resume_task`, `steer_work`, ...). Tool bindings per agent role are seeded and migrated in
  `toolcatalog.go`.
- `promptcatalog.go`, `prompt.go` — versioned prompt catalog with reseeding; per-agent prompts are
  editable in the UI and stored as versions.
- `capture.go` (+ `llmrec/`) — wire-level LLM capture; `llmpool/` — rotation/health;
  `request_limiter.go` — per-profile concurrency.
- `retester.go`, `finding_workflow.go`, `finding_cases.go` — report generation, AI deduplication
  (vulnerability groups), and retest sessions.
- `credentials.go`, `intelligence.go` — task intelligence recording (credentials, sensitive data).
- `webfetch.go`, `deepseek_search.go` — web tools with the hardened fetcher and UA policy.
- `taskclock.go`, `wrapup.go`, `terminalreason.go`, `deferred.go` — wall-clock budgets, in-place
  wrap-up on timeout, named cancellation causes, deferred writes.

## 6. Server (`server/`)

- `server.go` — `Server` struct and the entire route table (`Handler()`), registered with Go 1.22+
  pattern routing (`mux.HandleFunc("GET /api/tasks/{id}", ...)`). REST + SSE; JSON errors use the
  shared product-error shape (`product_errors.go`).
- `manager.go` — `Manager`: task registry, worker pools (`WorkerPool`/`WorkerSlot`), concurrency
  limits, FIFO admission (`intent_admission.go` in db), traffic/LLM-record toggles, enrichment and
  proxy supervisors; `engine.go`, `engine_workers.go`, `engine_timeout.go` — the per-task engine:
  planner wake-up loop on graph-change debounce, worker goroutines, pause/drain semantics.
- `auth.go`, `login_limit.go`, `basic_auth.go` — see [SECURITY.md](SECURITY.md).
- `mcp_server.go`, `mcp_server_access.go`, `mcp_server_tools.go` — the outbound MCP endpoint `/mcp`
  (stateless Streamable HTTP; bearer tokens `streetz_mcp_*` with scopes `read` / `task:create` /
  `task:control`, company restrictions, quotas, IP allowlists, call audit).
- `mcpdiscover.go`, `mcpstdio.go` — MCP *client* plumbing: transports (`stdio`/`http`/`sse`),
  startup auto-discovery, and the npx-to-bundled-Playwright pinning shim.
- `intercept.go`, `intents/...` — approval gate HTTP surface for the interception subsystem
  (`intercept/` package holds rule evaluation, review-context building, judge calls, and the
  Python shell environment policy in `python_modules.go` / `python_shell_environment.go`).
- `traffic`, `repeater.go`, `forward_proxy.go`, `proxy_pool.go`, `proxy_autoresume.go` — recording
  proxy lifecycle, upstream/egress proxy pool with health checks and auto-reconnect, Repeater API.
- `task_*.go` — task metadata, categories/templates, assets, archives (`task_archives.go`,
  `task_archive_package.go`), files/workspace APIs (`workspace.go`, `task_files.go`,
  `file_content.go`).
- `system_backup.go` — one-click backup/restore (tar.zst stream; restore is validated, then
  swapped into place across a restart).
- `update.go`, `update_settings.go` — in-app update endpoints wrapping `selfupdate/`.
- `system_metrics*.go`, `logsink.go`, `broadcast.go` — metrics, log capture, SSE broadcast hub.
- `webui_embed.go` / `webui_stub.go` — frontend embedding (build tag `embedui`).
- `notify_api.go`, `notifier.go` — notification settings/delivery bridging to `notify/`.

## 7. Supporting Subsystems

- **Recording proxy.** `traffic/traffic.go` wraps `go-mitmproxy`; exchanges land in SQLite with
  large bodies spilled to hash-deduplicated blob buckets and trigram/FTS indexes for substring
  search. Deletions trigger incremental vacuum. The proxy generates and persists its own CA
  (`data/`); agents' HTTP tools and WebFetch are configured to trust it so their traffic is
  captured too.
- **Guard and interception.** `guard/guard.go` bridges norma's permission hook to Streetz rules;
  `intercept/` evaluates string/regex rules (including decoded nested JSON values), builds the
  versioned review context, calls the configured judge model when no rule matches, and enforces a
  strict Python execution environment for tool scripts.
- **Tool sandbox.** `internal/toolguard/` — every Bash/custom-tool subprocess gets a scrubbed
  environment (`env.go`), a wall-clock timeout (default 120 s, explicit cap 600 s), an output byte
  cap (50 MiB), and on Linux optionally a delegated cgroup v2 subtree (`STREETZ_TOOL_CGROUP_PARENT`)
  with memory and PID limits; where cgroups are unavailable it falls back to process-tree RSS
  sampling.
- **Notifications.** `notify/` renders events per channel with markdown escaping and SSRF-safe
  dialing (loopback/link-local refused unless `STREETZ_NOTIFY_ALLOW_LOCAL=1`), leases rows with
  `FOR UPDATE SKIP LOCKED`, rate-limits via token bucket, and records delivery history.
- **Self-update.** `selfupdate/` — when `STREETZ_UPDATE_REPO` is set: query GitHub's latest release
  (HTTPS, GitHub-host allowlist), download `streetz-<ver>-<os>-<arch>.zip`, verify against
  `SHA256SUMS`, smoke-test with `-h`, stage `streetz.new`, swap on restart; three failed boots roll
  back to `streetz.old`. `start.sh`/`start.bat` perform the relaunch (exit code 75).
- **HTTP identity.** `internal/httpidentity/` — one random desktop browser User-Agent per logical
  request from a 20-sample pool, overridable by `STREETZ_HTTP_USER_AGENT`; applied to WebFetch,
  enrichment, probes, custom tools, the Repeater, the recording proxy fill-in, and self-update.
- **Side questions.** `sidequestion/` — budgeted off-path model calls for `/btw` questions with a
  context budget and validation records.
- **Report/export.** `report/` builds finding reports and exports (Markdown/CSV/JSON, unified
  group reports).

## 8. Frontend (`web/`)

- **Stack.** Next.js 16 (App Router) + React 19, Biome for lint/format, static export via
  `npm run build:static` (`NEXT_EXPORT=1 next build` -> `web/out`), embedded into the binary.
- **Routes.** `(auth)/login`, `(auth)/setup`; `(main)/dashboard`, `(main)/chat`,
  `(main)/function/{tasks,schedules,findings,traffic,repeater,commands,llm-records,assets,sync,workspace}`,
  `(main)/system/{llm,agents,mcp,skills,tools,notify,intercept,logs,settings}`. The sidebar data is
  `web/src/navigation/sidebar/sidebar-items.ts`.
- **Internationalization.** English-only. UI strings resolve through a translation helper with
  stable content-hash keys (`web/src/i18n/use-ui-translation`); there is no language switcher in
  this edition.
- **API access.** `web/src/lib/api.ts` (`apiFetch`) attaches the bearer token (also stored in the
  `streetz_token` cookie) and normalizes product errors; SSE endpoints receive `?token=` (GET +
  `Accept: text/event-stream` only).
- **Mock mode.** `NEXT_PUBLIC_MOCK=1` swaps `web/src/lib/api.ts` for `web/src/lib/mock/` handlers —
  used for the public demo and UI development without a backend.
- **SSE base.** Same-origin by default; `NEXT_PUBLIC_SSE_BASE` is a build-time override (baked in
  at `next build`, ignored at runtime).
- **Markdown rendering.** `web/src/components/markdown.tsx` — LLM-produced Markdown renders with
  GFM; images render only for authenticated workspace paths (`workspace://`, `findings/screenshots/`,
  `/api/workspace/preview?...`), fetched as blobs with the bearer token; external `http(s)://`
  image URLs become plain links with `rel="noopener noreferrer"` (no automatic external fetches).
- **State.** React Query-style caching with polling for lists, SSE for live activity/logs/updates;
  tables, drawers, and dialogs come from the local `web/src/components/ui` kit (shadcn-style).

## 9. Data Storage Summary

| Store | Contents |
| --- | --- |
| PostgreSQL (`pgdata` volume / external server) | Everything relational: assets, companies, tasks, exploration graph, findings, groups, retests, intercept rules and approvals, notification channels and delivery history, LLM profiles, usage ledger, MCP config, schedules, settings KV (auth hash, token version, Basic Auth, feature toggles), MCP server tokens and audit. |
| `data/` directory (bind mount) | `jwt.key` (moved out of the browsable workspace by the server), SQLite traffic store + FTS indexes, evidence blobs, per-task workspaces, session transcripts, task archives, MITM CA, `noa/` compaction archives, restore staging. |
| `skills/` directory | Skill packages (user-editable, persisted across upgrades). |

## 10. Cross-Cutting Flows Worth Knowing While Reading Code

- **Intent lifecycle:** engine debounces graph changes -> wakes planner -> planner reads
  `graph_overview` (precomputed in `agent/tools.go`) -> dispatches 0..N intents -> worker claims
  via FIFO admission -> executes -> writes back -> graph change triggers the next round. Pause,
  worker intervention, and intent deletion all route through named cancellation causes and
  lifecycle snapshots in `manager.go`.
- **LLM resolution order:** explicit agent binding -> task profile chain -> global pool/global
  default; quota-exhaustion errors advance the chain; ordinary errors retry in place.
- **Approval flow:** norma permission hook -> guard -> `intercept` static rules -> optional judge
  model -> (ASK) human approval persisted with tool-use ID for source navigation -> execution
  recorded with output and parameter fingerprint. The hook is attached to every agent that runs
  tools: Workers (via `steerHooks` in `server/engine.go`), the Planner and the Main Agent (via
  `SetGuardHooks` in `server/task_llm.go`); Planner and Main Agent calls carry the task id in
  `intercept.WithTaskContext` so approvals are attributed to the task.
- **Shodan client:** `server/shodan.go` builds five read-only tools (`shodan_host`,
  `shodan_search`, `shodan_count`, `shodan_domain`, `shodan_dns`) over one HTTP client with a
  one-second pacing and a 15-minute cache. The key comes from the `shodan_api_key` setting or
  `STREETZ_SHODAN_API_KEY`, is added to the query string at send time and is redacted from every
  error. The client sends an API user agent on purpose: Shodan's search endpoint answers browser
  agents with a Cloudflare challenge. Answers are trimmed to the fields agents need (banners
  clipped, internal fields and raw TCP/SSL dumps removed) before they enter model context.
- **Finding context for planning:** `graph_overview` lists the newest findings with severity,
  `vulnclass`, asset ids and the intent that produced them, plus counts by severity. A
  `report_finding` call wakes the planner with `[severity] class: summary`, the planner prompt
  asks for a follow-up intent on every critical or high finding without one, and the worker
  prompt lets a worker prove the impact of a finding it just confirmed inside the same intent.
- **Shell tool discovery:** `db/lab_tools.go` seeds `kind='shell'` rows (`exec={"binary": name}`)
  for the image's lab tools once (settings flag `lab_shell_tools_v1`). At every session start,
  `ToolResolve` (`server/assembly.go`) appends `- key: description` lines to the Bash tool
  description for enabled rows bound to the agent, but only when `exec.binary` resolves on the
  server's `PATH` (`shellToolAvailable`, `exec.LookPath`); rows without `exec.binary` are plain
  declarations and are always listed. `UpdateCustomTool` keeps `exec.binary` when a shell row is
  edited from the UI, which sends an empty `exec`.
- **Update flow:** UI `POST /api/update/apply` -> download+verify+stage -> process exits 75 ->
  supervisor relaunches -> `selfupdate.Bootstrap()` completes the swap -> Settle confirms after
  30 s; three failed boots auto-rollback.
- **Restore flow:** upload -> validate against current schema -> stage -> restart swap (DB in one
  transaction, files item-by-item, non-zero exit on failure so the supervisor retries).
