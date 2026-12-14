# Streetz User Guide

Streetz is a self-hosted workbench in which LLM-driven agents carry out **authorized** penetration
tests and security assessments against targets you are permitted to test. Agents explore an asset
graph, execute real tools, record all traffic, and report findings, while you supervise through
approvals, chat, and dashboards.

Because this edition ships without inline code comments, this guide (together with
[ARCHITECTURE.md](ARCHITECTURE.md)) is the authoritative explanation of how the system works.

> Only run Streetz against systems you own or have explicit written permission to test. See
> [SECURITY.md](SECURITY.md).

## Contents

1. [First Run](#1-first-run)
2. [Configure LLMs](#2-configure-llms)
3. [Companies, Scope, and Assets](#3-companies-scope-and-assets)
4. [Tasks](#4-tasks)
5. [Monitoring a Task](#5-monitoring-a-task)
6. [Chat and Human-in-the-Loop](#6-chat-and-human-in-the-loop)
7. [Findings](#7-findings)
8. [Traffic and the Repeater](#8-traffic-and-the-repeater)
9. [Workspace](#9-workspace)
10. [Agents, Skills, and Custom Tools](#10-agents-skills-and-custom-tools)
11. [MCP (Client and Server)](#11-mcp-client-and-server)
12. [Guardrails: Interception and Approvals](#12-guardrails-interception-and-approvals)
13. [Notifications](#13-notifications)
14. [Schedules](#14-schedules)
15. [Observability](#15-observability)
16. [Settings](#16-settings)
17. [Accounts and Passwords](#17-accounts-and-passwords)
18. [Operational Notes](#18-operational-notes)

## 1. First Run

Start the server (see [DEPLOYMENT.md](DEPLOYMENT.md)). The UI and API listen on `127.0.0.1:8787` by
default; the traffic recording proxy listens on `127.0.0.1:8788`.

1. Open `http://127.0.0.1:8787`. If no administrator password exists yet you are redirected to
   `/setup`: accept the usage notice and set the administrator password (at least 8 characters,
   at most 72 bytes). The username is always `Streetz`.
2. Sign in. A sign-in token (JWT, valid 7 days) is stored by the browser.
3. Configure at least one LLM profile (next section) — agents cannot run without one.

## 2. Configure LLMs

Open **System > LLM**. Everything below can also be seeded from environment variables
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `STREETZ_LLM_*` — see
[CONFIGURATION.md](CONFIGURATION.md)), but the UI is the primary place to manage profiles.

- **Add a profile.** Choose a format:
  - `anthropic` — Anthropic Messages API.
  - `openai` — OpenAI Chat Completions; also works with any OpenAI-compatible server (vLLM,
    Ollama's OpenAI endpoint, LM Studio, llama.cpp server, OpenRouter, gateways).
  - `openai-responses` — OpenAI Responses API (`POST /v1/responses`).
  - `gemini` — native Google Gemini API.
  Each profile has a base URL, model, API key, optional streaming toggle, context window, output
  token limit (and, for `openai`, which request field name to use), retry/backoff overrides, a
  custom session header, and an outbound proxy.
- **Local LLM example.** For an OpenAI-compatible server on `127.0.0.1:8000/v1`, create an
  `openai` profile with base URL `http://127.0.0.1:8000/v1` and your model name. When Streetz runs in
  Docker, use `http://host.docker.internal:8000/v1` instead of `127.0.0.1`.
- **Servers without a tool-call parser.** Some OpenAI-compatible servers (for example SGLang serving
  DeepSeek V4 with no `--tool-call-parser`) return tool calls as DeepSeek markup inside the message
  text instead of in the `tool_calls` field. For the `openai` format Streetz recognizes that markup
  and turns it into tool calls, so agents work with such servers unchanged; servers that return
  structured `tool_calls` are not affected.
- **Activate one profile** globally, or build a **failover chain**: an ordered list of profiles per
  task; when a provider reports quota/billing exhaustion, the task automatically moves to the next
  profile. A global **pool** can also round-robin profiles with health tracking and cooldowns.
- **Per-role bindings.** The Main Agent, Planner, Workers, and chat sessions can each be pinned to a
  specific profile; unpinned roles use the task chain, then the global default.
- **Test** a profile before relying on it — the test verifies the model actually replies.
- **Usage ledger.** Token usage is always recorded per task, session, model, and profile; and
  **System > LLM recordings** can capture raw request/response HTTP bodies for debugging.

Quota failover recognizes explicit provider quota/billing errors (including messages in several
languages emitted by international providers). Ordinary rate limits, auth errors, and network
errors do not trigger failover.

## 3. Companies, Scope, and Assets

The asset graph is the shared source of truth about targets.

- **Companies** (Assets page) group owned root domains, IP ranges, ICP filing numbers, and keyword
  hints into an authorization scope. Paste multi-line scope text — the parser recognizes domains,
  URLs, IPs, CIDR ranges, ICP filing numbers, and company keywords, and shows a live preview.
- **Asset types.** `root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`, with computed
  parent/child relations and dedup keys. Agents submit raw observations; the server normalizes them.
- **Enrichment.** DNS and HTTP probes fill in titles, status codes, and fingerprints asynchronously.
- **Asset sync** (Features > Asset sync) imports data from a [ScopeSentry](https://github.com/Autumn-27/ScopeSentry)
  instance by address and API key, per company or per task, selecting which asset types to import.
- **Coverage.** Tasks compute per-asset test coverage against the task scope; the coverage map
  (force-directed graph) highlights tested vs untested assets.

## 4. Tasks

A task is one autonomous engagement against one or more companies.

**Create** (Features > Tasks > New):

- **Target.** The address or addresses the agents test, exactly as the Streetz server reaches
  them. `127.0.0.1` and `localhost` are the Streetz container itself; a port published on the host
  machine is `host.docker.internal:<port>`. **Check from server** reaches each address from the
  Streetz container before the task exists and shows the status code, page title and server, or
  the reason it does not answer. The first address becomes the root asset the agents start from.
  The task header lists the targets; click one to check it again.
- **Name, goal and description.** The goal states what counts as done; the planner decomposes it
  into an exploration tree. The description says what the target is and anything the agents must
  know. A task needs a goal and either a target or a description. Without a name the task takes
  the name of the target.
- **Worker count.** Agents that test at the same time. Optional override (0 = follow global,
  1-50); it can be changed while running.

The rest is under **More settings**:

- **Companies** — selects the authorized scope. Agents refuse assets outside it (unless operators
  widen it explicitly).
- **Category and template.** Categories are searchable/creatable inline; templates store
  description/goal/category plus task-level interception rules.
- **Source tasks.** Optional read-only inheritance of another task's facts, findings, completed
  intents, scope, and blackboard context.
- **LLM chain.** Optional ordered profile chain for this task (overrides the global default).
- **Coverage toggle** and optional **no-result stop** (stop after a runtime/severity threshold is
  not met).
- **Task-level interception/allow rules**, independent of the global ones.

**Control.** Start, pause, resume, stop, archive, restore, or delete tasks from the list or the
detail page. Deleting a task can optionally clean up associated assets, traffic, findings, and
files. An optional global concurrency limit queues new tasks FIFO. Tasks can be re-activated after
finishing by appending goals or intents.

## 5. Monitoring a Task

The task detail page is the mission control:

- **Overview.** The live status card (last activity, workers in flight, goals, work items, what
  each running worker is doing, the latest steps, failed tool calls and interrupted runs), then
  goals management (add/edit/delete; edits wake the planner), constraint
  management (allow/deny operation constraints injected into planner and worker prompts), test
  scope, LLM chain state (failover status, manual switch), and running worker counts.
- **Sessions.** Every agent run (planner rounds, worker executions, main-agent conversations) with
  per-step tool calls, token usage, and terminal reasons. Running workers can be paused, resumed,
  or cancelled individually; you can also message a running worker to steer it.
- **Exploration graph.** The intent/fact/finding lineage as a graph, with compressed (cold) digest
  nodes that can be expanded back. An activity board lists every node chronologically with upstream/
  downstream relations and anchored assets.
- **Coverage.** Per-asset tested/untested breakdown and the coverage graph.
- **Findings tab.** Findings for this task, with inline triage and one-click AI deduplication.
- **Interception approvals.** Pending and historical approvals scoped to this task.
- **Files.** Read-only workspace browser with directory navigation, text/image preview, single-file
  download, and directory ZIP download.
- **Intelligence.** Optional (Settings) aggregated credentials, key leads, and sensitive data
  recorded by agents, with sources; records tied to a parent task are marked inherited/read-only.

## 6. Chat and Human-in-the-Loop

- **Features > Chat** hosts the main agent — an interactive orchestrator that can inspect state,
  create and steer tasks, answer questions, and run tools under the same approval rules. It
  supports multiple conversations, renaming, pinning, file upload, and `@`-mentions of findings,
  assets, companies, and other records.
- `/btw` side questions let you ask about an ongoing run without interrupting it; questions and
  answers persist per session.
- During tasks, agents can request approval for risky operations (see section 12). Approval cards
  appear in chat, the task page, and the global approval history, with expandable detail including
  the full script snapshot, execution output, and an optional side-channel Q&A panel that cannot
  execute anything.

## 7. Findings

**Features > Findings** aggregates vulnerabilities across tasks.

- **Views.** By finding (folders and single findings, default), raw reports, by task, or by asset.
  All views share filters (severity, status, type, date range, text search) and statistics cards.
- **Vulnerability groups.** The reporter agent deduplicates the same real defect found multiple
  times into a folder with a unified report; original reports, severities, and evidence are never
  overwritten. You can remove members from a group (they will not be auto-merged again), and
  regenerate the unified report. A one-click **AI auto-merge** can organize historical records per
  task.
- **Detail.** Full report, evidence (traffic, screenshots, files), severity, status, remarks, edit
  history, and reproduction-steps extraction.
- **Reproduce.** One click on a finding, a finding folder or its report page starts the Finding
  Retest agent, which writes a standalone reproduction script from the evidence and the recorded
  requests, runs it once against the target and proves the impact: which PII fields and records,
  which data, which command output or written state was obtained. The panel shows the agent steps
  live, then the verdict, the impact, the baseline control it was compared against, the caveats
  (state changes made and whether the victim pre-existed the task), the output, the command and the
  script with copy and download buttons. Recorded requests are attached to the finding as evidence.
  The script is saved under `<data>/tasks/<task id>/repro/`; run the same command on the server to
  repeat the reproduction. Reproduce never changes the finding status.
- **Retest.** Launch a dedicated retest agent session per finding, with optional fix version and
  test conditions; conclusions are `still reproducible`, `fixed`, or `inconclusive`, and a
  `fixed` verdict updates the finding status automatically.
- **Export.** Markdown/CSV/JSON; groups export as unified reports plus unmerged originals
  (optionally including original sub-reports).
- **Cleanup.** Bulk delete with filters; deleting removes linked exploration nodes, retests, and
  merge relations, and is blocked for archived or soft-deleted tasks.

## 8. Traffic and the Repeater

- **Features > Traffic** shows every HTTP exchange captured by the built-in MITM recording proxy
  (enable it in Settings; the proxy listens on `127.0.0.1:8788` by default). Full-text search over
  response bodies, path/status/length filters, column sorting, per-flow detail with highlighted
  HTTP, and a "clear all" that compacts the store. Flows can be linked to findings as evidence.
- Agents can reference flows by ID, and screenshots/HTTP tool calls are auto-bound to traffic when
  the setting is enabled.
- **Features > Repeater** replays any captured request with full editing: raw request editing,
  scheme/authority split that preserves odd request-targets, explicit header control (including
  omitting `User-Agent`), and history of attempts. By default the Repeater refuses localhost and
  link-local targets; see `STREETZ_REPEATER_ALLOW_LOCAL` in [CONFIGURATION.md](CONFIGURATION.md).
- The proxy supports an upstream egress proxy (HTTP/HTTPS/SOCKS5, with credentials) and a proxy
  pool with health checks and automatic reconnection. A custom IP echo service can replace the
  default public IP check endpoints.
- **What gets recorded.** While recording is on, agent commands run with `HTTP_PROXY`/`HTTPS_PROXY`
  and the recording CA preset. Measured in the image: curl, Python (requests, urllib, sqlmap,
  XSStrike, wafw00f), httpx, ffuf, gobuster, dirb and whatweb are recorded automatically. katana
  and dalfox ignore the environment and accept the recording proxy explicitly (`-proxy` /
  `--proxy`; the skills say so). nuclei must run **without** a proxy: its raw-socket templates never
  get a reply through an HTTP proxy and the scan hangs, so its results are confirmed with a recorded
  `curl` request instead. nmap, naabu and dnsrecon do not use HTTP. Enable traffic recording before
  a pentest task so scanners' requests can be bound to findings as evidence.

## 9. Workspace

**Features > Workspace** browses the on-disk working directories of tasks and sessions: files
agents created, screenshots (`workspace://` links render inline in reports), evidence archives,
and MITM CA material. Screenshots render only through an authenticated preview endpoint; see
[SECURITY.md](SECURITY.md).

## 10. Agents, Skills, and Custom Tools

**System > Agent** manages the agent roster: Planner, Workers, Main Agent, Reporter, Retester, and
goal-decomposition agents. Each has an editable prompt (with version history and reseeding to new
defaults), LLM binding, tool set, and run budget. Common runtime variables are available in prompt
templates.

**System > Skill** manages skill packages (`SKILL.md` folders): upload ZIPs (Store/Deflate/bzip2/
Zstandard), inspect usage counts and missing dependencies, and toggle visibility per agent. Fourteen
skills ship built in; the lab skills and `playwright-cli` are visible to the Auto, Pentest and Worker
agents:

| Skill | Purpose |
|---|---|
| `api-recon` | static/API reconnaissance templates, including Python spiders that honor the User-Agent policy; maps the surface with a real session or with stubbed logins |
| `playwright-cli` | browser automation via the pinned Playwright CLI; the image ships Chromium only, so sessions open with `playwright-cli open --browser chromium` |
| `scopesentry` | asset sync helpers |
| `web-recon` | scoped pipeline (subfinder, naabu, httpx, whatweb, wafw00f, katana, ffuf) with `run_recon.py` and one summarizer for every output format |
| `nuclei` | template scanning with every template class available (including `dos` and headless templates), out-of-band checks through Interactsh, measured time budgets, JSONL triage and false-positive checks |
| `sqlmap` | non-interactive wrapper (`run_sqlmap.py`) for GET, POST and raw requests: detection, schema enumeration, password hashes, full table dumps, custom queries, file reads and single OS commands |
| `web-auth` | credentials (`login_check.py`), session handling and rotation (`session_probe.py`), JWT decoding, weak secrets and `alg none` (`jwt_inspect.py`) |
| `web-access` | authorisation differences across identities with `access_diff.py` (IDOR, BFLA, missing authentication) |
| `web-ssrf` | `ssrf_probe.py`: loopback spellings and filter bypasses, internal ports, `file://` reads, cloud metadata, schemes, callback listener |
| `web-upload` | `upload_probe.py`: executable extensions, filename bypass spellings, content types, fetch-back to prove execution or stored active content |
| `web-inject` | `cmdi_probe.py` (output, timing and callback sets, sh and cmd) and `ssti_probe.py` (engine identification and execution payloads) |
| `web-exploit` | routing table from a confirmed finding to proven impact: next action, tool or skill, evidence and write-back per finding class |
| `shodan` | the five `shodan_*` tools and the query syntax for passive reconnaissance before active scanning |
| `xsstrike` | XSS testing with dalfox (verified findings) and XSStrike (payload generation), browser confirmation |

Each skill documents the exact flags that work without a TTY (Bash has no stdin), the output
format, how to summarize it, and which results justify `report_finding` versus `record_fact`.

**Installed tools.** The Docker image ships a pinned tool layer: sqlmap 1.10.11, XSStrike 3.1.5,
nuclei 3.11.1 with about 14,000 templates, httpx 1.13.0, subfinder 2.17.0, naabu 2.8.0, katana
1.9.0, ffuf 2.3.0, dalfox 3.3.0, nmap, whatweb, wafw00f, gobuster, dirb, dnsrecon, plus curl, jq,
Python 3.12 and Node 22. `streetz-tools` (or `streetz-tools --json`) inside the container lists name,
version and path of every tool and flags missing ones. Every tool is seeded as a **shell tool**
declaration in **System > Tool** (`kind=shell`, `exec.binary=<name>`): it is not executable by
itself, it only tells agents in the Bash description that the tool exists and how to call it
non-interactively. A declaration is advertised only while its binary is on the `PATH` of the
server process, so a broken image never promises a tool it cannot run. Disable or edit the rows in
**System > Tool** to change what agents see.

**Wordlists.** The image carries 36 files from SecLists (pinned commit, each verified with
SHA256) under `/opt/streetz/wordlists`: content discovery (`raft-large-directories.txt`,
`raft-large-files.txt`, `big.txt`, `quickhits.txt`), parameters (`burp-parameter-names.txt`), API
endpoints (`api/`), passwords, default credentials, usernames and fuzzing lists (XSS, LFI,
Unicode, template engines). Two lists ship with skills: `web-auth` carries common JWT signing
secrets and `xsstrike` a parameter name list.

**Shodan.** Five native tools call Shodan from the server, so no API key reaches a prompt or a
shell: `shodan_host`, `shodan_search`, `shodan_count`, `shodan_domain` and `shodan_dns` (bound to
Planner, Workers, Main Agent, Pentest and Auto). The key is set in **System > Settings >
Shodan** or through `STREETZ_SHODAN_API_KEY`; **Test Shodan key** shows the plan and the
remaining query credits. Answers are trimmed (banners clipped, internal fields removed) and
cached for 15 minutes.

**System > Tool** lists every tool the agents can call (built-in exploration/tools, custom HTTP
tools, MCP tools) with schemas, per-tool enable/disable, and call statistics. Custom tools support
HTTP templates and command templates with the same environment scrubbing and resource limits as
Bash.

## 11. MCP (Client and Server)

Two distinct integrations share the "MCP" name:

- **MCP client (System > MCP):** external MCP servers whose tools Streetz's agents can call.
  Transports: `stdio` (command), `http` (Streamable HTTP), and legacy `sse`; TLS verification can
  be skipped for self-signed servers. Tools are discovered and cached automatically at startup when
  empty. In Docker, `npx @playwright/mcp` invocations transparently use the pinned bundled version.
- **MCP server (System > Settings):** Streetz exposes `/mcp` (stateless Streamable HTTP, JSON only,
  no CORS) so external assistants can list tasks/findings, create tasks, pause/resume, and add
  hints. Disabled by default. Access uses dedicated `streetz_mcp_...` bearer tokens with scopes
  (`read`, `task:create`, `task:control`), optional company restriction, task quotas, expiry, and
  revocation; every call is audited (last 20,000 entries). Source IP/CIDR allowlists and trusted
  proxy configuration are available. `/mcp` does not go through HTTP Basic Auth and does not accept
  the admin JWT — only its own tokens. Cross-origin browser requests bearing an `Origin` header are
  rejected.

## 12. Guardrails: Interception and Approvals

- **Command interception (System > Interception rules).** String/regex deny rules over tool input
  (decoded nested values are matched too), built-in destructive-path rules, and per-rule
  enable/disable. The built-in rules for target-side data changes are off by default so that
  reproduction and exploitation can delete, truncate or drop on the target: recursive `rm -rf`,
  `/delete` `/purge` `/clear` paths, HTTP DELETE through curl, Python or scripts, SQL `DROP` and
  `TRUNCATE`, MongoDB drops and Redis flushes. The local-disk rules (format, dd onto a device,
  shutdown, firewall flush, kill all) stay on; re-enable any rule in the list if you need the target
  left untouched. When no rule matches, an optional **LLM judge** can return ALLOW/ASK/DENY with a
  reason; its verdicts are labeled, metered separately, and its failures follow a configurable
  fallback (fail-closed options available). Every decision lands in **Approval history** with
  filterable full-text search, source navigation back to the exact tool call, and execution audit.
- **Human approvals.** ASK verdicts pause the tool call until you approve or deny, in the task page,
  chat, or the global page.
- **Offensive tools run without approval prompts.** The five `ask` rules that used to pause sqlmap
  data access and OS commands, intrusive nuclei classes, brute-forcers and nmap exploit scripts
  are disabled automatically on upgrade and no longer seeded: their rows stay in **System >
  Interception rules** for operators who want one back. What still stops a tool call, each as an
  ordinary rule you can edit or disable:

  | Control | Effect | Where |
  |---|---|---|
  | Destructive-command deny rules | `rm -rf` on system paths, deleting system directories, `mkfs`, `dd` to a disk, fork bombs, shutdown/reboot, kill-all, `shred`/`wipe`, flushing firewall rules | System > Interception rules |
  | Data-wipe deny rules | `DROP DATABASE/TABLE/SCHEMA`, `TRUNCATE`, MongoDB `drop`, Redis `FLUSHALL`/`FLUSHDB` | System > Interception rules |
  | Deletion over HTTP | `DELETE` requests from curl/wget and Python clients, `DELETE` in scripts, bulk clear/purge paths, deletion-like paths (`/delete`, `/remove`, ...) whatever the method; these also stop IDOR tests on delete functions until disabled | System > Interception rules |
  | Asset deny lists | built-in suffixes `.gov`, `.gov.cn`, `.edu`, `.edu.cn`; your own domain/IP/CIDR rules | System > Asset interception |
  | Scope enforcement | global and per-task allow/deny rules are checked when intents are dispatched and assets are inserted (an allowlist means only those) | System > Asset interception, per-task rules |
  | Sandbox | environment scrubbing and per-command memory/time limits for every tool | System > Tool, `.env` |

  The exfiltration-pipe rule is seeded disabled. Everything that is neither destructive nor a
  data wipe (sqlmap dumps, queries, file reads and OS commands; nuclei CVE, fuzz, brute-force,
  DoS, headless and out-of-band classes; nmap `--script vuln,exploit`; the exploitation helpers of
  the skills) runs unattended.
- **Who is intercepted.** The rules apply to every agent that runs tools: Workers, the Planner and
  the Main Agent (chat).
- **Asset interception (System > Asset interception).** Global deny (and optional allow) lists by
  domain/IP/URL/CIDR. Built-in defaults deny government and education suffixes. Checks run before
  intents are dispatched and assets are inserted; per-task rules are evaluated deny-first, then
  allow (an allowlist means "only these are allowed").

## 13. Notifications

**System > Notifications** pushes new findings to delivery channels: DingTalk, Feishu, WeCom,
Telegram, email (SMTP), and generic webhooks. Multiple instances per type, each with enable state,
rate limiting, digest or realtime mode, severity/filters, and credential masking (changing a target
address forces explicit re-entry of credentials). Delivery history records attempts and failures
with one-click resend. Outbound delivery refuses loopback/link-local targets unless
`STREETZ_NOTIFY_ALLOW_LOCAL=1` is set.

## 14. Schedules

**Features > Schedules** creates calendar-style scheduled tasks (cron-like time rules), with
pause/resume, run-now, next-run preview, a timeline view, and batch operations.

## 15. Observability

- **Dashboard.** Task statistics, token consumption, activity stream.
- **System > Logs.** Server logs with live streaming and history.
- **Tool executions (Features > Tool executions).** Every tool call with input, output, timing,
  and approval linkage; statistics per tool.
- **LLM recordings.** Raw HTTP request/response bodies per model call (toggle in Settings).
- **System metrics.** `GET /api/system/metrics` (admin session required) reports version, uptime,
  resource usage, and the effective tool resource limits.

## 16. Settings

**System > Settings** cards (all persisted in the database unless noted):

- **System & account.** Password change; one-click **backup & migration** (single
  `streetz-backup-<timestamp>.tar.zst` containing the database snapshot, data directory, and skills;
  restore validates, replaces atomically on restart, and requires the same-or-newer Streetz
  version); **MCP server** (enable, tokens, scopes, quotas, allowlist, trusted proxies, audit).
- **HTTP Basic Auth.** Optional browser-level gate in front of the login page (see
  [SECURITY.md](SECURITY.md)).
- **Version & updates.** Check/install/rollback online updates. Disabled unless
  `STREETZ_UPDATE_REPO` is set; an optional update-only proxy can be configured. Updates swap the
  binary under the `start.sh`/`start.bat` supervisor and never touch data or the database schema
  (migrations are idempotent on startup). Dev builds cannot self-update.
- **Run & workers.** Global worker concurrency, worker pools, optional task concurrency limit.
- **Traffic & security.** Enable traffic recording and LLM recording, global egress proxy, proxy
  pool, custom IP probe service, task intelligence recording toggle.
- **Agent behavior.** Compaction mode (including the experimental model-driven compaction), empty
  response retries, send-key bindings, and other harness options.

## 17. Accounts and Passwords

- The username is fixed (`Streetz`); there is exactly one administrator account.
- Change the password in Settings. All previously issued tokens are revoked immediately and you
  receive a fresh token.
- Forgot the password? Run `./reset-password.sh` on the server (local or Docker mode; it writes a
  new bcrypt hash and rotates the token version in the database), then restart the service.
  See [DEPLOYMENT.md](DEPLOYMENT.md).

## 18. Operational Notes

- **Everything is audited.** Tool executions, LLM calls, approvals, MCP server calls, and traffic
  are all recorded; treat target-supplied content (pages, banners, finding text) as untrusted
  input — it is rendered safely, but do not paste it into trusted tooling.
- **Updating.** In-app (when enabled via `STREETZ_UPDATE_REPO`), or `./update.sh`, or
  `docker compose pull`. The database schema migrates itself on startup; backups are still
  recommended. Updates restart the process and interrupt running tasks.
- **Resource limits.** Each tool command runs under default limits of 2048 MiB memory, 120 seconds
  timeout (explicit `timeout_ms` capped at 600 s), and 256 PIDs; tune with
  `STREETZ_TOOL_MEMORY_LIMIT_MB`, `STREETZ_TOOL_TIMEOUT_S`, `STREETZ_TOOL_PIDS_LIMIT`. The compose
  container itself defaults to 4 GiB / 2048 PIDs via `STREETZ_MEMORY_LIMIT` / `STREETZ_PIDS_LIMIT`;
  the PID limit counts the server, the tools and the browsers the agents open together.
- **Demo mode.** `NEXT_PUBLIC_MOCK=1` builds a UI with mock data only (no backend, no scanning) for
  screenshots and demos.
