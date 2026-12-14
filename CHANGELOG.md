# Changelog

Notable changes for the Streetz. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Upstream feature history (inherited from `Autumn-27/ARTEX` and `RuoJi6/ARTEX`) is preserved in the
git history of this repository; this file tracks the clean edition itself.

## [1.1.3] - 2026-12-14

### Changed

- The built-in interception rules for target-side data changes are off by default: recursive
  `rm -rf`, deletion and `/purge` `/clear` endpoint paths, HTTP DELETE through curl, Python or
  scripts, SQL `DROP` and `TRUNCATE`, MongoDB drops and Redis flushes. Exploitation and reproduction
  can now delete, drop or truncate on the target instead of being stopped by a rule; the local-disk
  rules stay on and every rule can be re-enabled in System > Interception rules (one-time migration
  `builtin_rules_target_change_allow_v1`).
- Worker prompt: boundary 2 now spells out the resistance ladder (403 -> method, path, header and
  encoding variants; 401 -> the auth bypass table; 429 -> paced retries and X-Forwarded-For; WAF or
  500 -> tampers and alternate encodings; blind -> out-of-band callbacks) instead of a generic
  "try bypasses" (one-time prompt upgrade `worker_prompt_resistance_v7`).
- Default global worker count raised from 3 to 5 for more parallel exploration.
- Defaults in `.env`/`.env.example`: tool timeout 120 -> 600 s (long sqlmap, nuclei and nmap steps
  are no longer cut), maximum output tokens 8192 -> 32768 (large scripts and payloads fit in one
  tool call), context window 131k -> 200k.

## [1.1.2] - 2026-12-14

### Added

- Reproduction runs now prove **impact**, not just a status code: the result carries `impact` (PII
  fields with record counts, extracted rows, file content, command output, written state), `baseline`
  (the clean control the exploit is compared against) and `caveats` (state changes and whether the
  victim object pre-existed the original task). The panel shows impact, baseline and caveats above the
  output.
- The retest agent classifies the victim before trusting it: it compares task and finding times,
  evidence and recorded traffic, and proves the takeover with attributes the original task did not
  write; a scan-created victim must be declared in caveats.
- Reproduction scripts print an `IMPACT:` line before the `RESULT:` line and leave the target as
  found, restoring cheap writes and listing the rest.
- Traffic evidence is bound automatically: requests recorded during the run for the finding's hosts
  are attached as baseline/proof after the result is saved (up to six, deduplicated). The agent can
  still bind precisely with `bind_finding_traffic`, which it now has, and the context reports whether
  traffic capture is on.

### Changed

- A `reproduced` verdict requires impact and baseline in addition to the script, command and output;
  a `fixed` verdict requires the baseline. A request that only returns 200 without extracted impact is
  no longer accepted as reproduced.

## [1.1.1] - 2026-12-13

### Added

- One-click **Reproduce** for findings and finding folders (`server/finding_retests.go`,
  `db/finding_retests.go`, `agent/retester.go`). The Finding Retest agent turns a finding into a
  standalone reproduction script: it reads the evidence, the unified report of the folder when there
  is one and the recorded requests, writes `repro_finding_<id>.py` (or `.sh`), runs it once and saves
  the script, the exact command and the output with its verdict. The script is also copied to
  `<data>/tasks/<task id>/repro/`. `POST /api/exploration/finding-cases/{id}/retests` starts the run
  on the highest-severity member of a folder; `GET` on the same path lists every run of its members.
- Reproduce panel in the web UI: a **Reproduce** button on finding rows, folder cards, the finding
  page and the folder report page opens a side panel with a four-step progress list and the live
  agent steps, then the verdict, the output, the command (with the path of the saved script), the
  script (copy or download), the evidence and earlier runs. A run can be stopped from the panel and
  repeated with **Run again**; **Retest with notes** keeps the notes-based retest.

### Changed

- A `reproduced` verdict now requires a script, a command and an output, and a run in reproduce
  mode never changes the finding status; only a retest with the verdict `fixed` marks a finding fixed.
- The retest agent can read the recorded traffic (`get_finding_traffic`, `traffic_search`,
  `traffic_get`, `traffic_blob`). Its tools and default prompt are refreshed once at startup.

## [1.1.0] - 2026-12-02

Internal-lab release: pinned offensive tooling, matching skills from reconnaissance to
exploitation, Shodan inside the agents, and framework changes so agents discover and call the
tools, keep working on what they find and run without approval prompts.

### Added

- Lab tool layer in the Docker image (`docker/lab-tools.sh`): nuclei 3.11.1 with about 14,000
  templates, httpx 1.13.0, subfinder 2.17.0, katana 1.9.0, naabu 2.8.0, ffuf 2.3.0, dalfox 3.3.0
  (releases verified by SHA256), sqlmap 1.10.11 and XSStrike 3.1.5 (git clones pinned to a commit,
  Python dependencies hash-checked), whatweb, wafw00f, gobuster, dirb, dnsrecon. `streetz-tools`
  prints the inventory from `/opt/streetz/lab-tools.json` (`--json`, `--missing`).
- Lab skills, all visible to the Auto, Pentest and Worker agents.
  Reconnaissance: `web-recon` (`run_recon.py` scoped pipeline with a deletion-free wordlist
  filter, `summarize_recon.py`), `nuclei` (`summarize_nuclei.py`), `shodan` (query syntax and
  workflow for the native tools). Exploitation: `sqlmap` (`run_sqlmap.py`: detection, schema
  enumeration, bounded dumps, custom queries, file reads, single OS commands, tampers),
  `xsstrike` (`summarize_dalfox.py`, `summarize_xsstrike.py`, a parameter list), `web-auth`
  (`login_check.py`, `session_probe.py`, `jwt_inspect.py`, common JWT secrets), `web-access`
  (`access_diff.py`), `web-ssrf` (`ssrf_probe.py`), `web-upload` (`upload_probe.py`),
  `web-inject` (`cmdi_probe.py`, `ssti_probe.py`) and `web-exploit`, the routing table from a
  confirmed finding to proven impact. Every helper uses only the Python standard library and
  was verified against a deliberately vulnerable lab target.
- Seeded shell tool declarations (`db/lab_tools.go`): every installed tool is announced to agents
  in the Bash tool description with its non-interactive invocation, but only while its binary is
  on the server `PATH` (`shellToolAvailable` in `server/assembly.go`). Editing a shell tool from
  the UI keeps its `exec.binary`.
- Native Shodan tools (`server/shodan.go`): `shodan_host`, `shodan_search`, `shodan_count`,
  `shodan_domain` and `shodan_dns`, bound to Planner, Workers, Main Agent, Pentest and Auto. The
  key comes from the `shodan_api_key` setting or `STREETZ_SHODAN_API_KEY`, is never returned by
  the API and is redacted from errors; answers are trimmed and cached for 15 minutes, calls are
  paced to one per second. Settings page field with a key test that shows the plan and the
  remaining query credits (`POST /api/settings/shodan/test`). The client sends an API user agent
  because Shodan's search endpoint answers browser agents with a Cloudflare challenge.
- Wordlists in the image (`docker/wordlists.sh`): 36 SecLists files at a pinned commit, each
  verified with SHA256, in `/opt/streetz/wordlists` (content discovery, parameters, API
  endpoints, passwords, default credentials, usernames, XSS/LFI/Unicode/template-engine lists).
- Planner context for findings: `graph_overview` lists the newest 20 findings with severity,
  `vulnclass`, asset ids and producing intent, plus counts by severity and `findings_more`;
  a `report_finding` call wakes the planner with `[severity] class: summary`; the planner prompt
  asks for a follow-up intent on every critical or high finding without one, and the worker
  prompt lets a worker prove the impact of a finding it confirmed inside the same intent. Both
  prompts are reseeded once (`planner_prompt_compact_realistic_v4`, `worker_prompt_compact_v6`).
- English output: the goal, planner and worker prompts end with a rule to write everything in
  English whatever language the task input uses (models such as DeepSeek otherwise switch to
  Chinese in part of their summaries); the goal prompt is reseeded once
  (`goals_prompt_english_v2`).
- Planner and Main Agent tool calls now pass through the interception guard (`SetGuardHooks`);
  their approvals carry the task id and agent name.
- Worker system prompt describes the recording proxy and which tools need an explicit proxy flag
  (katana, dalfox). nuclei is deliberately never proxied: measured in the image, its raw-socket
  templates never receive a reply through the recording proxy and the scan hangs.
- `run_recon.py --proxy` (default from `HTTPS_PROXY`/`HTTP_PROXY`) so katana requests are recorded.
- Target field in the New task form. The address is checked from the Streetz server
  (`POST /api/targets/check`: HTTP then HTTPS, a TCP connect as fallback; reports status, latency,
  page title, server header, certificate warnings, and a plain reason for refused, unresolvable
  and silent addresses). A loopback address is flagged as the Streetz server itself, with the
  `host.docker.internal` spelling for a port published on the host machine. The addresses are
  stored as a `Target:` line ahead of the description and goal; the first one becomes the root
  asset the agents start from. The same check runs from the target chip on the task page.
- Live status card on the task Overview tab: last activity, workers in flight, goals, work items,
  what each running worker is doing with its latest tool call, the latest steps, failed tool calls
  with the call that failed, and interrupted runs. The task header shows the target, findings by
  severity, running work items, run time, model tokens and last activity. Overview is the default
  tab.
- `GET /api/tasks/{id}` returns the same counters as the task list (findings, distinct findings,
  goals, work items, tokens, last activity). Task views carry `targets` and leave the `Target:`
  line out of `description` and `goal`; the stored text is unchanged.
- `GET /api/exploration/activity?latest=N` returns the newest N activity rows of a task.

### Changed

- The five built-in `ask` interception rules (sqlmap data access and OS commands, intrusive
  nuclei classes, brute-forcers, nmap exploit scripts) are disabled once on upgrade
  (`lab_approval_rules_retired_v1`) and no longer seeded; offensive tooling runs unattended.
  The rows stay editable in **System > Interception rules**. Deny rules for destructive
  commands, data-wipe statements and deletion over HTTP remain, as do the `.gov`/`.edu` asset
  denies and scope enforcement, each as a toggle.
- Skill instructions no longer stop on rate limiting or WAF block pages: they lower the rate,
  record the protection and continue; nuclei fuzz and brute-force classes and nmap exploit
  scripts are part of the documented workflow; sqlmap, XSS and command injection helpers carry
  the exploitation step.
- No skill-level guard rails remain:
  - `api-recon` lost its "Boundaries and Prohibitions" section (no real logins, no password
    guessing, no "exporting sensitive data"); a real session and stubbed logins are equal options,
    the MPA spider excludes no link by default, and testing what it finds is left to the agent.
  - `run_sqlmap.py` dumps every row of a table by default (`--start`/`--stop` select a range),
    prints the path and row count of every dumped CSV and accepts `--enumerate passwords`; the
    "few rows are enough" guidance is gone from the sqlmap and web-exploit skills.
  - `login_check.py` has no attempt cap by default and keeps trying an account after lockout
    signals; `--max-attempts` and `--stop-on-lockout` are optional.
  - `run_recon.py` no longer strips deletion-like paths from the ffuf wordlist.
  - The nuclei skill excludes no template class: `dos` and headless templates are documented
    (`-headless -system-chrome` with the shipped Chromium), and out-of-band checks use nuclei's
    public Interactsh server unless `-iserver`/`-itoken` point to a private one.
  - The xsstrike skill allows blind XSS callbacks to any collector, and its browser step names the
    `playwright-cli` invocation that works for workers.
- `STREETZ_SHODAN_API_KEY` is read from `.env` by docker-compose.yml.
- Tool calls written as DeepSeek markup (`llmdsml`): OpenAI Chat Completions providers are wrapped so
  that `<｜DSML｜ calls>` blocks in the message text become `tool_use` blocks, in streaming and
  non-streaming responses. A server without a tool-call parser (SGLang serving DeepSeek V4.x with
  `tool_call_parser` unset) otherwise leaves every agent idle until the task times out.
- `STREETZ_LLM_CONTEXT_WINDOW_K` and `STREETZ_LLM_MAX_TOKENS` set the context window (thousands of
  tokens, used range 32–1000) and the maximum output tokens of the provider configured through the
  environment; both are forwarded by docker-compose.yml.
- `start.sh` and docker-compose.yml map `api.pdtm.sh` to `0.0.0.0`: ProjectDiscovery tools report
  a machine ID and version to that endpoint on every start; the tools run normally without it.
- The New task form starts with Target, Name, Goal, Description and Worker count; notes,
  schedule, scope, LLM chain, timeout and stop rules are under "More settings". A task template
  carries its target into the Target field.

### Fixed

- Planner and Main Agent were not covered by interception rules at all (they never received the
  guard hook).
- Workers had no browser: the `playwright-cli` skill was invisible to every agent and the browser
  MCP tools are granted to the Reporter only, so workers scripted Playwright by hand. The skill is
  now visible to Auto, Pentest and Worker agents by default, its description says when to use it,
  and every example opens Chromium explicitly (the image ships Chromium only; the CLI's default
  looks for Google Chrome, which fails).
- The single task endpoint returned zero findings, goals, work items and tokens.
- Target detection took an address out of running text and stopped at trailing punctuation. A
  `Target:` line is read first (URL, IP or host name, with or without port, `localhost` included).
- "Last activity" showed the server start time for a paused task after a restart.
- The backend could stop with `fatal error: newosproc` in the middle of a run. The server, the
  tool processes and one browser per worker (about 150 threads each) all count against the
  container's `pids_limit`, and the default of 512 was too small for three workers. The default is
  now 2048 (`STREETZ_PIDS_LIMIT`).

## [1.0.0] - 2026-12-02

First release of the clean, hardened English edition, based on the upstream
`RuoJi6/ARTEX` snapshot at commit `3715e43`.

### Added

- Complete English documentation suite: user guide, architecture guide, deployment guide,
  configuration reference, security model, and the full audit record (`docs/`).
- `STREETZ_UPDATE_REPO` environment variable (format `owner/repo`) as an explicit opt-in for online
  self-updates. When unset, update checks are disabled and the UI explains how to enable them.
- Subprocess environment scrubbing for Bash tools, custom tools, and stdio MCP servers: sensitive
  variables (`STREETZ_*`, `POSTGRES_*`, `PG*`, `DATABASE_URL*`, cloud and LLM key families,
  agent/credential variables, and anything ending in `_API_KEY`, `_SECRET`, `_PASSWORD`, `_PASSWD`,
  `_TOKEN`, `_CREDENTIAL(S)`, `_PRIVATE_KEY`, `_DSN`) are stripped before any subprocess starts.
- Per-IP login rate limiting: 10 failed sign-in attempts within a 10-minute window return HTTP 429
  with a `Retry-After` header.
- Session revocation through a persisted `auth.token_version` claim: changing the password (or
  resetting it with `reset-password.sh` plus a restart) invalidates every previously issued token,
  and a fresh token is returned to the caller.
- Strict JWT verification: HS256 only, `exp` required, `sub` must be `Streetz`.
- Query-string `?token=` authentication is accepted only on `GET` requests with
  `Accept: text/event-stream` (browser `EventSource` SSE streams) and rejected everywhere else.
- Constant-time username comparison and unconditional bcrypt verification on both the admin login
  and the optional HTTP Basic Auth gate.
- LLM-rendered Markdown no longer auto-loads external `http(s)://` images. Only authenticated
  workspace screenshots render as images; external image URLs render as links with
  `rel="noopener noreferrer"`.
- Pinned supply chain: Node base image `node:22.23.5-bookworm-slim`, `@playwright/mcp@0.0.86`
  (Dockerfile and the npx fallback in `server/mcpdiscover.go`), and `@playwright/cli@0.1.25`.
- `TZ=UTC` defaults in the Dockerfile and docker-compose.yml.
- Standalone binaries default to loopback addresses: `127.0.0.1:8787` for the UI/API and
  `127.0.0.1:8788` for the traffic proxy. The Docker image listens on all interfaces inside the
  container, while docker-compose publishes only `127.0.0.1:8787` and `127.0.0.1:8788` on the host.
- `install.sh` no longer pipes remote scripts into a shell; Docker must already be installed
  (the script points to the official installation guide instead).

### Removed

- The third-party judge integration (Jev / System One, `api.typesafe.ai`): provider format,
  interception-judge client, profile validation branches, tests, and documentation references.
- The upstream hardcoded release-update target (`RuoJi6/ARTEX`).
- `sidebar-support-card.tsx` (upstream contact/QR card) and `language-switcher.tsx`.
- `docker-compose.bench.yml` and Chinese-only internal documents
  (`docs/jev-integration-review.md` and a Chinese-named internal note on vulnerability traffic
  evidence).
- The upstream promotional README, screenshots of Chinese UI, and community QR codes.
- `registry.npmmirror.com` URLs in `skills/api-recon/scripts/package-lock.json`, restored to
  `registry.npmjs.org`.
- All UI text, agent prompts, API error strings, and skill content in languages other than English;
  the frontend locale is now English-only. Inline code comments were stripped (compiler and linter
  directives such as `//go:embed`, `//go:build`, `//nolint`, and Biome/TypeScript directives are
  preserved).

### Changed

- User-Agent policy documented in `HTTP_USER_AGENT.md`: outbound Go requests and the bundled Python
  collection templates pick a random browser User-Agent from a fixed 20-sample pool; a fixed value
  can be set with `STREETZ_HTTP_USER_AGENT`. No request carries a Streetz tool identifier by default.
- `.env.example` defaults to a locally built image (`STREETZ_IMAGE=streetz`, `STREETZ_TAG=local`)
  instead of a Docker Hub repository.
- Docker image builds pass `-addr :8787 -proxy :8788` explicitly via `CMD`.

### Security

- See `docs/SECURITY.md` for the complete security model and `docs/AUDIT.md` for the audit scope,
  verdict (no backdoors, hidden accounts, covert telemetry, reverse shells, or persistence
  mechanisms found upstream), and the rationale for every change above.

