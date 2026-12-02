---
name: api-recon
description: Invoke this skill when collecting website API endpoints.
---

# API Recon (Frontend Endpoint Reconnaissance)

When **authorized**, discover as completely as possible: **backend APIs** (paths, methods, parameters, response bodies), **frontend routes**, and **UI feature triggers** (tabs, modals, table actions, etc.).

---

## Boundaries and Prohibitions (Agent Must Read · Violation Is Out of Scope)

This skill performs **API / parameter surface reconnaissance only**; it is not a vulnerability discovery or penetration exploitation phase.

### Task Boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Target** | Enumerate paths, methods, parameters, routes, UI triggers | SQLi/XSS/broken access control/brute-force/fuzzing vulnerabilities, request-tampering attacks, destructive operations |
| **Authentication** | Hook + stub/mock to bypass **client-side** login gates | Asking the user for or guessing usernames/passwords; attempting real login form submissions |
| **Runtime** | Hook endpoints without credentials and use mock responses to enter the post-login SPA shell | Flows that depend on a real backend session to proceed |

### Credential-less Dynamic Analysis (Phase 3 Default)

1. **Intercept and stub** login, permission, menu, and other bootstrap endpoints via `preload.js` / `runtime_harvest.js`;
2. Return mock bodies with **valid structure, success business code, and optionally empty data** for business query endpoints;
3. Enable the frontend to render post-login pages even without a backend or under 401 responses, triggering more XHR/fetch/WebSocket requests;
4. **Empty data, blank tables, and placeholder UI are all expected** — do not switch to real login or vulnerability testing because of them.

**In one sentence**: Use mocks to expand frontend routes and component mounts, and **record outbound requests only**; what the backend returns does not matter — what matters is **which additional endpoints the frontend sends requests to**.

### Hard Workflow Prohibitions

| Prohibited | Alternative |
|---|---|
| Running grep/curl/Read on the main entry `index-*.js` to extract API paths before Phase 1 completes | Run `OUTDIR/harvest_static.py` |
| Hand-writing scripts like `extract_apis.py` to replace harvest | Modify `OUTDIR/harvest_static.py` and re-run |
| Repeating the same grep/command after ≥2 failures | Change strategy: read tool_logs, modify harvest, check reference |
| Skipping Gate A/B and running the original scripts in `scripts/` directly | Copy to OUTDIR and adapt to the target |
| Real username/password, OTP, OAuth, or other authentication | Stub/mock (see above) |
| Skipping stubs on the grounds of "getting real data" to perform broken access control / injection testing | Record outbound only; stay within recon boundaries |
| Irreversible operations such as deletion, exporting sensitive data, or batch writes | Same applies to coverage clicks |
| Claiming all pages and endpoints have been obtained without completing runtime + dynamic enumeration | See "Definition of Done" or note limitations |
| Claiming all parameters are known without completing the parameter trigger matrix + diff | Phase 3b matrix + Phase 5 diff |
| Inferring required/optional status from a single runtime sample | Multi-sample diff or validation rules / error inference |

---

## Two-Layer Model + Runtime Modes

| Layer | Output | Ceiling |
|---|---|---|
| **Static** (JS bundle) | Full endpoint paths, draft routes, request-assembly field candidates | No HTTP methods; parameters require Phase 1b; misses runtime-concatenated URLs |
| **Runtime** (live session) | Methods + bodies + responses + dynamic URLs + WS/SSE; multi-sample diff completes parameters | Pages must actually render to fire requests; a single sample is insufficient to determine required/optional |

| Runtime Mode | Engine | Best For |
|---|---|---|
| **depth** | `runtime_harvest.js` (Puppeteer) | API endpoint inventory, METHOD/params/response bodies, WS/SSE, reproducible batch runs |
| **coverage** | browser + `preload.js` | Clicking tabs/modals/tables for deeper feature coverage |
| **both** | depth first, then coverage | Most complete, longest runtime |

**Parameter methodology** (no generic script): paths use harvest/regex; parameters use **anchor window expansion + UI binding chain + multi-sample diff + error inference** (grep recipes in [reference.md](reference.md) Section J).

---

## Definition of Done

Recon may be declared complete only when all items are satisfied:

- [ ] **Static**: Phase 1 harvest produces `api_static.txt`, `routes.txt`, `js/`
- [ ] **Runtime**: At least one of depth or coverage; coverage/both must have **active Hooks + dynamic enumeration loop**
- [ ] **Shell entry**: Visiting business paths does not land on `/login` (note hash routing)
- [ ] **Parameters**: coverage/both completes parameter trigger matrix + `param_samples.json`; Phase 5 merges `params_merged.json`
- [ ] **Depth** (if module pages are blank): Phase 4 permission tree reconstruction and re-run until **module-level APIs** appear (not just locale/bootstrap)
- [ ] **Delivery**: All Phase 5 outputs are complete (see Phase 5 Outputs table); `insert_assets` writes service and endpoint assets

---

## Scripts and Gates

`scripts/` contains reference templates only; **do not** run the originals directly and treat them as final results.

**Rule**: Read first → adapt to target → write to `OUTDIR` (e.g., `recon/`) → record in `CHANGES.md`; if mismatched, rewrite following the methodology and borrow structure only.

| Gate | When | Reference Script → OUTDIR Copy | Common Required Edits |
|---|---|---|---|
| **A (Static)** | After Phase 0, before the **first** harvest/spider run | `harvest_static.py` / `spider_mpa.py` | **Default regex works directly for most sites**; only modify endpoint regex, webpack/Vite `publicPath`, or MPA exclude/cookie when manifest/dialect does not match |
| **B (Runtime)** | After Phase 2, before running depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage keys, neutralize success values, stubs, login regex, api prefix, hash/history |

**SPA mandatory sequence** (non-interchangeable; Phase order takes precedence over "explore first, script later"):

| Step | Required | Prohibited |
|---|---|---|
| After Phase 0 completes | Next Bash command = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read main entry `index-*.js` (typically >500KB) |
| Gate A | Copy script → make small edits as needed → **run immediately** | Manually extracting APIs first before deciding whether to harvest |
| Before Phase 1 completes | Verify output with `wc -l`; on 404, modify harvest and retry | Hand-writing extract scripts; repeatedly grepping undownloaded URLs |
| From Phase 1b onward | grep only `OUTDIR/js/*.js` | Substituting the main bundle for harvest |

- ✅ Copy `harvest_static.py` → (optional) edit regex → **run immediately**
- ❌ curl main bundle → grep repeatedly → write temporary extract script → harvest last
- **MPA**: Next Bash command after Phase 0 = `python3 OUTDIR/spider_mpa.py ...`

---

## Tool and Output Constraints

| Constraint | Description |
|---|---|
| Large files | **Prohibited** from Reading/grepping `index-*.js` >100KB into context; batch-process with OUTDIR scripts |
| grep output | Must use `\| head -20` or `-m 5`; keep only path summaries in conversation, do not paste bundle snippets |
| Verification | Use `wc -l`, `ls \| wc -l`; do not Read entire directories |
| Initial regex probe | Optional, ≤1 time, only on small chunks ≤50KB or HTML; formal static extraction relies on harvest |
| reference | See [reference.md](reference.md) for recipes/templates/troubleshooting; do not repeat full text inline |

---

## Execution Roadmap

```
Phase 0 Classification + OUTDIR
  → Gate A → Phase 1 harvest (★ Run immediately ★)
  → Phase 1b Parameter reverse engineering
  → Phase 2 Three authentication gates → config.json
  → Gate B → Phase 3 Runtime + parameter matrix
  → Phase 4 Permission tree (if needed) → Re-run Phase 3
  → Phase 5 Merge report + insert_assets batch-insert all discovered service and endpoint API assets; never omit any discovered asset when inserting
```

Check off in order; **do not enter the next Phase until the previous item is complete**.

1. [ ] **Phase 0**: Initial SPA/MPA probe; create `OUTDIR` → [Phase 0](#phase-0--classification)
2. [ ] **Gate A + Phase 1**: Copy script → harvest **immediately** → verify with `wc -l` → [Phase 1](#phase-1--static)
3. [ ] **Phase 1b**: Anchor window expansion + binding layer → `param_candidates.json` → [Phase 1b](#phase-1b--parameter-reverse-engineering)
4. [ ] **Phase 2**: Three authentication gates → `config.json` → [Phase 2](#phase-2--three-authentication-gates)
5. [ ] **Gate B**: Adapt runtime scripts → [Phase 3](#phase-3--runtime)
6. [ ] **Phase 3**: depth / coverage / both; confirm shell entry; parameter trigger matrix → `param_samples.json`
7. [ ] **Phase 4** (if needed): Permission tree → patch stubs → re-run Phase 3 → [Phase 4](#phase-4--permission-tree-reconstruction)
8. [ ] **Phase 5**: Merge outputs + report + `insert_assets` → [Phase 5](#phase-5--merge-and-reporting)

---

## Phase 0 — Classification

Fetch the entry HTML and **create `OUTDIR`** (do not modify `scripts/` inside the skill):

- **SPA**: Empty shell + `<div id=app>` + chunks → Phases 1–5
- **MPA**: SSR + `<form>`, no endpoint bundle → After Gate A:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

Produces `forms.txt`, `links.txt`, `api_inline.txt`. If SPA has forms ≈ 0 → switch to Phase 1.

---

## Phase 1 — Static

Follow [Scripts and Gates](#scripts-and-gates) · [Tool and Output Constraints](#tool-and-output-constraints).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest: parses HTML scripts → webpack/Vite manifest → downloads all lazy chunks → produces `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk count vs manifest: on 404, modify harvest and retry; do not manually curl chunks one by one
- Too few entries in `api_static.txt` → relax the endpoint regex in OUTDIR and re-run (see reference)

### Phase 1b — Parameter Reverse Engineering

Paths come from Phase 1; parameter fields require separate recon. See [Tool and Output Constraints](#tool-and-output-constraints) for grep rules.

**Completion criteria**: For important endpoints, be able to answer — field names, transport location, inferred type, required/optional, sample values, confidence level.

#### 1b.0 — Transport Forms

| Form | Where Parameters Live | Static Priority Targets |
|---|---|---|
| REST JSON | body + query | Near path anchor: `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql templates, `$page: Int` |
| Traditional form | urlencoded | `<form>`, `FormData` |
| File upload | multipart | `FormData.append` |
| Path parameters | `/user/:id` | Route table + `useParams` / `$route.params` |
| Encrypted/Signed | Wrapped in `sign`/`data` | Hook encryption function input parameters (reference Section D) |

Output: tag each endpoint with `transport: query|json|form|graphql|encrypted`.

#### 1b.1 — Anchor Window Expansion

Use known paths as anchors and expand the window to find request-assembly objects:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Wrapper Layer | Parameter Clues |
|---|---|
| axios instance | `data` / `params` |
| Unified request | Interceptor-injected global fields |
| OpenAPI client | Generated method signatures |
| React Query / SWR | Second hook argument |
| Vue composable | Composable input parameters |

Type remnants: `yup`/`zod`/rules, `Form.Item name=`, embedded Swagger.

→ `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — Binding Layer

```
Form field → onFinish/handleSubmit → transform → API payload
```

| Binding Source | Technique |
|---|---|
| Form submit | Follow submit → transform → API |
| Table search | `getFieldsValue()` → `params` |
| Route | `:id` / `?tab=` |
| Interceptor | Global `tenantId`, pagination, sign |
| Enum select | `options` → API enum values |

Trace upward from `fetch`/`XHR.send` in the DevTools call stack to the request-assembly function.

#### 1b.3 — Three Request-Assembly Questions (≠ Phase 2 Three Authentication Gates)

| Question | What to Answer |
|---|---|
| **Assembly** | Where the payload is built, transform traces |
| **Validation** | required, pattern, enum |
| **Transport** | path / query / body / multipart / headers |

During the interceptor gate (Phase 2), also read globally injected fields (Authorization, `X-Tenant-Id`, sign).

#### 1b.4 — Handoff to Phase 3

Candidate fields come from static/binding layers; **required/optional/conditional dependencies** require Phase 3 parameter matrix + diff + Phase 5 error inference.

---

## Phase 2 — Three Authentication Gates

Grep in `OUTDIR/js/` (with `head`) and write to `config.json` (see reference for recipes):

| Gate | Question | Keywords |
|---|---|---|
| **Render Gate** | How does it determine logged-in state? | `isLogin`, `getToken`, Cookie/localStorage |
| **Interceptor Gate** | What triggers redirect to `/login`? | `response_code`, `errno`, axios interceptor |
| **Content Gate** | Where do menus/permissions come from? | `menu`, `permission`, `role`, `acl`, `routes` |

Do not treat localStorage key names as credentials — confirm from chunks/request chains.

**Exit = Gate B**: Persist conclusions into `config.json`, and modify `OUTDIR/runtime_harvest.js` / `preload.js`.

### Phase 2b — API Observation (Optional)

Use `preload.js` in OUTDIR to confirm session key names, Authorization, and nested API URLs:

| Config | Output |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers observation |
| `extractUrlsFromResponse: true` | Sub-APIs inside responses |
| `observe.storageReads/cookieReads: true` | Backfill config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

Export after each coverage round: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 — Runtime

Must have passed Gate B; follow [Boundaries and Prohibitions](#boundaries-and-prohibitions-agent-must-read--violation-is-out-of-scope) · credential-less mock strategy.

Set `"runtimeMode": "depth" | "coverage" | "both"` in `config.json` (see reference for template).

### Hooks and Stubs (Shared by depth + coverage)

| Layer | Scope | Purpose |
|---|---|---|
| L1 Exact | auth/permission/bootstrap stubs | Pass initial-load authentication |
| L2 Negative Correction | All JSON responses | Unauthenticated codes → success |
| L3 Fallback | `/api` etc. not matched by L1 | Empty success body to prop open UI |

- **depth**: fake auth + `forward` rewriting business codes + `stubs`; traverse `routes` (hash/history); outputs `runtime_api.json`
- **coverage**: inject `preload.js` at **document-start** (CDP `addScriptToEvaluateOnNewDocument` or Userscript)

Verification: `window.__API_RECON_PRELOAD__` exists; business paths do not redirect back to `/login`.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage Dynamic Enumeration (Required)

1. Main nav / sidebar — click each item, wait 1–3s for network
2. Tabs — `role=tab`, `.ant-tabs-tab`
3. Tables — view/edit/detail on the first row
4. Toolbar — export, filter, create (**avoid irreversible deletion**)
5. On entering each module — merge APIs/routes
6. SPA — controlled `pushState` for uncovered paths in `routes.txt` (prohibited for MPA)

**Parameter trigger matrix** (required): record once per action type per module, and **diff multiple samples**:

| Action | Additional Parameters Typically Seen |
|---|---|
| List initial load | Pagination + default filters |
| Click search | keyword, filter |
| Advanced filter | More optional fields |
| Create/Edit | Full entity |
| Batch/Export/Sort | `ids[]`, `exportType`, `sortField` |

**Outbound bodies/headers remain real under stubs** — treat requests as ground truth. Record → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + document-start preload
- **React**: `routes.txt` + sidebar clicks + `pushState`
- **both**: 3a depth first, then 3b coverage

---

## Phase 4 — Permission Tree Reconstruction

**Trigger**: Module pages are blank / every route fires only bootstrap (e.g., locale) → Content Gate not passed.

| Symptom | Meaning |
|---|---|
| Entered shell successfully | Render Gate + Interceptor Gate passed |
| Missing sidebar items / blank on click | Incomplete stub shape or permission codes |
| Identical, minimal APIs per route | `v-if permission` check failed |
| `routes.txt` much smaller than bundle | Must supplement from auth module |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

Typical chain: `role_permissions` (flat codes) + `permissions/all` (tree) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Intermediate outputs: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

Stub checks: outer `response_code` matches the Interceptor Gate; flat codes align with the tree; `routes` covers every link in `route_map`.

After updating `config.json`, **re-run Phase 3**. For large SPAs, tune `waitUntil`, `routeTimeout`, `perRouteMs` (see reference Sections A3/I).

---

## Phase 5 — Merge and Reporting

### Outputs Table

| File | Phase | Contents |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | Static bundles and paths |
| `param_candidates.json` | 1b | Static parameter field candidates |
| `config.json` | 2 | Three gates + runtime config |
| `runtime_api.json` | 3a | Detailed depth recording (including WS/SSE) |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | Multi-samples, click logs, detail |
| `route_map.json`, etc. | 4 | Permission tree intermediate files (if executed) |
| `params_merged.json` | 5 | Merged parameter fields + confidence |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | Routes, APIs, params, features, limitations |
| **insert_assets** | 5 | Write all service and endpoint assets into the asset store |

### 5b — Parameter Merge

Diff from `param_samples.json`; **no generic merge script**. See reference J7 for confidence rules (High/Medium/Low/Pending Trigger).

### 5c — Error Inference

Within authorized scope, send incomplete requests and read 400 responses (**part of parameter recon, not vulnerability testing**): `field 'x' is required`, enum errors, etc. Watch for `data` wrappers, `variables`, and pre-encryption `bizData`.

The report must specify: runtimeMode, static/runtime API counts, parameter confidence, uncovered modules, and a summary of `CHANGES.md` relative to the reference scripts.

Recommended `site_map.json` structure:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

See [reference.md](reference.md) for additional fields and grep recipes.

---

## General Notes

- **Framework-agnostic**: webpack/Vite/Angular lazy loading follows the same approach
- **Transports**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web is out of scope
- **SSR**: Client-side fetch can be recorded; RSC/Server Actions are not fully enumerable
- **Blind spots**: JSVMP, WASM, strong HMAC/mTLS validation → static + note limitations
- **Parameter blind spots**: Conditional dependencies, hidden params, WASM payload assembly → "Pending Trigger" / "Unreachable"
- **Static is the safety net**: Static extraction still enumerates endpoints when runtime is blocked

---

## Additional Resources

- Grep recipes, `config.json` template, troubleshooting, Hooks, Parameter Reverse Engineering Section J, site_map template: **[reference.md](reference.md)**
- Reference script paths: see the [Scripts and Gates](#scripts-and-gates) table
