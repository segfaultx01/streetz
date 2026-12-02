---
name: scopesentry-mcp
description: Manage the ScopeSentry security scanning platform (projects, tasks, templates, assets, nodes) via ScopeSentry MCP. Use when the user mentions ScopeSentry, MCP, API Key, scan tasks, or asset queries.
---

# ScopeSentry MCP Usage Guide

For users with an **already deployed ScopeSentry instance**. Connect to the platform via Cursor (or another MCP client) without needing local source code.

## 1. Prerequisites

### 1.1 Verify Service Accessibility

- Default Web UI: `http://<host>`
- MCP endpoint: `http://<host>/mcp` (if behind a reverse proxy or frontend proxy, use the actual `/mcp` URL)

### 1.2 Create an API Key

1. Log in to the ScopeSentry Web UI in a browser
2. Go to the **API Key** management page to create a key (or create one via an admin-provided endpoint)
3. Save the returned `ssk_...` string (**shown only once**)

### 1.3 Configure Cursor MCP

Cursor -> Settings -> MCP -> Add Server:

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<your-host>:8082/mcp",
      "headers": {
        "X-API-Key": "ssk_your_key"
      }
    }
  }
}
```

You can also use: `Authorization: Bearer ssk_your_key`

After configuration, restart MCP or reload Cursor and verify that `list_projects`, `list_assets`, etc. appear in the tool list.

---

## 2. Tool Overview


| Tool                   | Purpose                                                     |
| ---------------------- | ----------------------------------------------------------- |
| `list_projects`        | Project tree grouped by tags (includes project IDs)         |
| `list_projects_data`   | Paginated project list, searchable by name                  |
| `get_project`          | Project details                                             |
| `create_project`       | Create a new project                                        |
| `list_tasks`           | Scan task list                                              |
| `get_task`             | Task details                                                |
| `list_scan_templates`  | Scan template list                                          |
| `get_scan_template`    | Template details                                            |
| `list_plugin_modules`  | Scan pipeline module names                                  |
| `list_plugins`         | Available plugins (includes hash and default parameters)    |
| `create_scan_template` | Create a scan template                                      |
| `create_scan_task`     | Create a scan task                                          |
| `list_assets`          | Query various asset types (paginated list)                  |
| `count_assets`         | Count assets (`/api/assets/common/total`)                   |
| `get_asset_detail`     | Asset or vulnerability details                              |
| `add_asset_tag`        | Add a tag to an asset                                       |
| `list_nodes`           | Scan node list                                              |


Refer to each MCP tool's description (schema) for exact parameters; `list_assets` and `count_assets` share the same `search` and `filter` syntax. Read the `list_assets` description before querying assets.

When you need to know the total count, use `count_assets` (which corresponds to the Web pagination total endpoint) instead of repeatedly paginating `list_assets`.

---

## 3. Common Workflows

### 3.1 Query Assets by Project

When the user or context **already specifies a project**, include `filter.project` first to narrow the scope and avoid slow responses from cross-project data. If no specific project is given, project filtering is not mandatory.

1. Call `list_projects` or `list_projects_data` to get the target project's **ObjectID** (`id` / `children[].value`)
2. Pass `filter.project` to `list_assets` (**must be the ID, not the project display name**)

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<project-ObjectID>"]
  }
}
```

### 3.2 Create a Scan Task

1. Call `list_nodes` to get online node names
2. Call `list_scan_templates` or `create_scan_template` to get the template **ObjectID**
3. Call `create_scan_task`: `name` and `node` are required; set `template` to the template ID (not the template name)

**Target source `targetSource` (consistent with the Web UI):**

| targetSource | Description | Required Parameters |
| --- | --- | --- |
| `general` | Directly enter targets | `target` |
| `project` | Read targets from projects | `project` (array of project ObjectIDs) |
| `asset` | Search from Web asset database | `search`; optional `project`, `filter`, `targetNumber` |
| `RootDomain` | Search from root domain database | `search`; optional `project`, `filter`, `targetNumber` |
| `subdomain` | Search from subdomain database | `search`; optional `project`, `filter`, `targetNumber` |
| `UrlScan` | Search from URL scan results | `search`; optional `project`, `filter`, `targetNumber` |
| `*Source` (e.g., `subdomainSource`) | Create from "selected/searched" items on the asset page | `search` when `targetTp=search`; `targetIds` when `targetTp=select` |

**Example — Scan root domains directly:**

```json
{
  "name": "example-subdomain-collection",
  "node": ["node-1"],
  "template": "<template-ObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<project-ObjectID>"]
}
```

**Example — Continue scanning from the subdomain database (filtered by the previous task name):**

```json
{
  "name": "example-ports-and-vulns",
  "node": ["node-1"],
  "template": "<followup-modules-template-ObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-subdomain-collection\"",
  "project": ["<project-ObjectID>"]
}
```

### 3.3 Full Information Gathering for Root Domains (Two-Stage Recommended)

When the input consists of **root domains** and you want **full information gathering**, split the scan into two stages instead of running the full pipeline in one task.

**Reason:** Distributed tasks are dispatched per **individual target**. When a root domain is the target, the node assigned that root domain also runs all subsequent modules on every subdomain it discovers, which easily causes uneven load, slow execution, and higher error rates.

**Best Practice:**

1. **Stage 1 — Subdomain collection only**
   - `targetSource`: `general`
   - `target`: all root domains (one per line)
   - Template: enable only `SubdomainScan` and `SubdomainSecurity` (subdomain scanning + subdomain takeover)
   - Wait for the task to finish using `get_task`

2. **Stage 2 — Follow-up modules**
   - `targetSource`: `subdomain`
   - `search`: `task=="<stage-1-task-name>"` (exact task name match)
   - Optional `project` to narrow scope
   - Template: port scan, asset mapping, vulnerability scan, etc. (can exclude `SubdomainScan`)
   - Subdomains are dispatched as independent targets across nodes for higher parallel efficiency

You can also filter by task name on the "Subdomain" asset page in the Web UI and use "Create Task from Subdomains" for the same effect.

```mermaid
flowchart LR
  A[Root domain list] --> B[Stage 1: general + SubdomainScan]
  B --> C[Subdomains stored]
  C --> D[Stage 2: subdomain + task==Stage 1 task name]
  D --> E[Port / Asset / Vulnerability modules]
```

### 3.4 Create a Scan Template

1. `list_plugin_modules` -> list of module names
2. `list_plugins` (optionally filtered by `module`) -> each plugin's `hash` and default `parameter`
3. `create_scan_template`: specify "module -> array of plugin hashes" via `modules`

---

## 4. Asset Queries (`list_assets` / `count_assets`)

`count_assets` uses the same `asset_type`, `search`, and `filter` parameters as `list_assets`, returning `{ "total": N }`, corresponding to the Web endpoint `/api/assets/common/total`.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"some-task-name\"",
  "filter": {"project": ["<project-ObjectID>"]}
}
```

**Performance recommendations (applicable to both `list_assets` and `count_assets`):** When a project condition exists, prefer `filter.project` to narrow the scope; in `search`, prefer `==` exact match or `^` prefix match on indexed fields (see [4.3](#43-search-expressions)) and avoid broad `=` fuzzy queries that slow down responses. Do not force project filtering when there is no project context.

See the table in [4.4](#44-filter-exact-filtering) for asset types that support `filter.project`.

### 4.1 Asset Types `asset_type`

`asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`, `SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`, `IPAsset`, `SubdomainTakerResult`

Alias examples: `web`->asset, `vuln`->vulnerability, `ip`->IPAsset, `url`->UrlScan

### 4.2 Parameters


| Parameter                | Description                                                     |
| ------------------------ | --------------------------------------------------------------- |
| `pageIndex` / `pageSize` | Pagination, defaults to 1 / 20                                  |
| `search`                 | Search expression (see section below)                           |
| `filter`                 | Exact filter JSON (see section below)                           |
| `sort`                   | Only `UrlScan` and `DirScanResult` support sorting by `length`  |
| `sid`                    | `SensitiveResult` only: sensitive rule name                     |


`search` and `filter` **can be used together**.

### 4.3 search Expressions

Custom DSL (**not SQL**):


| Operator | Meaning              | Index       | Example                            |
| -------- | -------------------- | ----------- | ---------------------------------- |
| `=`      | Fuzzy match (regex)  | No index    | `domain=example`                   |
| `==`     | Exact match (equals) | **Indexed** | `port==443`                        |
| `!=`     | Exclude              | —           | `port!="80"`                       |
| `&&`     | AND                  | —           | `domain==example.com && port==443` |
| `||`     | OR                   | —           | `title=admin || body=login`        |


**Indexes and operators:** Fields such as `domain`, `ip`, `port`, and `title` are indexed, but only **`==` exact match** or **prefix match starting with `^`** (e.g., `domain=^example.com`) uses the index; **`=` converts to a regex fuzzy match and cannot use the index**, which easily becomes slow on large datasets.

**Common search fields for all types:** `tag`, `task` (task name), `rootDomain`

**`project` cannot be written in `search`** (ineffective or errors when combined with `&&`). Use `filter.project` to filter by project.

**Common search fields by type:**


| asset_type           | Fields                                                                              |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search examples:**

- `domain==www.example.com && port==443` (exact match, indexed)
- `domain=^example.com` (prefix match, indexed)
- `ip==192.168.1.1`
- `task=="some-task-name"`
- `level==high` (vulnerability)
- `statuscode==200` (DirScanResult)

Use `=` only when fuzzy substring matching is needed, e.g., `title=admin` (not indexed; combine with project or other filters to narrow the scope).

### 4.4 filter Exact Filtering

JSON object: multiple values for the same key are **OR**, different keys are **AND**.

**Prefer `project` when a project condition exists:** If the user or context specifies a project and `asset_type` supports `project`, include it to narrow the scope; not mandatory when no project info is present.


| filter key   | Meaning             | Value Notes                                                      |
| ------------ | ------------------- | ---------------------------------------------------------------- |
| `project`    | Project             | **ObjectID**, obtained via `list_projects` / `list_projects_data` |
| `task`       | Source task         | **Task name**, `name` from `list_tasks`                          |
| `port`       | Port                | e.g., `"443"`                                                    |
| `service`    | Service/protocol    | e.g., `"https"`                                                  |
| `app`        | App fingerprint     | e.g., `"Nginx"`                                                  |
| `icon`       | Icon hash           |                                                                  |
| `statuscode` | HTTP status code    | Mainly for `asset`                                               |
| `status`     | Status              | HTTP status code for UrlScan/DirScan; triage status for vulns/sensitive info |
| `level`      | Vulnerability level | critical / high / medium / low / info                            |
| `type`       | Type                | e.g., subdomain record types A, CNAME                            |
| `color`      | Sensitive rule color | SensitiveResult                                                 |
| `sname`      | Sensitive rule name | SensitiveResult                                                  |
| `tags`       | Tags                |                                                                  |


**Available filter keys by type:**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter example:**

```json
{"project": ["<project-ObjectID>"], "port": ["443"]}
```

**Combined query example:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<project-ObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**Notes:**

- Include `filter.project` first when a project condition exists (if supported); not mandatory without project context
- Do not put the project display name in `filter.project`
- Use `==` for known values and `^` for prefixes; avoid overusing `=` fuzzy matching on large collections
- Use `filter.status` for HTTP status on `UrlScan`; `DirScanResult` can use `statuscode==200` in `search`
- For `SensitiveResult` by rule name: use `sname=<rule-name>` in `search`, or `filter.sname`

### 4.5 Sorting `sort`

Supported only by **UrlScan** and **DirScanResult**:

```json
{"length": "ascending"}
```

Other types ignore `sort` and default to sorting by time.

---

## 5. Scan Template Module Names

`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`

---

## 6. Troubleshooting


| Symptom                       | Resolution                                                                                           |
| ----------------------------- | ---------------------------------------------------------------------------------------------------- |
| No MCP tools shown            | Check URL, API Key, and whether ScopeSentry is running                                               |
| 401 / 403                     | Recreate or replace the API Key                                                                      |
| Assets not found              | Confirm `filter.project` is an ObjectID; do not write `project` in `search`                          |
| Template/task creation failed | `template` must be a template ObjectID; `node` must be online node names                             |
| Slow/stalled queries          | Add `filter.project` when a project applies; use `==` or `^` prefix on indexed fields in `search` instead of `=`; reduce `pageSize` |


---
