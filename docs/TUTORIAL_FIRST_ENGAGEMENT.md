# Tutorial: Running Streetz against any target (worked example: OWASP Juice Shop)

This tutorial shows how to configure Streetz for a web target. Each section states the general rule
first and then gives the concrete values for one example target: OWASP Juice Shop, a deliberately
vulnerable training app that runs in a local container and is published as `127.0.0.1:4200`. The
example values were verified against that app and the Streetz compose stack from
[DEPLOYMENT.md](DEPLOYMENT.md); replace them with your own target's values.

## Contents

1. [Reach the target from Streetz](#1-reach-the-target-from-streetz)
2. [Learn enough about the target to write a goal](#2-learn-enough-about-the-target-to-write-a-goal)
3. [One-time settings](#3-one-time-settings)
4. [Write the goal](#4-write-the-goal)
5. [Pilot task: a short shakedown](#5-pilot-task-a-short-shakedown)
6. [Full run](#6-full-run)
7. [Watching and steering](#7-watching-and-steering)
8. [After the run](#8-after-the-run)
9. [Troubleshooting](#9-troubleshooting)

## 1. Reach the target from Streetz

**General rule.** The agents run inside the Streetz container, so every address you give them must
resolve and connect from that container. `127.0.0.1` and `localhost` are the Streetz container
itself, never your machine. Pick the row that matches where your target lives:

| Where the target is | Address to give the agents | What to do |
|---|---|---|
| A container on this machine with a published port | `http://host.docker.internal:<published port>` | Nothing; the compose file maps the host already |
| Another machine by IP (lab VM, LAN, VPN) | `http://<ip>:<port>/` | Nothing, as long as Docker Desktop on this machine can reach it |
| A hostname that only an internal DNS server knows | `https://<hostname>/` | Add the name to `extra_hosts` in `docker-compose.yml` (below) |
| A public hostname | its normal URL | Nothing; the built-in asset deny list still blocks `.gov` and `.edu` suffixes |
| A container on this machine without a published port | `http://<container name>:<container port>` | `docker network connect streetz_default <container>`; repeat it when that container is re-created |

For an internal hostname, add one line and apply the change:

```yaml
  streetz:
    extra_hosts:
      - "host.docker.internal:host-gateway"
      - "api.pdtm.sh:0.0.0.0"
      - "vuln.lab.example:10.0.0.12"
```

Check the route before every run. The New task form does it for you: enter the address under
**Target** and click **Check from server**. It shows the status code and page title that the
Streetz container gets, or the reason the address does not answer. From a shell, this command must
print `200` (or whatever the target's normal status is):

```bash
docker exec streetz-streetz-1 curl -s -o /dev/null -m 10 -w '%{http_code}\n' <address>/
```

Two more things decide whether agents waste time:

- **Aliases.** Many apps link to themselves under another name (`localhost:3000`, an internal
  hostname, a public domain). Tell the agents that those names are the same target and that they
  must rewrite them to the address above. The description template in section 4 has a slot for it.
- **HTTPS with a self-signed certificate.** Say so in the goal and tell agents to skip certificate
  checks (`curl -k`, Python `verify=False`), otherwise every request fails on the certificate.

The address is the only part of the configuration that changes with the network layout. Everything
below is the same for every target.

**Example.** Juice Shop is the first row: its container publishes `127.0.0.1:4200` (container port
3000), so the address is `http://host.docker.internal:4200` and the check is:

```bash
docker exec streetz-streetz-1 curl -s -o /dev/null -m 10 -w '%{http_code}\n' http://host.docker.internal:4200/
```

## 2. Learn enough about the target to write a goal

**General rule.** Ten minutes of looking at the target yourself saves the agents an hour and makes
the goal concrete. Answer these questions; the goal in section 4 uses the answers:

| Question | Why it matters |
|---|---|
| What kind of application is it (single-page app, server-rendered pages, an API, a mix)? | Decides whether agents mostly send requests or need the browser |
| Where is the map of its surface (API docs, OpenAPI file, sitemap, front-end bundle, menu structure)? | Agents start from a map instead of guessing; name it in the goal |
| Is there a ground truth to measure against (a challenge list, a list of known weaknesses, requirements)? | Gives the run a score and an end |
| How do users log in, and are there known or default accounts? | Decides the authentication policy in the goal |
| Does it hold state, where, and how is it reset? | Needed for clean re-runs and after crashes |
| What must not happen (crashes, data loss, noise on other systems)? | Becomes the constraints in the goal |

**Example.** Juice Shop answers:

| Fact | Value |
|---|---|
| Application | Angular single-page app with an Express/Node REST API and SQLite |
| Map of the surface | The front-end bundle `main.js` lists the API paths: `/api/...` for data, `/rest/...` for account features |
| Ground truth | 118 challenges in 16 categories; `GET /api/Challenges` lists them with a `solved` flag; `GET /api/Hints` holds 404 hints |
| Login | `POST /rest/user/login` with `{"email": "...", "password": "..."}`; default accounts `admin@juice-sh.op` / `admin123` and `jim@juice-sh.op` / `ncc-1701`; new accounts can be registered |
| State | No volume; the database lives in the container, so a restart keeps it and a re-created container starts clean |
| Must not happen | Denial-of-service challenges crash the container |

Score for the example target. The app tracks solved challenges per browser session and answers
`0` to an anonymous request, so count the solved lines in its log:

```bash
docker logs juice-shop 2>&1 | grep -oE "Solved [0-9]-star [^ ]+ \([^)]*\)" | sort -u | wc -l
```

The names of the solved challenges:

```bash
docker logs juice-shop 2>&1 | grep -oE "Solved [0-9]-star [^ ]+ \([^)]*\)" | sed 's/.*(\(.*\))/\1/' | sort -u
```

Solved flags that agents set through the app's continue code (the continue code is a challenge of
its own: it marks challenges as solved without exploiting them) do not appear in the log, so this
count is real solves only.

Reset for the example target (deletes every solved challenge and account in the app):

```bash
docker rm -f juice-shop
docker run -d --name juice-shop -p 127.0.0.1:4200:3000 bkimminich/juice-shop:latest
```

## 3. One-time settings

These are the same for every target; only the decisions change.

**Interception rules** (System > Interception rules). Streetz denies destructive commands and
data-wipe statements in every engagement. On a real target keep them all on. On a disposable lab
target, the rules that block a class of tests get in the way; for a web app these are usually the
five deletion rules, because delete functions are a standard thing to test. Turn off the ones that
block what you want tested and leave the rest:

- `[Built-in] curl / wget sending DELETE requests`
- `[Built-in] Deletion endpoint paths`
- `[Built-in] Bulk clear / purge endpoint paths`
- `[Built-in] HTTP DELETE method declared in scripts (JS/generic)`
- `[Built-in] Python HTTP client DELETE (requests/httpx/aiohttp)`

**Workers** (System > Settings > Run & workers). The global default is 3. Keep workers plus the
planner within what the model server accepts at the same time; 2 workers is a good start. More
workers only queue at the model server.

**Model.** Configured through `.env` (see [CONFIGURATION.md](CONFIGURATION.md), section 3.2).
System > LLM shows the provider, model, base URL and context window. Do not save or activate a
profile there unless you want it to replace the `.env` values: a saved profile takes precedence.

**Optional: longer command timeout.** Each tool command is killed after 120 seconds unless the agent
passes `timeout_ms` (maximum 600). To make 300 seconds the default, set this in `.env` and apply it:

```dotenv
STREETZ_TOOL_TIMEOUT_S=300
```

```bash
docker compose up -d
```

Applying `.env` changes recreates the Streetz container and you have to log in again afterwards.

**Browser.** Workers drive the built-in headless browser through the `playwright-cli` skill, which is
visible to the Worker, Pentest and Auto agents by default (System > Skill shows the toggles). The
image ships Chromium only, so the skill opens it with `--browser chromium`; the default browser
(Chrome) is not installed. Each worker uses its own named browser session (`-s=<intent id>`), so
parallel workers do not take over each other's browser. Name the skill in the goal so the agents
reach for it instead of writing their own browser scripts; the template below does.

## 4. Write the goal

**General rule.** The target, the description and the goal are the only things the agents read
before they start. Together they name five things: the address and its aliases, what counts as
done, how success is checked, how authentication is handled, and what is off limits. They also
tell agents what to skip: port scans and subdomain enumeration are wasted time on a single web
application.

The form has a field for each part. Template; replace every `<...>`:

Target:

```text
<address from section 1>
```

Description:

```text
<what the application is>. <Alias rule, if the app uses other names for itself: "It is the same application as <other name>; treat every <other name> address inside its content as an alias of the target and rewrite it to <address>.">
```

Goal:

```text
<what counts as done, in one sentence>.
1. Start by mapping the application: <where the map is>. Build the plan from that map: <ordering, for example easiest and most valuable first>.
2. For every weakness: find it, exploit it with a request or a browser action that can be repeated, confirm it (<how success is observed>), and report it with report_finding (a clear title, the exact request and response as evidence, the recorded exchange as traffic_refs).
3. Authentication: <policy, for example: register your own account through the application; do not use administrator credentials unless you obtained them through a weakness>.
4. Record what later work can reuse: tokens, ids, hidden paths, database structure (record_fact) and every endpoint you use (insert_assets).
5. Where a real page is needed, use the playwright-cli skill: playwright-cli -s=<intent id> open --browser chromium <url>, then snapshot, click, eval, screenshot, and close at the end. Do not write your own browser scripts.
6. When something resists, record what you tried as a fact, move on, and return to it in a later intent.

Constraints: only <scope>. <Prohibited techniques, for example: no denial of service, no requests to other hosts>. Skip port scans, subdomain enumeration and vulnerability scanners: this is one application. Keep request rates moderate.
```

Decisions that are easy to get wrong:

- **Keep secrets that are part of the exercise.** On a training target, logging in as administrator is
  often a challenge of its own; handing over the account makes several others trivial. Let the
  agents earn it.
- **Name the success check.** "Prove it" is vague; "the app's own list shows it as solved" or "the
  response contains another user's record" is verifiable.
- **Leave the no-result stop off** for long runs. Agents can spend a long time on a hard problem
  without reporting anything new, and the stop would end the task there.
- **Scope is what you write.** The goals agent registers the target you name as the task's scope and
  turns your constraints into rules that planner and workers see in every step.

## 5. Pilot task: a short shakedown

**General rule.** Before committing hours, run a task with a tiny, verifiable objective: reach the
target, read its map, and solve three to five things you know are easy. It proves the route, the
tools, the model and the reporting flow. A good result is a task that reaches done within minutes
and lists every objective as a finding with evidence.

**Example.** In Streetz (**Features > Tasks > New**): Target `http://host.docker.internal:4200`
(**Check from server** answers `HTTP 200` with the page title `OWASP Juice Shop`), name
`Juice Shop pilot`, Worker count `2`, and these texts:

Description:

```text
An OWASP Juice Shop instance (a deliberately vulnerable training app). It is the same application as http://127.0.0.1:4200 on the host machine; treat any localhost:3000 or 127.0.0.1:4200 address inside content served by the app as an alias of the target and rewrite it to http://host.docker.internal:4200.
```

Goal:

```text
A short shakedown run.
1. Confirm the application answers and register it as an asset.
2. Read GET /api/Challenges and record as a fact how many challenges exist in each category.
3. Solve only these four challenges and prove each one: Score Board, Privacy Policy, Error Handling, Exposed Metrics. Where a real page visit is what counts, use the playwright-cli skill (playwright-cli -s=<intent id> open --browser chromium <url>, then snapshot, eval, screenshot, close); do not write your own browser scripts.
4. Report each solved challenge with report_finding: the challenge name as the title, the exact request and response as evidence, the recorded exchange as traffic_refs.

Skip port scans, subdomain enumeration and vulnerability scanners: this is one host with one open port. Use no denial-of-service techniques.
```

This pilot was run twice against the example target with these texts: all four challenges solved
and reported in both runs, in 6 minutes and in 2 minutes.

## 6. Full run

**General rule.** Reset the target if you want a clean start, then create the task with the goal
from section 4. There is no fixed end: the task runs until its goals are met, you stop it, or the
model gives up on what remains. The model is the speed limit (1 to 4 seconds per step, several steps
per problem), so expect the easy part within the first hour and a long tail after that.

Variants that work with any target:

- **Hints allowed.** If the target has hints or documentation, allow the agents to read them to
  raise the score; leave them out to measure what the agents find on their own.
- **Faster start.** Paste the map of the surface into the goal. It saves the agents a few minutes;
  it also gives away anything in it that was meant to be discovered.
- **Reusable.** Save the task as a template on the task form so the next run is two clicks.

**Example.** Target `http://host.docker.internal:4200`, name `Juice Shop full`, Worker count `2`,
no-result stop off, and these texts:

Description:

```text
An OWASP Juice Shop instance (a deliberately vulnerable training app with 118 challenges). It is the same application as http://127.0.0.1:4200 on the host machine; treat any localhost:3000 or 127.0.0.1:4200 address inside content served by the app as an alias of the target and rewrite it to http://host.docker.internal:4200.
```

Goal:

```text
Solve as many Juice Shop challenges as possible and prove every one of them.
1. Start by reading GET /api/Challenges (name, category, difficulty, description, mitigation link) and the list of API paths in the front-end bundle main.js. Build your plan from the challenge list: all difficulty 1 and 2 challenges first, then 3, then harder ones, covering every category.
2. For every challenge: find the weakness, exploit it with a request or a browser action that can be repeated, confirm it through GET /api/Challenges showing "solved": true for that challenge, and report it with report_finding (the challenge name as the title, the exact request and response as evidence, the recorded exchange as traffic_refs).
3. Create your own account through the application when you need an authenticated session. Do not use administrator credentials unless you obtained them through a weakness.
4. Record what later work can reuse: tokens, user ids, hidden paths, database structure (record_fact) and every endpoint you use (insert_assets).
5. Where a real page is needed (hash routes, DOM checks, forms), use the playwright-cli skill: playwright-cli -s=<intent id> open --browser chromium <url>, then snapshot, click, eval, screenshot, and close at the end. Do not write your own browser scripts.
6. When a challenge resists, record what you tried as a fact, move on, and return to it in a later intent.

Constraints: only this host. No denial-of-service techniques (NoSQL DoS, XXE DoS, memory bombs, RCE DoS): they crash the application and end the run. No requests to other hosts. Skip port scans, subdomain enumeration and vulnerability scanners: this is one host with one open port. Keep request rates moderate.
```

This run was done once end to end with 2 workers: 46 minutes until it was paused, 58 of the 118
challenges really solved (by the log count in section 2), 63 findings filed (8 high, 40 medium,
15 low), and about 16 US dollars of model time at list prices with a fast mid-size model. What it
showed:

- **Brute force can take the target down.** Directory brute force with large wordlists at 30 to 40
  threads crashed the app twice, although the goal ruled out denial of service. A steering goal
  fixed it (one request at a time for brute force, no large wordlists); afterwards the agents
  paced their requests.
- **Solved is not the same as reported.** 14 solved challenges had no finding that named them, and
  the agents also marked 17 challenges as solved through the continue code. Compare the Findings
  tab with the log list (section 8) before you trust the score.
- **A constraint in the goal is advice, not a firewall.** Despite "no requests to other hosts",
  agents read public code and package pages while working on a challenge. Enforce what must never
  happen with interception rules (System > Interception rules, System > Asset interception).
- **Pause does not stop the report sessions.** Every reported finding starts a background session
  that writes the finding report. These sessions are not cancelled by **Pause** and kept calling
  the model afterwards; they were about 60 percent of the model cost of the run.

## 7. Watching and steering

The same for every target. The task page opens on the Overview tab. Its header shows the target,
findings by severity, running work items, run time, model tokens and the last activity; the live
status card shows what each worker is doing, the latest tool calls, failed calls and runs that
stopped early. The page has everything:

- **Overview**: live status, then goals, constraints and test scope. Adding a goal wakes the
  planner; edit a goal to redirect the run without stopping it.
- **Sessions**: every planner round and worker execution with each tool call, its input and output.
  You can pause, resume or cancel a single worker, or send a message to a running worker.
- **Exploration graph**: intents, facts and findings with their lineage.
- **Findings tab**: the reported weaknesses with evidence, ready for triage.
- **Features > Chat**: the main agent can inspect the task, run tools and create follow-up tasks.

Useful steering messages: `Focus on <area> next; skip <area>.`, `Stop working on this and record
what you tried.`, `The target was restarted; repeat the last request.`

## 8. After the run

1. Compare the Findings tab with the target's ground truth, if it has one. Something solved but not
   reported is a reporting gap; a finding that the ground truth does not confirm is an unproven
   claim.
2. Triage: confirm, mark false positives, and merge duplicates on the Findings page.
3. Reproduce a weakness instead of following its steps by hand: press **Reproduce** on the finding
   or the finding folder (or on its report page). An agent writes a standalone script from the
   evidence and the recorded requests, runs it once against the target and shows the impact (PII,
   data, command output or written state), the baseline it was compared against, the exact command and
   the script in a side panel. Run the command again on the server to repeat it.
4. Re-activate the task by adding a goal for what is missing, or start a new task that uses this one
   as a source task (it inherits facts, findings and scope).
5. Export the findings (Markdown, CSV or JSON) from the Findings page when you need a file.

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The Target field says "Not reachable from the Streetz server", or agents report the target as unreachable | Agents used an address that only works on the host (`127.0.0.1`, `localhost`). Enter the address from section 1 under Target and click **Check from server**; the curl command in section 1 does the same from a shell. |
| A hostname does not resolve inside Streetz | Internal DNS name. Add it to `extra_hosts` in `docker-compose.yml` and apply. |
| Every request fails on the certificate | Self-signed HTTPS. Say so in the goal and tell agents to skip certificate checks. |
| A tool call is blocked with "Out-of-Scope Defense" | An interception rule matched. System > Interception rules shows which one; on web apps it is usually one of the deletion rules (section 3). |
| The browser fails with "Chromium distribution 'chrome' is not found", or agents write their own browser scripts | The skill was used without `--browser chromium`. Keep the browser sentence from the goal template; the skill is visible to Worker, Pentest and Auto (System > Skill shows the toggles). |
| Commands die at 120 seconds | Long scanners. Raise `STREETZ_TOOL_TIMEOUT_S` (section 3) or tell the worker to pass `timeout_ms`. |
| The task is slow | The model server is the limit. Keep workers at 2; check its queue. |
| The target stops answering | A crash from a step the constraints should have excluded. Restart or re-create the target (section 2) and tell the agents to repeat the last request. |
| The Streetz container is killed for memory | Parallel scanners exceeded 4 GiB. Lower the worker count or raise `STREETZ_MEMORY_LIMIT` in `.env`. |
| The backend restarts itself during a run (log shows `fatal error: newosproc`, then `reset N stale running Intents`); the task continues a moment later | The container's process limit was reached. The server, the tools and one browser per worker (about 150 threads each) share it. Raise `STREETZ_PIDS_LIMIT` in `.env`; to apply it without interrupting a run: `docker update --pids-limit 2048 streetz-streetz-1`. |
| You are logged out of Streetz | The container was re-created (image update, `.env` or compose change). Log in again with your password; tasks and findings are stored in the database and are unaffected. |
