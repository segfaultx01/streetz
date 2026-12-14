# Outbound HTTP Request Identification (User-Agent Policy)

This document describes how HTTP requests that Streetz itself emits identify themselves on the wire,
which code paths were audited, and how to override the default behavior.

Streetz performs offensive security work; a default `User-Agent` such as `streetz/1.0` would hand every
target an immediate fingerprint. The clean edition therefore applies one uniform policy to all of
its own outbound HTTP traffic: **pick a random, current desktop browser User-Agent, carry no tool
name, and allow the operator to pin a fixed value.**

## Policy

- Go requests and the two bundled Python collection templates share the same pool of 20 complete
  browser User-Agent strings covering standard desktop formats of Chrome, Edge, Firefox, and Safari.
- One sample is chosen at random per logical request (Go) or per script run (Python). Selections may
  repeat, use no random version numbers, and do not depend on any AI service.
- Go selects once per logical request: redirects, proxy attempts, and the direct-connection retry
  after a proxy failure all reuse the same value. WebFetch re-selects per tool call.
- Python scripts select once per run; the entry request, concurrent resource downloads, and retries
  reuse the same value.
- The pool keeps the browsers' normal User-Agent reduction markers (for example the `0.0.0`
  Chrome build number and frozen macOS platform versions). It adds no tool names, random device
  models, extension markers, or custom suffixes.
- "Common" here means standard mainstream-browser formats; the 20 samples are not a measured
  distribution of what target sites see. Browser family and version remain readable from the header.

Pool composition (verified 2026-11-11): Chrome 154-157 across Windows/macOS/Linux (12 samples),
Edge 156-157 across Windows/macOS (4), Firefox 159 across Windows/macOS/Linux (3), Safari 27.1 on
macOS (1).

Format and version references: [Chromium UA Reduction](https://www.chromium.org/updates/ua-reduction/),
[Chrome stable release notes](https://chromereleases.googleblog.com/search/label/Stable%20updates),
[Edge UA guidance](https://learn.microsoft.com/en-us/microsoft-edge/web-platform/user-agent-guidance),
[Edge release notes](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel),
[Firefox UA format](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/User-Agent/Firefox),
[Firefox 159 release notes](https://www.firefox.com/en-US/firefox/159.0/releasenotes/),
[Safari 27.1 release notes](https://developer.apple.com/documentation/safari-release-notes/safari-27_1-release-notes).

## Configuration

Set `STREETZ_HTTP_USER_AGENT` to pin a fixed value:

- The value is trimmed of surrounding whitespace and must be printable ASCII; control characters or
  non-ASCII bytes fall back to the random pool, preventing header injection.
- An empty, whitespace-only, or invalid value selects the random pool.
- Go uses the operating system's cryptographic random source; if it fails, the first valid pool
  entry is used.
- Standalone deployments: export the variable and restart the service.
- Docker deployments: set it in `.env` (already listed in `.env.example`) and recreate the
  container with `docker compose up -d streetz`.
- Python templates started directly inherit the same environment variable.

Precedence when multiple sources exist:

1. Explicit request headers set by the operator win, including explicitly empty values. This covers
   the Python templates' `--user-agent VALUE` flag (where `--user-agent ''` still means "omit the
   header"), custom HTTP tools, and the request Repeater.
2. `STREETZ_HTTP_USER_AGENT`, when set to a valid printable-ASCII value.
3. The random 20-sample pool.

## Audited Channels

Every Go HTTP path, Python/JavaScript script, install script, frontend sample, and the bundled
norma v0.4.3 WebFetch/WebSearch implementation were reviewed, including User-Agent case variants,
header construction, proxy forwarding, redirects, and post-failure direct retries.

| Channel | Result |
|---|---|
| Built-in WebFetch | The SDK now applies the unified policy on the first request and on retries. Worker, planner, main agent, and chat sessions all use it through the shared session entry point; the SDK's tool schema, permissions, static-asset limits, proxy support, CA verification, and HTML/RECON parsing are unchanged. |
| Asset HTTP completion | The old `streetz-enrich/1.0` identifier was removed; HTTP probes use the unified policy. |
| Egress connectivity probe | An additional `streetz-egress-probe/1.0` identifier was found and removed; it now uses the unified policy. |
| Static collection / same-origin spider templates | The old `spa-api-recon` identifiers were removed so urllib does not inject its own default; entry, downloads, redirects, and retries share one value. |
| HTTP custom tools | Previously filled by a Go default when unset; now they use the unified policy, and an explicit template header wins. |
| Request Repeater | Previously sent no Streetz-specific header; now it uses the unified policy. Operator-supplied headers (including empty ones) take precedence, preserving full control over replayed requests. |
| Recording proxy | When forwarding a request that lacks a `User-Agent`, Go used to add a default client identifier. The explicit-omit semantic is preserved (the internal suppression marker is not shown in recordings), and client-chosen random or fixed values pass through untouched. |
| GitHub self-update | Two `streetz-selfupdate` identifiers (version query, checksum and package download) were found and removed; these requests now use the same random-browser sample or a configured fixed value, and only ever target GitHub hosts over HTTPS. |
| Frontend mock data | A sample `Streetz-worker/1.0` string existed as example HTTP text only; it never issued requests and was deleted to avoid confusion. |

## Other Channels and Boundaries

| Channel | Result |
|---|---|
| SDK web search | norma's DDGS backend carries a fixed Firefox 128 browser header toward search services only; it is a dependency compatibility choice, is not governed by `STREETZ_HTTP_USER_AGENT`, and contains no Streetz name. Brave/Tavily and DeepSeek search paths carry no Streetz-specific header. |
| Browser automation / runtime harvesting | Uses the browser's own headers; runtime forwarding copies captured headers. No hardcoded Streetz User-Agent exists. |
| LLM requests and model listings | No Streetz-specific User-Agent. HTTP libraries, SDKs, and service protocols may add their own identifiers; target-traffic policy does not apply to control-plane traffic to your configured LLM endpoints. |
| MCP (HTTP / SSE) | No Streetz User-Agent; explicit custom headers are preserved. The initialization payload still reports `clientInfo.name = streetz` — that is the protocol-level self-identification toward MCP services the operator configured, and is left unchanged. |
| Webhooks / notifications | No Streetz User-Agent; user-defined headers and client defaults are preserved. |
| Install scripts | No Streetz User-Agent. The `curl` used to check an existing Docker installation keeps its native identity; external commands and operator-written scripts are not covered by this policy. |
| phpfinger | Not shipped in this repository; its `--user-agent` must be configured inside that tool separately. |

Note: the server response header `X-Streetz-Auth` is used by the frontend to detect an HTTP Basic
Auth challenge. It is part of the site's protocol toward its own visitors, not a header sent to
targets. This edition does not attempt to hide server-side page, API, TLS, or other fingerprinting
surfaces.

## Regression Tests

```sh
go test ./internal/httpidentity ./internal/webfetch ./enrich ./agent ./selfupdate ./traffic
go test ./server -run 'TestProbe|TestRepeater|TestRunHTTPTool|TestHTTPTool|TestTargetHTTPIdentity' -count=1
go test -race ./internal/httpidentity ./internal/webfetch ./enrich ./traffic
python3 -m unittest discover -s skills/api-recon/scripts -p 'test_*.py' -v
```

These cover: real wire headers; random selection; fixed-value and explicit-empty overrides; proxy
and post-failure direct retry; redirects; CA trust; static-asset limits; HTML/RECON parsing; agent
session registration; custom tool and Repeater overrides; self-update queries and downloads; and
proxy recording. The Python tests exercise default random, environment, CLI, explicit-empty, and
invalid header values, redirects, cookie retention, and artifact generation — all against local
HTTP servers, never real targets.

## Limits

User-Agent randomization does not change TLS fingerprints, cookies, or any other browser
characteristic, and does not guarantee that a client cannot be recognized. Third-party egress
proxies may rewrite request headers again. When a target responds abnormally (for example rate
limiting), agents are instructed to stop rather than to keep rotating User-Agents against the same
direction.
