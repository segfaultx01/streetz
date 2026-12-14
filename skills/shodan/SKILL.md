---
name: shodan
description: Use Shodan from Streetz for internet-facing reconnaissance. Use when a task names a domain, organisation, IP range or single host that is reachable from the internet, to get subdomains, open ports, banners, products and versions, known CVEs and HTTP titles before active scanning, and to size queries with facets. Covers the shodan_host, shodan_search, shodan_count, shodan_domain and shodan_dns tools and the query syntax.
---

# Shodan

Shodan is the passive starting point: ports, banners, versions and CVEs for hosts that were seen from the internet, without sending a packet to the target. The tools are native (no shell command, no API key in prompts); the key comes from Settings or `STREETZ_SHODAN_API_KEY`. Without a key the tools answer with an error that says so.

## Tools

| Tool | Answers | Notes |
|---|---|---|
| `shodan_host ip=<ip or hostname>` | top-level host summary plus `services[]`: port, transport, product, version, os, banner, http title/server/status, ssl issuer/subject, `cpe`, `vulns`, `tags` | `port=N` for one port, `banners=false` without banners, `banner_chars` up to 1000 (default 200). Cached 15 minutes |
| `shodan_search query=<q> limit=<1..100> facets=<list>` | `total`, the matching hosts with the service that matched, optional facets | one page of up to 100 hosts per call |
| `shodan_count query=<q>` | `total` and facets (default `port,country,org`) | sizes a query before searching |
| `shodan_domain domain=<d>` | `subdomains[]` with name and IP, `unique_ips`, `more_hosts` | hostnames ending with the domain, from up to 100 hosts per call; a search under the hood |
| `shodan_dns hostnames=[..] ips=[..]` | `resolve` (name → IP) and `reverse` (IP → names) | turns the subdomain list into IP targets |

Every answer carries `"cached": true` when it came from the 15-minute cache.

## Query syntax

| Filter | Example | Notes |
|---|---|---|
| `hostname:`, `domain:` | `hostname:app.example.com`, `domain:example.com` | `domain:` matches every subdomain |
| `ip:`, `cidr:` | `ip:203.0.113.10`, `cidr:203.0.113.0/24` | ranges come from `list_assets` |
| `port:` | `port:443` or `port:22,3389` | combine with `product:` |
| `country:`, `city:` | `country:LU`, `city:Luxembourg` | two-letter country codes |
| `org:`, `isp:`, `asn:`, `net:` | `org:"Acme Ltd"`, `asn:AS12345` | quote values with spaces |
| `os:`, `product:`, `version:`, `cpe:` | `product:apache version:2.4.49`, `cpe:/a:apache:http_server` | from `shodan_host` answers |
| `vuln:` | `vuln:CVE-2021-44228` | CVE ids as Shodan tags them |
| `http.title:`, `http.status:`, `http.component:` | `http.title:"Dashboard"`, `http.component:nginx` | web clues |
| `ssl.cert.subject.CN:`, `ssl:` | `ssl.cert.subject.CN:example.com`, `ssl:"Let's Encrypt"` | certificates name subdomains too |
| `after:`, `before:` | `after:2026-11-01` | scan freshness |
| keywords | `x-jenkins`, `X-Powered-By: PHP/5` | banners are searched as text |

Quote phrases: `org:"Acme Ltd"`. Narrow in steps with `shodan_count` until the total is a few hundred, then `shodan_search`.

## Workflow

1. **Scope**: the domain, organisation and ranges of the task (`list_assets`, `list_companies`, [Operational constraints]). Shodan queries are about the target only; the results are leads that need a scope check before any active stage.
2. **Enumerate**: `shodan_domain domain=<d>`; for organisations `shodan_search query='org:"Acme Ltd"'` and `shodan_count query="net:<cidr>"`.
3. **Size and split**: `shodan_count query="domain:<d>"` with facets `port,country,org,os` shows the spread; search per port or per organisation to stay under 100 hosts per call.
4. **Profile**: `shodan_host` for each interesting IP (top-level `ports`, `vulns`, services with `product` and `version`).
5. **Register**: `insert_assets` for everything in scope: `subdomain` (domain), `ip` (ip, open_ports, asn, isp, country), `service` (url built from ip and port, product, version, cpe, banner). Batch by type.
6. **Hand over**: versions feed the nuclei skill (`-tags cve`, `-id CVE-...`), hosts feed web-recon (`run_recon.py --host`), and the CVE list is a fact (`confidence: inferred`) until nuclei or a request confirms it.

## Reading answers

- `vulns` are Shodan's tags from version fingerprints, not proof. Confirm with the nuclei skill or the vendor advisory before `report_finding`.
- `services[].banner` is the raw banner truncated to `banner_chars`; `html` is the first bytes of the page. Both are evidence for technology facts.
- `http.title`, `http.server` and `ssl.subject` identify panels and products: add them to the search for sibling hosts (`http.title:"Grafana"`, `ssl.cert.subject.CN:*.example.com`).
- A host without `data` was not scanned recently: `last_update` tells how old the record is.

## Rate limits and credits

The client waits at least one second between calls and caches for 15 minutes. Measured on the API with a `basic` plan: `shodan_count`, `shodan_host` and `shodan_dns` never consume query credits; `shodan_search` consumes one credit when Shodan has to run the query fresh and none when the same query was run recently (Shodan caches results for a short time). The remaining credits are shown by the Shodan test button in Settings. On a 429 the tool asks to wait a minute; do that rather than repeating the call.

## Write back

- `record_fact`: technologies, versions and CVE tags per host (confidence `observed` for the banner, `inferred` for the CVE), exposed panels and titles.
- `insert_assets`: every in-scope host, port and service found.
- `report_finding` only for exposures you confirmed with a request (exposed panel, default login, vulnerable version proven by nuclei).

## Rules

- Shodan data can be months old: treat closed ports as facts to re-check with naabu, not as final.
- Query credits are limited by the plan (10,000 on `basic`): prefer `shodan_count` with facets over repeated searches, keep queries stable so repeat calls hit the cache, and narrow with facets before searching. `shodan_domain` is a search under the hood (`domain:<name>`), so it costs a credit when the name has not been queried recently.
