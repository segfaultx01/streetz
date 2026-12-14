---
name: web-recon
description: Map a web target's attack surface with subfinder, naabu, nmap, httpx, whatweb, wafw00f, katana and ffuf. Use when a task needs subdomains, open ports, live hosts, technologies, WAFs, crawled endpoints, query parameters or hidden paths enumerated, and to register them as assets.
---

# Web Reconnaissance

Reconnaissance produces the target list that nuclei, sqlmap and xsstrike work from. A scoped pipeline script does the orchestration; the individual commands are listed for ad-hoc work.

## Passive start: Shodan

Before any active packet, pull what Shodan already knows (no contact with the target):

```text
shodan_domain domain=example.com          → subdomains and their IPs (insert_assets: subdomain, ip)
shodan_count query="domain:example.com"   → size and spread (facets: port, country, org)
shodan_search query="domain:example.com" limit=100 facets="port,org,os,http.title"
shodan_host ip=203.0.113.10 banners=true  → ports, products, versions, CVEs per service
shodan_dns hostnames=[...] ips=[...]      → resolve and reverse lookups
```

`vulns`, `product` and `version` in the answers select the nuclei templates (`-tags cve` or the single `-id`), and the port list narrows naabu. Results are cached for 15 minutes, so repeat calls are free.

## Before you run

1. Every host you touch must be inside the task's authorized scope (check `list_assets` and any [Operational constraints]). Active stages never run against anything else.
2. If `[OPSEC Guidelines]` are present in your system prompt, port sweeps, crawlers and directory brute-forcing are forbidden. Run only `--stage subdomain` (passive) plus single manual requests, and state this limitation in your result.
3. Check availability once with `streetz-tools`. A stage whose tools are missing is reported, not run.
4. Bash has no stdin and a default 120s limit. Pass `timeout_ms` (up to 600000) or `run_in_background: true` for long stages. Write every output with a relative path into the Intent directory, never `/tmp`, and never clean up with `rm -rf`.

## Pipeline (preferred)

```bash
python3 ${SKILL_DIR}/scripts/run_recon.py --url https://app.example.com/ --allow example.com --out recon
python3 ${SKILL_DIR}/scripts/run_recon.py --domain example.com --allow example.com --out recon
python3 ${SKILL_DIR}/scripts/run_recon.py --host 10.0.0.5 --allow 10.0.0.0/24 --stage port --stage web --out recon
python3 ${SKILL_DIR}/scripts/run_recon.py --url https://app.example.com/ --json --out recon
```

| Option | Meaning | Default |
|---|---|---|
| `--domain` / `--host` / `--url` | inputs; named hosts are always in scope | |
| `--allow` | domain suffix (`example.com`) or CIDR (`10.0.0.0/8`) that active stages may touch | named hosts only |
| `--stage` | `subdomain` `port` `web` `crawl` `content` (repeatable) | all |
| `--top-ports` / `--full-ports` | naabu top-N ports / all 65535 | 1000 |
| `--depth` | katana crawl depth | 3 |
| `--wordlist` | ffuf wordlist | `/usr/share/dirb/wordlists/common.txt`; bigger: `/opt/streetz/wordlists/raft-large-directories.txt`, `big.txt`, `api/api-seen-in-wild.txt` |
| `--threads` / `--rate` | concurrency / requests per second | 20 / 100 |
| `--maxtime` | per-command time limit in seconds | 240 |
| `--max-hosts` | active hosts cap; the rest is listed as deferred | 20 |
| `--proxy` | proxy handed to katana, the only pipeline tool that ignores `HTTP_PROXY` | `HTTPS_PROXY`/`HTTP_PROXY` from the environment; `--proxy ""` disables |

Stages and typical duration on one host: `subdomain` 30-60s (passive sources), `port` 5-30s, `web` 5-15s, `crawl` 10-60s, `content` 30-120s per live host.

What you can rely on:

- Active stages only touch hosts named with `--host`/`--url` and subdomains matching `--allow`. Unresolvable names are skipped; everything else is counted as out of scope and never scanned.
- Directory discovery requests every path in the wordlist.
- When the system prompt says traffic recording is on, every HTTP stage is recorded: httpx, ffuf, whatweb and wafw00f honor the preset proxy environment, and the pipeline passes the proxy to katana. nmap and naabu do not use HTTP; re-send a proving request with `curl` when you need a traffic reference.
- Each command is capped at `--maxtime`. Partial output is kept and marked in the summary; per-command logs are in `<out>/logs/`.
- For large scopes run it in the background and read `<out>/` files or re-run single stages with `--stage`.

## Individual commands

```bash
subfinder -d example.com -silent -all -o subs.txt
IP=$(getent hosts app.example.com | awk '{print $1; exit}')
naabu -host "$IP" -top-ports 1000 -Pn -rate 200 -silent -json -o ports.jsonl
nmap -sV -sC -p 80,443,8080 "$IP" -oX nmap.xml
httpx -list urls.txt -json -s -sc -cl -td -title -server -timeout 8 -rl 100 -o live.jsonl
whatweb -i live_urls.txt --colour=never -q --log-brief=whatweb.txt
wafw00f -i live_urls.txt -f json -o waf.json
katana -list live_urls.txt -d 3 -jc -jsonl -silent -or -c 10 -rl 100 -timeout 8 -o crawl.jsonl
ffuf -u https://host/FUZZ -w /usr/share/dirb/wordlists/common.txt -mc 200,204,301,302,401,403 -ac -noninteractive -s -t 30 -timeout 8 -maxtime 240 -o ffuf.json -of json
gobuster dir -u https://host -w /usr/share/dirb/wordlists/common.txt -q -t 30 -o gobuster.txt
```

- `subfinder` is passive and returns unverified names, often junk. Only names that resolve exist; the pipeline drops the rest.
- `naabu` needs an IP literal; a hostname fails with "no valid ipv4 or ipv6 targets". `-Pn` skips host discovery, `-p -` scans all ports.
- `httpx` prints its banner to stdout; the `-o` file is clean JSON lines. Probe both `http://` and `https://` for non-standard ports.
- `whatweb --log-brief` gives `url [status] Plugin[value], ...`; `wafw00f -f json` gives a JSON array with `detected`, `firewall`, `manufacturer`.
- `katana -or` omits raw requests, `-fx` adds forms, `-xhr` adds XHR calls. katana ignores `HTTP_PROXY`: add `-proxy <recording proxy from your system prompt>` when its requests should be recorded.
- `ffuf -ac` removes soft-404 noise. Never fuzz without `-maxtime`.

## Summarize any outputs

```bash
python3 ${SKILL_DIR}/scripts/summarize_recon.py --subdomains subs.txt --ports ports.jsonl --nmap nmap.xml --httpx live.jsonl --whatweb whatweb.txt --waf waf.json --katana crawl.jsonl --ffuf ffuf.json --gobuster gobuster.txt
python3 ${SKILL_DIR}/scripts/summarize_recon.py --httpx live.jsonl --urls-out live_urls.txt --json
```

Every input is optional. `--urls-out` writes the live URL list that nuclei and dalfox take as input.

## Write back

- `insert_assets`: `subdomain` (domain), `ip` (ip, open_ports, bound_domains), `service` for live HTTP (url, status_code, page_title, technologies) and for other open ports (service_name, port, ip), `endpoint` for crawled URLs and discovered paths (url, method, params with location and name). Batch by type. Never register hosts outside scope.
- `record_fact` (one Fact, confidence `observed`): technologies, WAF presence, interesting files (`/.git/HEAD`, `.env`, backups, admin panels, `robots.txt` entries), with the command and the proving output lines as evidence.
- Exposed source control, backups and default-credential hints from `nmap` scripts are leads. Fetch the file once with `curl` to confirm it is really exposed before `report_finding`. A version or CPE match alone is never a finding.
- Negative results are facts too: ports closed, no WAF, nothing beyond `common.txt`.

## Rules

- On HTTP 429, CAPTCHA or WAF block pages, lower the rate (`--rate`, `-rl`, `-t`), wait and continue with the remaining stages. Identify the protection with `wafw00f` and record the product and what it blocks as a fact: the next skill picks its spellings around it. Stop only when [Operational constraints] require it.
- [Operational constraints] override everything: "passive only" means `--stage subdomain` plus the Shodan tools.
- Summarize; never paste raw logs into facts or findings.
