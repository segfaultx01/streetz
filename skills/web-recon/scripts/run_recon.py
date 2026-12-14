#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import summarize_recon

STAGES = ["subdomain", "port", "web", "crawl", "content"]
DEFAULT_WORDLIST = "/usr/share/dirb/wordlists/common.txt"
STANDARD_PORTS = {80: "http", 443: "https"}
SLUG = re.compile(r"[^A-Za-z0-9]+")


def note(message):
    print(message, file=sys.stderr, flush=True)


def need(stage, tools):
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        sys.exit("run_recon: stage '%s' needs %s, which is not installed (see streetz-tools)" % (stage, ", ".join(missing)))


class Scope:
    def __init__(self, rules, exact):
        self.suffixes = []
        self.networks = []
        for rule in rules:
            try:
                self.networks.append(ipaddress.ip_network(rule, strict=False))
            except ValueError:
                self.suffixes.append(rule.lower().strip("."))
        self.exact = {host.lower() for host in exact}

    def allows(self, host):
        host = (host or "").lower().strip("[]")
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return host in self.exact or any(host == suffix or host.endswith("." + suffix) for suffix in self.suffixes)
        return any(address in network for network in self.networks) or host in self.exact


def run(stage, name, command, out_dir, limit):
    log_path = os.path.join(out_dir, "logs", name + ".log")
    note("  [%s] %s" % (stage, " ".join(command)))
    with open(log_path, "wb") as log:
        try:
            code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=limit).returncode
        except subprocess.TimeoutExpired:
            note("  [%s] %s hit the %ss limit; partial output kept" % (stage, name, limit))
            return False
    if code != 0:
        note("  [%s] %s exited with %d (see %s)" % (stage, name, code, os.path.relpath(log_path)))
    return code == 0


def resolve(host):
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            return info[4][0]
    except socket.gaierror:
        return None


def read_live(path):
    urls = []
    seen = set()
    for item in summarize_recon.read_jsonl(path):
        if item.get("failed") or not item.get("url") or item["url"] in seen:
            continue
        seen.add(item["url"])
        urls.append(item["url"])
    return urls


def subdomain_stage(domains, out_dir, limit):
    need("subdomain", ["subfinder"])
    names = []
    for domain in domains:
        target = os.path.join(out_dir, "subfinder-%s.txt" % SLUG.sub("_", domain))
        run("subdomain", "subfinder-" + domain, ["subfinder", "-d", domain, "-silent", "-all", "-o", target], out_dir, limit)
        names.extend(summarize_recon.load_subdomains([target]) if os.path.exists(target) else [])
    return sorted(set(names))


def port_stage(targets, out_dir, args):
    need("port", ["naabu"])
    files = []
    for host, ip in targets:
        if ip is None:
            note("  [port] %s did not resolve to an IPv4 address; passive results only" % host)
            continue
        command = ["naabu", "-host", ip, "-Pn", "-rate", str(args.rate), "-silent", "-json",
                   "-o", os.path.join(out_dir, "naabu-%s.jsonl" % ip)]
        command += ["-p", "-"] if args.full_ports else ["-top-ports", str(args.top_ports)]
        run("port", "naabu-" + host, command, out_dir, args.maxtime)
        files.append(os.path.join(out_dir, "naabu-%s.jsonl" % ip))
    return files


def url_candidates(targets, ports, urls):
    by_ip = {host["ip"]: [p["port"] for p in host["ports"]] for host in summarize_recon.load_ports(ports)}
    candidates = list(urls)
    for host, ip in targets:
        for port in by_ip.get(ip, []):
            scheme = "https" if port == 443 else "http"
            if port in STANDARD_PORTS:
                candidates.append("%s://%s" % (scheme, host))
            else:
                candidates.append("http://%s:%d" % (host, port))
                candidates.append("https://%s:%d" % (host, port))
    ordered = []
    for candidate in candidates:
        if candidate not in ordered:
            ordered.append(candidate)
    return ordered


def web_stage(urls, out_dir, args):
    need("web", ["httpx", "whatweb", "wafw00f"])
    list_path = os.path.join(out_dir, "urls.txt")
    with open(list_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(url + "\n" for url in urls))
    httpx_out = os.path.join(out_dir, "httpx.jsonl")
    run("web", "httpx", ["httpx", "-list", list_path, "-json", "-s", "-sc", "-cl", "-td", "-title", "-server",
                         "-timeout", "8", "-rl", str(args.rate), "-o", httpx_out], out_dir, args.maxtime)
    live = read_live(httpx_out) if os.path.exists(httpx_out) else []
    if not live:
        return [], [], []
    live_path = os.path.join(out_dir, "live_urls.txt")
    with open(live_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("".join(url + "\n" for url in live))
    run("web", "whatweb", ["whatweb", "-i", live_path, "--colour=never", "-q", "--log-brief=" + os.path.join(out_dir, "whatweb.txt")],
        out_dir, args.maxtime)
    run("web", "wafw00f", ["wafw00f", "-i", live_path, "-f", "json", "-o", os.path.join(out_dir, "waf.json")], out_dir, args.maxtime)
    return [httpx_out], [os.path.join(out_dir, "whatweb.txt")], [os.path.join(out_dir, "waf.json")]


def crawl_stage(live, out_dir, args):
    need("crawl", ["katana"])
    target = os.path.join(out_dir, "katana.jsonl")
    proxy = proxy_from_env() if args.proxy is None else args.proxy
    command = ["katana", "-list", os.path.join(out_dir, "live_urls.txt"), "-d", str(args.depth), "-jc",
               "-jsonl", "-silent", "-or", "-c", str(args.threads), "-rl", str(args.rate), "-timeout", "8", "-o", target]
    if proxy:
        command += ["-proxy", proxy]
    run("crawl", "katana", command, out_dir, args.maxtime)
    return [target]


def proxy_from_env():
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        if os.environ.get(name):
            return os.environ[name]
    return ""


def content_stage(live, out_dir, args):
    need("content", ["ffuf"])
    if not os.path.exists(args.wordlist):
        note("  [content] wordlist %s not found; stage skipped" % args.wordlist)
        return []
    wordlist = args.wordlist
    files = []
    for url in live[: args.max_hosts]:
        base = "%s://%s" % (urlsplit(url).scheme, urlsplit(url).netloc)
        target = os.path.join(out_dir, "ffuf-%s.json" % SLUG.sub("_", base).strip("_")[:60])
        run("content", "ffuf-" + urlsplit(url).netloc,
            ["ffuf", "-u", base + "/FUZZ", "-w", wordlist, "-mc", "200,204,301,302,401,403", "-ac", "-noninteractive", "-s",
             "-t", str(args.threads), "-timeout", "8", "-maxtime", str(args.maxtime), "-o", target, "-of", "json"], out_dir, args.maxtime + 30)
        if os.path.exists(target):
            files.append(target)
    return files


parser = argparse.ArgumentParser(
    description="Scoped web reconnaissance pipeline: subfinder -> naabu -> httpx/whatweb/wafw00f -> katana -> ffuf. "
                "Active stages only touch hosts that match --allow rules or were named explicitly.")
parser.add_argument("--domain", action="append", default=[], help="domain for passive subdomain enumeration (also added to the allow rules)")
parser.add_argument("--host", action="append", default=[], help="hostname or IP to scan (always in scope)")
parser.add_argument("--url", action="append", default=[], help="exact URL to include (its host is always in scope)")
parser.add_argument("--allow", action="append", default=[], help="domain suffix (example.com) or CIDR (10.0.0.0/8) that active stages may touch")
parser.add_argument("--stage", action="append", choices=STAGES, help="run only these stages (default: all that apply)")
parser.add_argument("--out", default="recon", help="output directory, relative to the current working directory (default recon)")
parser.add_argument("--top-ports", type=int, default=1000, help="naabu top-N ports (default 1000)")
parser.add_argument("--full-ports", action="store_true", help="scan all 65535 TCP ports with naabu")
parser.add_argument("--depth", type=int, default=3, help="katana crawl depth (default 3)")
parser.add_argument("--wordlist", default=DEFAULT_WORDLIST, help="ffuf wordlist (default /usr/share/dirb/wordlists/common.txt)")
parser.add_argument("--threads", type=int, default=20, help="threads / concurrent fetchers (default 20)")
parser.add_argument("--rate", type=int, default=100, help="requests per second cap (default 100)")
parser.add_argument("--maxtime", type=int, default=240, help="per-command time limit in seconds (default 240)")
parser.add_argument("--max-hosts", type=int, default=20, help="maximum in-scope hosts for active stages (default 20)")
parser.add_argument("--proxy", default=None, help="proxy for katana, which ignores HTTP_PROXY; default: HTTPS_PROXY/HTTP_PROXY from the environment, pass an empty string to disable")
parser.add_argument("--json", action="store_true", help="print the final report as JSON")
args = parser.parse_args()

stages = args.stage or STAGES
out_dir = args.out
os.makedirs(os.path.join(out_dir, "logs"), exist_ok=True)

urls = [url.rstrip("/") for url in args.url]
hosts = []
for value in args.host:
    for host in value.split(","):
        host = urlsplit(host if "://" in host else "//" + host).hostname
        if host and host not in hosts:
            hosts.append(host)
for url in urls:
    host = urlsplit(url).hostname
    if host and host not in hosts:
        hosts.append(host)

subdomains = []
if "subdomain" in stages and args.domain:
    note("[subdomain] passive enumeration for %s" % ", ".join(args.domain))
    subdomains = subdomain_stage(args.domain, out_dir, args.maxtime)

scope = Scope(args.allow + args.domain, hosts)
active = [host for host in hosts if scope.allows(host)]
outside = 0
for name in subdomains:
    if scope.allows(name) and name not in active:
        active.append(name)
    elif name not in active:
        outside += 1
resolved = [(host, resolve(host)) for host in active]
targets = [(host, ip) for host, ip in resolved if ip]
unresolved = [host for host, ip in resolved if not ip]
deferred = []
if len(targets) > args.max_hosts:
    deferred = [host for host, _ in targets[args.max_hosts:]]
    targets = targets[: args.max_hosts]
note("[scope] %d host(s) in scope for active stages%s%s%s" % (
    len(targets), ", %d deferred by --max-hosts" % len(deferred) if deferred else "",
    ", %d unresolved (skipped)" % len(unresolved) if unresolved else "",
    ", %d subdomain results outside scope (not scanned)" % outside if outside else ""))

ports = []
if "port" in stages and targets:
    note("[port] scanning %d host(s)" % len(targets))
    ports = port_stage(targets, out_dir, args)

httpx_files = whatweb_files = waf_files = katana_files = ffuf_files = []
live = []
if "web" in stages and targets:
    candidates = url_candidates(targets, ports, urls)
    note("[web] probing %d URL(s)" % len(candidates))
    httpx_files, whatweb_files, waf_files = web_stage(candidates, out_dir, args)
    live = read_live(httpx_files[0]) if httpx_files else []
    note("[web] %d live endpoint(s)" % len(live))
if "crawl" in stages and live:
    note("[crawl] crawling %d endpoint(s) to depth %d" % (len(live), args.depth))
    katana_files = crawl_stage(live, out_dir, args)
if "content" in stages and live:
    note("[content] directory discovery on %d endpoint(s)" % len(live))
    ffuf_files = content_stage(live, out_dir, args)

data = {
    "subdomains": subdomains,
    "ports": summarize_recon.load_ports(ports),
    "nmap": [],
    "live": summarize_recon.load_httpx(httpx_files),
    "whatweb": summarize_recon.load_whatweb(whatweb_files),
    "waf": summarize_recon.load_waf(waf_files),
    "endpoints": summarize_recon.load_katana(katana_files),
    "content": summarize_recon.load_ffuf(ffuf_files),
}
data["scope"] = {"active": [host for host, _ in targets], "deferred": deferred, "unresolved": unresolved, "rules": args.allow + args.domain}
if args.json:
    print(json.dumps(data, indent=2))
else:
    print("scope: active=%d deferred=%d unresolved=%d rules=%s" % (
        len(targets), len(deferred), len(unresolved), ", ".join(sorted(set(args.allow + args.domain))) or "named hosts only"))
    summarize_recon.print_text(data)
