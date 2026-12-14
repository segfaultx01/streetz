#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urlsplit

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
WHATWEB = re.compile(r"^(\S+)\s+\[(\d{3})[^\]]*\]\s*(.*)$")
PLUGIN = re.compile(r"([^,\[\]]+)((?:\[[^\]]*\])*)")
GOBUSTER = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)\s+\[Size:\s*(\d+)\](?:\s+\[--> (\S+)\])?")


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return [ANSI.sub("", line.rstrip("\r\n")) for line in handle]


def read_jsonl(path):
    items = []
    for number, line in enumerate(read_lines(path), 1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            items.append(json.loads(line))
        except ValueError:
            print("skipped %s:%d (not JSON)" % (path, number), file=sys.stderr)
    return items


def load_subdomains(paths):
    names = set()
    for path in paths:
        for line in read_lines(path):
            line = line.strip()
            if line and not line.startswith("["):
                names.add(line.lower())
    return sorted(names)


def load_ports(paths):
    hosts = {}
    for path in paths:
        for item in read_jsonl(path):
            ip = item.get("ip")
            if not ip or not item.get("port"):
                continue
            hosts.setdefault(ip, {"ip": ip, "ports": []})["ports"].append({
                "port": int(item["port"]),
                "proto": item.get("protocol") or "tcp",
                "tls": bool(item.get("tls")),
            })
    for host in hosts.values():
        host["ports"].sort(key=lambda p: p["port"])
    return sorted(hosts.values(), key=lambda h: h["ip"])


def load_httpx(paths):
    live = []
    seen = set()
    for path in paths:
        for item in read_jsonl(path):
            if item.get("failed") or not item.get("url"):
                continue
            if item["url"] in seen:
                continue
            seen.add(item["url"])
            live.append({
                "url": item["url"],
                "status": item.get("status_code"),
                "title": item.get("title") or "",
                "webserver": item.get("webserver") or "",
                "tech": item.get("tech") or [],
                "content_type": item.get("content_type") or "",
                "length": item.get("content_length"),
                "host": item.get("host") or urlsplit(item["url"]).hostname or "",
                "ip": item.get("host_ip") or (item.get("a") or [""])[0],
            })
    return live


def load_whatweb(paths):
    sites = {}
    for path in paths:
        for line in read_lines(path):
            match = WHATWEB.match(line.strip())
            if not match:
                continue
            plugins = {}
            for name, values in PLUGIN.findall(match.group(3)):
                plugins[name.strip()] = [v.strip() for v in values.strip("[]").split(",") if v.strip()]
            sites[match.group(1).rstrip("/")] = {"url": match.group(1), "status": int(match.group(2)), "plugins": plugins}
    return sites


def load_waf(paths):
    results = []
    for path in paths:
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        for item in data if isinstance(data, list) else []:
            results.append({"url": item.get("url"), "detected": bool(item.get("detected")),
                            "firewall": item.get("firewall"), "manufacturer": item.get("manufacturer")})
    return results


def load_katana(paths):
    endpoints = {}
    for path in paths:
        for item in read_jsonl(path):
            request = item.get("request") or {}
            endpoint = request.get("endpoint")
            if not endpoint:
                continue
            parts = urlsplit(endpoint)
            method = request.get("method") or "GET"
            params = tuple(sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}))
            key = (method, parts.netloc, parts.path, params)
            if key not in endpoints:
                endpoints[key] = {"method": method, "url": endpoint, "host": parts.netloc, "path": parts.path, "params": list(params)}
    return sorted(endpoints.values(), key=lambda e: (e["host"], e["path"], e["method"]))


def load_ffuf(paths):
    hits = []
    for path in paths:
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception as exc:
            print("skipped %s (%s)" % (path, exc), file=sys.stderr)
            continue
        for item in data.get("results") or []:
            inputs = item.get("input") or {}
            hits.append({
                "input": inputs.get("FUZZ") or next(iter(inputs.values()), ""),
                "url": item.get("url") or "",
                "status": item.get("status"),
                "length": item.get("length"),
                "words": item.get("words"),
                "lines": item.get("lines"),
                "content_type": item.get("content_type") or "",
                "redirect": item.get("redirectlocation") or "",
            })
    return hits


def load_gobuster(paths):
    hits = []
    for path in paths:
        for line in read_lines(path):
            match = GOBUSTER.match(line.strip())
            if match:
                hits.append({"input": match.group(1).lstrip("/"), "url": "", "status": int(match.group(2)),
                             "length": int(match.group(3)), "redirect": match.group(4) or ""})
    return hits


def load_nmap(paths):
    hosts = []
    for path in paths:
        try:
            root = ET.parse(path).getroot()
        except Exception as exc:
            print("skipped %s (%s)" % (path, exc), file=sys.stderr)
            continue
        for element in root.iter("host"):
            address = element.find("address")
            host = {"ip": address.get("addr") if address is not None else "", "hostnames": [], "ports": []}
            for hostname in element.iter("hostname"):
                if hostname.get("name"):
                    host["hostnames"].append(hostname.get("name"))
            for port in element.iter("port"):
                service = port.find("service")
                scripts = {script.get("id"): (script.get("output") or "").strip() for script in port.findall("script")}
                host["ports"].append({
                    "port": int(port.get("portid")),
                    "proto": port.get("protocol") or "tcp",
                    "state": (port.findtext("state") or "").strip() or (port.find("state").get("state") if port.find("state") is not None else ""),
                    "service": service.get("name") if service is not None else "",
                    "product": service.get("product") if service is not None else "",
                    "version": service.get("version") if service is not None else "",
                    "scripts": scripts,
                })
            for script in element.findall("hostscript/script"):
                host.setdefault("host_scripts", {})[script.get("id")] = (script.get("output") or "").strip()
            hosts.append(host)
    return hosts


def technologies(live, whatweb):
    found = {}
    for site in live:
        for tech in site["tech"]:
            found.setdefault(tech, set()).add(site["host"])
        plugins = whatweb.get(site["url"].rstrip("/"), {}).get("plugins", {})
        for name, values in plugins.items():
            if name in ("HTML5", "Country", "HTTPServer", "IP", "PasswordField", "Title") and not values:
                continue
            label = name + (("[%s]" % ",".join(values)) if values else "")
            found.setdefault(label, set()).add(site["host"])
    return sorted(found.items())


def print_text(data, max_lines=200):
    print("recon summary")
    print("  subdomains (passive, unverified): %d" % len(data["subdomains"]))
    print("  hosts with open ports: %d  (%d ports)" % (len(data["ports"]), sum(len(h["ports"]) for h in data["ports"])))
    print("  live web endpoints: %d" % len(data["live"]))
    print("  crawled endpoints: %d  (%d with query parameters)" % (
        len(data["endpoints"]), sum(1 for e in data["endpoints"] if e["params"])))
    print("  content-discovery hits: %d" % len(data["content"]))
    tech = technologies(data["live"], data["whatweb"])
    if tech:
        print()
        print("Technologies:")
        for label, hosts in tech:
            print("  %s  (%s)" % (label, ", ".join(sorted(hosts)[:5])))
    waf = [w for w in data["waf"] if w["detected"]]
    if data["waf"]:
        print()
        print("WAF:")
        if waf:
            for item in waf:
                print("  %s -> %s (%s)" % (item["url"], item["firewall"], item["manufacturer"]))
        else:
            print("  none detected on %d host(s)" % len(data["waf"]))
    if data["ports"] or data["nmap"]:
        print()
        print("Hosts and ports:")
        nmap_ports = {(h["ip"], p["port"]): p for h in data["nmap"] for p in h["ports"]}
        for host in data["ports"] or [{"ip": h["ip"], "ports": []} for h in data["nmap"]]:
            hostnames = next((h["hostnames"] for h in data["nmap"] if h["ip"] == host["ip"]), [])
            print("  %s%s" % (host["ip"], ("  (" + ", ".join(hostnames) + ")") if hostnames else ""))
            known = set()
            for port in host["ports"]:
                detail = nmap_ports.get((host["ip"], port["port"]), {})
                known.add(port["port"])
                line = "    %d/%s %s %s%s%s" % (
                    port["port"], port["proto"], "tls" if port["tls"] else "", detail.get("service", ""),
                    (" " + detail["product"]) if detail.get("product") else "",
                    (" " + detail["version"]) if detail.get("version") else "")
                print(line.rstrip())
                for name, output in (detail.get("scripts") or {}).items():
                    if name in ("http-server-header", "http-title"):
                        continue
                    print("      %s: %s" % (name, output.replace("\n", " | ")[:300]))
            for (ip, number), detail in nmap_ports.items():
                if ip == host["ip"] and number not in known:
                    print("    %d/%s %s %s%s" % (number, detail["proto"], detail["state"], detail["service"],
                                                 (" " + detail["product"]) if detail["product"] else ""))
            for name, output in (next((h.get("host_scripts") for h in data["nmap"] if h["ip"] == host["ip"]), {}) or {}).items():
                print("      %s: %s" % (name, output.replace("\n", " | ")[:300]))
    if data["live"]:
        print()
        print("Live web endpoints:")
        for site in data["live"]:
            print("  %s  %s  %s%s%s" % (
                site["status"], site["url"], json.dumps(site["title"]) if site["title"] else "",
                ("  [" + site["webserver"] + "]") if site["webserver"] else "",
                ("  " + ", ".join(site["tech"])) if site["tech"] else ""))
    if data["endpoints"]:
        print()
        print("Crawled endpoints (method host path [query parameters]):")
        for endpoint in data["endpoints"][:max_lines]:
            print("  %s %s%s%s" % (endpoint["method"], endpoint["host"], endpoint["path"],
                                   ("  [%s]" % ", ".join(endpoint["params"])) if endpoint["params"] else ""))
        if len(data["endpoints"]) > max_lines:
            print("  ... %d more (use --max-lines or --json)" % (len(data["endpoints"]) - max_lines))
    if data["content"]:
        print()
        print("Content-discovery hits:")
        for hit in data["content"][:max_lines]:
            print("  %s  %s  %s bytes%s%s" % (
                hit["status"], hit["url"] or "/" + hit["input"], hit.get("length", "?"),
                ("  -> " + hit["redirect"]) if hit.get("redirect") else "",
                ("  [" + hit["content_type"] + "]") if hit.get("content_type") else ""))


def collect(args):
    return {
        "subdomains": load_subdomains(args.subdomains),
        "ports": load_ports(args.ports),
        "nmap": load_nmap(args.nmap),
        "live": load_httpx(args.httpx),
        "whatweb": load_whatweb(args.whatweb),
        "waf": load_waf(args.waf),
        "endpoints": load_katana(args.katana),
        "content": load_ffuf(args.ffuf) + load_gobuster(args.gobuster),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Merge recon tool outputs into one summary (subfinder, naabu, nmap, httpx, whatweb, wafw00f, katana, ffuf, gobuster).")
    parser.add_argument("--subdomains", nargs="*", default=[], help="subfinder -o text files")
    parser.add_argument("--ports", nargs="*", default=[], help="naabu -json files")
    parser.add_argument("--nmap", nargs="*", default=[], help="nmap -oX XML files")
    parser.add_argument("--httpx", nargs="*", default=[], help="httpx -json -o files")
    parser.add_argument("--whatweb", nargs="*", default=[], help="whatweb --log-brief files")
    parser.add_argument("--waf", nargs="*", default=[], help="wafw00f -f json -o files")
    parser.add_argument("--katana", nargs="*", default=[], help="katana -jsonl -o files")
    parser.add_argument("--ffuf", nargs="*", default=[], help="ffuf -of json -o files")
    parser.add_argument("--gobuster", nargs="*", default=[], help="gobuster -o files")
    parser.add_argument("--json", action="store_true", help="print everything as JSON")
    parser.add_argument("--urls-out", help="write the live URL list to this file (input for later stages)")
    parser.add_argument("--max-lines", type=int, default=200, help="maximum endpoints and hits to print (default 200)")
    cli = parser.parse_args()
    missing = [path for group in vars(cli).values() if isinstance(group, list) for path in group if not os.path.isfile(path)]
    if missing:
        sys.exit("summarize_recon: input file not found: " + ", ".join(missing))
    report = collect(cli)
    if cli.urls_out:
        with open(cli.urls_out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("".join(site["url"] + "\n" for site in report["live"]))
    if cli.json:
        print(json.dumps(report, indent=2))
    else:
        print_text(report, cli.max_lines)
