#!/usr/bin/env python3
import argparse
import json
import os
import shutil
import subprocess
import sys

MANIFEST = "/opt/streetz/lab-tools.json"
FALLBACK = [
    ("nmap", ["nmap", "--version"]),
    ("sqlmap", ["sqlmap", "--version"]),
    ("whatweb", ["whatweb", "--version"]),
    ("wafw00f", ["wafw00f", "--version"]),
    ("gobuster", ["gobuster", "version"]),
    ("dirb", ["dirb"]),
    ("dnsrecon", ["dnsrecon", "--version"]),
    ("nuclei", ["nuclei", "-version"]),
    ("httpx", ["httpx", "-version"]),
    ("subfinder", ["subfinder", "-version"]),
    ("katana", ["katana", "-version"]),
    ("naabu", ["naabu", "-version"]),
    ("ffuf", ["ffuf", "-V"]),
    ("dalfox", ["dalfox", "version"]),
    ("xsstrike", ["xsstrike", "--help"]),
]
BASE_TOOLS = ["python3", "node", "npm", "playwright-mcp", "playwright-cli", "curl", "wget", "dig", "whois", "nc", "telnet", "git", "jq", "unzip"]
TEMPLATES = "/root/nuclei-templates"
WORDLISTS = "/usr/share/dirb/wordlists"


def probe(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return "error: %s" % exc
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    return output.splitlines()[0] if output else ""


def manifest():
    try:
        with open(MANIFEST, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def inventory():
    entries = manifest()
    if entries is None:
        entries = [{"tool": name, "version": "", "source": ""} for name, _ in FALLBACK]
    rows = []
    for entry in entries:
        path = shutil.which(entry["tool"])
        version = entry.get("version") or ""
        if path and not version:
            version = next((probe(command) for name, command in FALLBACK if name == entry["tool"]), "")
        rows.append({"tool": entry["tool"], "installed": path is not None, "path": path, "version": version, "source": entry.get("source", "")})
    seen = {row["tool"] for row in rows}
    for name in BASE_TOOLS:
        if name in seen:
            continue
        rows.append({"tool": name, "installed": shutil.which(name) is not None, "path": shutil.which(name), "version": "", "source": "base image"})
    return rows


parser = argparse.ArgumentParser(description="List the security tooling available in this Streetz runtime.")
parser.add_argument("--json", action="store_true", help="print the inventory as JSON")
parser.add_argument("--missing", action="store_true", help="list only tools that are not installed")
args = parser.parse_args()

rows = inventory()
if args.missing:
    rows = [row for row in rows if not row["installed"]]
if args.json:
    print(json.dumps({"tools": rows, "nuclei_templates": os.path.isdir(TEMPLATES), "wordlists": os.path.isdir(WORDLISTS)}, indent=2))
else:
    for row in rows:
        status = row["path"] if row["installed"] else "missing"
        label = row["tool"] + ((" " + row["version"]) if row["version"] else "")
        print("%-28s %s" % (label, status))
    print("%-28s %s" % ("nuclei-templates", TEMPLATES if os.path.isdir(TEMPLATES) else "missing"))
    print("%-28s %s" % ("wordlists", WORDLISTS if os.path.isdir(WORDLISTS) else "missing"))
if args.missing and rows:
    sys.exit(1)
