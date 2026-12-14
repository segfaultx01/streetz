#!/usr/bin/env python3
import argparse
import json
import os
import sys

TYPES = {"V": "vulnerable", "R": "reflected", "A": "dom-static", "I": "informational"}
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def rank(value):
    return RANK.get((value or "").lower(), 5)


def read(paths):
    findings = []
    meta = {}
    seen = set()
    for path in paths:
        if not os.path.isfile(path):
            sys.exit("summarize_dalfox: input file not found: " + path)
        with open(path, encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    print("skipped %s:%d (not JSON)" % (path, number), file=sys.stderr)
                    continue
                if "meta" in item:
                    meta.update(item["meta"])
                    continue
                key = (item.get("type"), item.get("param"), item.get("payload"), item.get("data"))
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "kind": TYPES.get(item.get("type"), item.get("type") or "unknown"),
                    "severity": item.get("severity") or "",
                    "confidence": item.get("confidence") or "",
                    "param": item.get("param") or "",
                    "location": item.get("location") or "",
                    "method": item.get("method") or "",
                    "inject_type": item.get("inject_type") or "",
                    "payload": item.get("payload") or "",
                    "url": item.get("data") or "",
                    "cwe": item.get("cwe") or "",
                    "evidence": (item.get("evidence") or "").strip(),
                    "message": (item.get("message_str") or "").strip(),
                })
    findings.sort(key=lambda f: (rank(f["severity"]), f["param"], f["url"]))
    return meta, findings


def print_text(meta, findings):
    vulnerable = [f for f in findings if f["kind"] == "vulnerable"]
    reflected = [f for f in findings if f["kind"] == "reflected"]
    print("dalfox: %d vulnerable, %d reflected-only, %d other findings" % (
        len(vulnerable), len(reflected), len(findings) - len(vulnerable) - len(reflected)))
    if meta:
        print("  requests=%s targets=%s duration=%ss incomplete=%s" % (
            meta.get("total_requests"), len(meta.get("targets") or []),
            round((meta.get("scan_duration_ms") or 0) / 1000), meta.get("incomplete")))
    for finding in findings:
        if finding["kind"] == "reflected" and not args.include_reflected:
            continue
        print()
        print("[%s] %s %s param=%s (%s %s)" % (
            finding["severity"].upper() or "?", finding["kind"], finding["cwe"], finding["param"], finding["method"], finding["inject_type"] or finding["location"]))
        print("  payload: %s" % finding["payload"])
        print("  url: %s" % finding["url"])
        if finding["confidence"]:
            print("  confidence: %s" % finding["confidence"])
        if finding["evidence"]:
            print("  evidence: %s" % finding["evidence"][:400])
    if not findings:
        print("  no findings (dalfox exit code 1 means findings, 0 means none)")


parser = argparse.ArgumentParser(description="Summarise dalfox JSONL output (-f jsonl -o file).")
parser.add_argument("files", nargs="+", help="dalfox JSONL files")
parser.add_argument("--json", action="store_true", help="print findings as JSON")
parser.add_argument("--include-reflected", action="store_true", help="also list parameters that only reflect input")
parser.add_argument("--min-confidence", choices=["low", "high"], default="low", help="drop findings below this confidence")
args = parser.parse_args()

meta, findings = read(args.files)
if args.min_confidence == "high":
    findings = [f for f in findings if f["kind"] != "vulnerable" or (f["confidence"] or "").lower() == "high"]
if args.json:
    print(json.dumps({"meta": meta, "findings": findings}, indent=2))
else:
    print_text(meta, findings)
