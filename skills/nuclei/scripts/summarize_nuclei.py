#!/usr/bin/env python3
import argparse
import json
import os
import sys

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def severity_rank(value):
    value = (value or "unknown").lower()
    return SEVERITY_ORDER.index(value) if value in SEVERITY_ORDER else len(SEVERITY_ORDER) - 1


def read_results(paths):
    results = []
    for path in paths:
        if not os.path.isfile(path):
            sys.exit("summarize_nuclei: input file not found: " + path)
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
                if isinstance(item, dict) and item.get("template-id") and item.get("matched-at"):
                    results.append(normalize(item))
    return results


def normalize(item):
    info = item.get("info") or {}
    classification = info.get("classification") or {}
    return {
        "severity": (info.get("severity") or "unknown").lower(),
        "template": item.get("template-id") or "",
        "name": info.get("name") or item.get("template-id") or "",
        "matched_at": item.get("matched-at") or "",
        "host": item.get("host") or "",
        "matched": item.get("matched") or [],
        "extracted": item.get("extracted-results") or [],
        "matcher": item.get("matcher-name") or "",
        "cves": classification.get("cve-id") or [],
        "cvss": classification.get("cvss-score"),
        "tags": info.get("tags") or [],
        "description": (info.get("description") or "").strip(),
        "reference": info.get("reference") or [],
        "curl": item.get("curl-command") or "",
    }


def dedupe(results):
    seen = {}
    for result in results:
        key = (result["template"], result["matched_at"], result["matcher"])
        current = seen.get(key)
        if current is None:
            seen[key] = result
        else:
            for value in result["extracted"]:
                if value not in current["extracted"]:
                    current["extracted"].append(value)
    return list(seen.values())


def print_text(results):
    counts = {level: 0 for level in SEVERITY_ORDER}
    for result in results:
        counts[result["severity"]] += 1
    print("nuclei: %d unique findings  critical=%d high=%d medium=%d low=%d info=%d" % (
        len(results), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"]))
    for result in results:
        line = "[%s] %s (%s)" % (result["severity"].upper(), result["name"], result["template"])
        details = []
        if result["cves"]:
            details.append("cve=" + ",".join(result["cves"]))
        if result["cvss"] is not None:
            details.append("cvss=%s" % result["cvss"])
        if result["matcher"]:
            details.append("matcher=" + result["matcher"])
        print()
        print(line)
        print("  at: %s" % result["matched_at"])
        if details:
            print("  %s" % "  ".join(details))
        if result["extracted"]:
            print("  extracted: %s" % ", ".join(str(value) for value in result["extracted"][:20]))
        if result["matched"]:
            print("  matched: %s" % ", ".join(str(value) for value in result["matched"][:5]))
        if args.show_curl and result["curl"]:
            print("  reproduce: %s" % result["curl"])
        if args.show_description and result["description"]:
            print("  %s" % result["description"].replace("\n", " ")[:600])


parser = argparse.ArgumentParser(description="Summarise nuclei JSONL output into a compact, deduplicated report.")
parser.add_argument("files", nargs="+", help="nuclei JSONL files (from -jsonl -o)")
parser.add_argument("--json", action="store_true", help="print findings as JSON")
parser.add_argument("--min-severity", default="info", choices=SEVERITY_ORDER, help="lowest severity to report")
parser.add_argument("--show-curl", action="store_true", help="include the reproduction curl command")
parser.add_argument("--show-description", action="store_true", help="include the template description")
args = parser.parse_args()

floor = severity_rank(args.min_severity)
findings = sorted(
    (result for result in dedupe(read_results(args.files)) if severity_rank(result["severity"]) <= floor),
    key=lambda result: (severity_rank(result["severity"]), result["matched_at"], result["template"]),
)

if args.json:
    print(json.dumps(findings, indent=2))
else:
    print_text(findings)
