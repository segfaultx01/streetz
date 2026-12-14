#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LOG_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} \S+ - [A-Z]+ - ")
PAYLOAD = re.compile(r"^\[?\+?\]?\s*Payload:\s*(.+)$", re.I)
CRAWL_PAGE = re.compile(r"Vulnerable webpage:\s*(\S+)", re.I)


def clean(line):
    line = ANSI.sub("", line.rstrip("\r\n"))
    return LOG_PREFIX.sub("", line)


def parse(paths):
    report = {"parameters": [], "reflections": 0, "payloads_generated": 0, "waf": "", "vulnerable_pages": [], "payloads": []}
    current = None
    for path in paths:
        if not os.path.isfile(path):
            sys.exit("summarize_xsstrike: input file not found: " + path)
        with open(path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = clean(raw).strip()
                if not line:
                    continue
                text = line.lstrip("[~!+?*] ").strip()
                if text.startswith("Testing parameter:"):
                    report["parameters"].append(text.split(":", 1)[1].strip())
                elif text.startswith("Reflections found:"):
                    report["reflections"] = int(re.sub(r"\D", "", text.split(":", 1)[1]) or 0)
                elif text.startswith("Payloads generated:"):
                    report["payloads_generated"] = int(re.sub(r"\D", "", text.split(":", 1)[1]) or 0)
                elif text.startswith("WAF") and ":" in text:
                    report["waf"] = text.split(":", 1)[1].strip()
                elif text.startswith("Progress:"):
                    continue
                else:
                    match = PAYLOAD.match(text)
                    if match:
                        current = {"payload": match.group(1).strip(), "efficiency": None, "confidence": None, "context": ""}
                        report["payloads"].append(current)
                        continue
                    page = CRAWL_PAGE.search(text)
                    if page:
                        report["vulnerable_pages"].append(page.group(1))
                        current = None
                        continue
                    if current is not None:
                        if text.startswith("Efficiency:"):
                            current["efficiency"] = int(re.sub(r"\D", "", text.split(":", 1)[1]) or 0)
                        elif text.startswith("Confidence:"):
                            current["confidence"] = int(re.sub(r"\D", "", text.split(":", 1)[1]) or 0)
                        elif text.startswith("Context:"):
                            current["context"] = text.split(":", 1)[1].strip()
    seen = set()
    report["payloads"] = [p for p in report["payloads"] if not (p["payload"] in seen or seen.add(p["payload"]))]
    report["payloads"].sort(key=lambda p: (-(p["efficiency"] or 0), -(p["confidence"] or 0), len(p["payload"])))
    report["parameters"] = sorted(set(report["parameters"]))
    report["vulnerable_pages"] = sorted(set(report["vulnerable_pages"]))
    return report


def print_text(report):
    print("xsstrike: %d successful payloads for %d parameter(s)" % (len(report["payloads"]), len(report["parameters"])))
    if report["waf"]:
        print("  WAF: %s" % report["waf"])
    if report["parameters"]:
        print("  parameters tested: %s" % (", ".join(report["parameters"])))
    if report["payloads_generated"]:
        print("  payloads generated: %d  reflections: %d" % (report["payloads_generated"], report["reflections"]))
    if report["vulnerable_pages"]:
        print("  vulnerable pages (crawl mode):")
        for page in report["vulnerable_pages"]:
            print("    %s" % page)
    for index, payload in enumerate(report["payloads"][: args.top], 1):
        notes = []
        if payload["efficiency"] is not None:
            notes.append("efficiency=%d" % payload["efficiency"])
        if payload["confidence"] is not None:
            notes.append("confidence=%d" % payload["confidence"])
        if payload["context"]:
            notes.append("context=%s" % payload["context"])
        print("  %d. %s%s" % (index, payload["payload"], ("  (%s)" % ", ".join(notes)) if notes else ""))
    if len(report["payloads"]) == 0:
        print("  no working payload was found; treat the parameter as not vulnerable to reflected XSS by this tool")


parser = argparse.ArgumentParser(description="Summarise XSStrike console or --log-file output.")
parser.add_argument("files", nargs="+", help="XSStrike console output or --log-file files")
parser.add_argument("--json", action="store_true", help="print the parsed report as JSON")
parser.add_argument("--top", type=int, default=10, help="number of payloads to print (default 10)")
args = parser.parse_args()

report = parse(args.files)
if args.json:
    print(json.dumps(report, indent=2))
else:
    print_text(report)
