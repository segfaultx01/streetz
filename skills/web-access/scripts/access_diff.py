#!/usr/bin/env python3
import argparse
import hashlib
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "token", "x-auth-token", "x-token", "session")
DEFAULT_FIELDS = ("id", "user_id", "userid", "owner", "owner_id", "username", "email", "role", "name", "account_id", "customer_id")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def context(verify):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send(method, url, body, headers, timeout, verify):
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context(verify)))
    request = urllib.request.Request(url, data=body if method != "GET" else None, headers=dict(headers), method=method)
    started = time.time()
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(), time.time() - started
    except urllib.error.HTTPError as error:
        return error.code, error.read(), time.time() - started


def read_request(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        raw = handle.read().replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    method, target = lines[0].split(" ")[:2]
    headers = []
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
    host = next((value for name, value in headers if name.lower() == "host"), "")
    scheme = "https" if target.startswith("https://") or host.endswith(":443") else "http"
    url = target if target.startswith("http") else "%s://%s%s" % (scheme, host, target)
    return method.upper(), url, headers, body.rstrip("\n").encode()


def parse_identity(text):
    parts = text.split(":", 2)
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("identity format is NAME:Header: value")
    return parts[0], parts[1], parts[2].lstrip()


def parse_identity_file(text):
    parts = text.split(":", 2)
    if len(parts) != 3:
        raise argparse.ArgumentTypeError("identity file format is NAME:Header:PATH")
    with open(parts[2], encoding="utf-8") as handle:
        return parts[0], parts[1], handle.read().strip()


def digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def extract(payload, fields):
    if isinstance(payload, dict):
        return {key: payload[key] for key in fields if key in payload}
    if isinstance(payload, list):
        keys = sorted(str(item[next(iter(item))]) for item in payload if isinstance(item, dict) and item)
        return {"count": len(payload), "keys": keys[:20]}
    return {}


def classify(status, fingerprint, owner):
    if owner is None:
        return "unauthenticated" if status < 300 else "denied" if status in (401, 403) else "error"
    if status >= 300:
        return "denied" if status in (401, 403) else "hidden" if status == 404 else "redirect" if status < 400 else "error"
    if owner["status"] >= 300:
        return "granted"
    return "same_as_owner" if fingerprint == owner["fingerprint"] else "different_data"


parser = argparse.ArgumentParser(description="Replay one request as several identities (and anonymously) and compare the responses: the same data for a "
                                             "lower-privileged identity is broken object or function level authorisation.")
parser.add_argument("--request-file", required=True, help="raw request; {id} in the path, headers or body is replaced with each --ids value")
parser.add_argument("--identity", action="append", default=[], type=parse_identity,
                    help='NAME:Header: value, for example user:Authorization: Bearer eyJ...; repeatable, the first identity is the owner baseline')
parser.add_argument("--identity-file", action="append", default=[], type=parse_identity_file,
                    help="NAME:Header:PATH with the header value in a file (tokens); repeatable")
parser.add_argument("--ids", help="comma separated values for the {id} placeholder")
parser.add_argument("--anonymous", action="store_true", help="also send the request without its authentication headers")
parser.add_argument("--fields", help="comma separated JSON fields to print (default: identifier and ownership fields)")
parser.add_argument("--delay", type=float, default=0.2, help="seconds between requests")
parser.add_argument("--verify", action="store_true", help="enforce TLS certificate checks")
parser.add_argument("--timeout", type=float, default=10)
parser.add_argument("--json", action="store_true", help="print the report as JSON")
args = parser.parse_args()

method, url, headers, body = read_request(args.request_file)
identities = args.identity + args.identity_file
if not identities and not args.anonymous:
    print("access_diff: give at least one --identity or --anonymous")
    raise SystemExit(2)
fields = tuple(field for field in (args.fields.split(",") if args.fields else DEFAULT_FIELDS) if field)
ids = [value for value in (args.ids or "").split(",") if value != ""] or [""]

report = {"target": url, "runs": [], "findings": []}
for value in ids:
    run = {"id": value, "results": []}
    url_v = url.replace("{id}", urllib.parse.quote(value))
    body_v = body.replace(b"{id}", value.encode())
    headers_v = [(name, item.replace("{id}", value)) for name, item in headers]
    probes = [("anonymous", [(name, item) for name, item in headers_v if name.lower() not in AUTH_HEADERS])] if args.anonymous else []
    for name, header_name, header_value in identities:
        kept = [(hname, item) for hname, item in headers_v if hname.lower() != header_name.lower()]
        probes.append((name, kept + [(header_name, header_value.replace("{id}", value))]))
    for index, (name, probe_headers) in enumerate(probes):
        if index:
            time.sleep(args.delay)
        status, text, elapsed = send(method, url_v, body_v, probe_headers, timeout=args.timeout, verify=args.verify)
        try:
            payload = json.loads(text) if text.strip() else None
        except ValueError:
            payload = None
        run["results"].append({"identity": name, "status": status, "length": len(text), "ms": int(elapsed * 1000),
                               "fingerprint": digest(payload) if payload is not None else None, "fields": extract(payload, fields)})
    owner = next((item for item in run["results"] if item["identity"] != "anonymous"), None)
    for item in run["results"]:
        item["verdict"] = classify(item["status"], item["fingerprint"], owner)
        where = "request %s" % ("id " + value if value else url_v)
        if item["identity"] == "anonymous":
            if item["status"] < 300:
                report["findings"].append("%s answers %d without credentials" % (where, item["status"]))
        elif owner and item is not owner and item["verdict"] == "same_as_owner":
            report["findings"].append("%s: identity %s receives the same data as %s (status %d)" % (where, item["identity"], owner["identity"], item["status"]))
    report["runs"].append(run)

if args.json:
    print(json.dumps(report, indent=2, default=str))
else:
    print("access diff: %s %s" % (method, url))
    for run in report["runs"]:
        print("id %s" % run["id"])
        for item in run["results"]:
            print("  %-12s %s %-15s %s" % (item["identity"], item["status"], item["verdict"], json.dumps(item["fields"], default=str)))
    print("findings:")
    for finding in report["findings"] or ["none"]:
        print("  - %s" % finding)
