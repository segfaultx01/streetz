#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER_FIELD = re.compile(r"user|login|email|account|name", re.I)
PASS_FIELD = re.compile(r"pass|pwd|secret", re.I)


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
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    started = time.time()
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers.get("Set-Cookie", ""), response.read(), time.time() - started
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Set-Cookie", ""), error.read(), time.time() - started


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
    return method.upper(), url, headers, body.rstrip("\n")


def fill(text, content_type, username, password):
    if "{username}" in text or "{password}" in text:
        return text.replace("{username}", username).replace("{password}", password)
    if "json" in (content_type or "").lower():
        try:
            payload = json.loads(text)
        except ValueError:
            return text
        for key in payload:
            if isinstance(payload[key], str):
                if PASS_FIELD.search(key):
                    payload[key] = password
                elif USER_FIELD.search(key):
                    payload[key] = username
        return json.dumps(payload)
    pairs = [pair.split("=", 1) for pair in text.split("&") if "=" in pair]
    changed = []
    for key, value in pairs:
        name = urllib.parse.unquote_plus(key)
        if PASS_FIELD.search(name):
            value = urllib.parse.quote_plus(password)
        elif USER_FIELD.search(name):
            value = urllib.parse.quote_plus(username)
        changed.append("%s=%s" % (key, value))
    return "&".join(changed)


def load_list(value, path):
    if path:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return [line.rstrip("\r\n") for line in handle if line.strip()]
    return [item for item in (value or "").split(",") if item]


parser = argparse.ArgumentParser(description="Test credentials against a login request and report the ones that work.")
parser.add_argument("--request-file", required=True, help="raw login request (method, path, headers, blank line, body)")
parser.add_argument("--users", help="comma separated account names")
parser.add_argument("--users-file", help="file with account names, one per line")
parser.add_argument("--passwords", help="comma separated passwords")
parser.add_argument("--passwords-file", help="file with passwords, one per line")
parser.add_argument("--mode", choices=["pair", "grid"], default="pair", help="pair: users[i] with passwords[i]; grid: every user with every password")
parser.add_argument("--success", help="text that marks a successful login")
parser.add_argument("--failure", help="text that marks a failed login (default: the response to a random wrong password)")
parser.add_argument("--lockout", help="text that marks a locked account")
parser.add_argument("--max-attempts", type=int, default=None, help="stop after this many requests (default: every pair)")
parser.add_argument("--delay", type=float, default=0.5, help="seconds between attempts")
parser.add_argument("--stop-on-success", action="store_true", help="stop entirely after the first working credential")
parser.add_argument("--stop-on-lockout", action="store_true", help="skip the remaining passwords of an account after a lockout signal")
parser.add_argument("--verify", action="store_true", help="enforce TLS certificate checks")
parser.add_argument("--timeout", type=float, default=10)
parser.add_argument("--json", action="store_true", help="print the report as JSON")
args = parser.parse_args()

method, url, headers, body = read_request(args.request_file)
content_type = next((value for name, value in headers if name.lower() == "content-type"), "")
users = load_list(args.users, args.users_file)
passwords = load_list(args.passwords, args.passwords_file)
if not users or not passwords:
    print("login_check: give users (--users or --users-file) and passwords (--passwords or --passwords-file)")
    sys.exit(2)
attempts = list(zip(users, passwords)) if args.mode == "pair" else [(user, password) for user in users for password in passwords]
capped = args.max_attempts is not None and len(attempts) > args.max_attempts
if args.max_attempts is not None:
    attempts = attempts[:args.max_attempts]

noise = "q7X" + secrets.token_hex(4)
status, _, text, _ = send(method, url, fill(body, content_type, noise, noise).encode(), headers, args.timeout, args.verify)
baseline_status, baseline_length, baseline_lower = status, len(text), text.decode("utf-8", errors="replace").lower()
if args.failure and args.failure not in baseline_lower:
    print("login_check: the failure marker %r is absent from the baseline response; the request may not be a login" % args.failure)

report = {"target": url, "baseline": {"status": baseline_status, "length": baseline_length}, "capped": capped,
          "attempts": [], "found": [], "locked": [], "findings": []}
locked_users = set()
for index, (user, password) in enumerate(attempts):
    if user in locked_users:
        continue
    if index:
        time.sleep(args.delay)
    status, cookie, text, elapsed = send(method, url, fill(body, content_type, user, password).encode(), headers, args.timeout, args.verify)
    body_text = text.decode("utf-8", errors="replace")
    body_lower = body_text.lower()
    locked = status in (423, 429, 418) or (bool(args.lockout) and args.lockout in body_text) or ("lock" in body_lower and "lock" not in baseline_lower)
    if args.success:
        success = args.success in body_text
    elif args.failure:
        success = args.failure not in body_text and status < 400
    else:
        success = status < 400 and baseline_status >= 400
    different = not success and not locked and status == baseline_status and abs(len(text) - baseline_length) > max(40, baseline_length // 5)
    result = "lockout" if locked else "success" if success else "different" if different else "failure"
    entry = {"user": user, "password": password, "status": status, "length": len(text), "ms": int(elapsed * 1000), "result": result}
    if success and cookie:
        entry["set_cookie"] = cookie[:120]
    report["attempts"].append(entry)
    if result == "success":
        report["found"].append({"user": user, "password": password, "status": status})
        if args.stop_on_success:
            break
    elif result == "lockout":
        if user not in report["locked"]:
            report["locked"].append(user)
        if args.stop_on_lockout:
            locked_users.add(user)
    elif result == "different":
        report["findings"].append("user %s with password %s answers differently from the baseline (status %d, %d bytes against %d)" % (
            user, password, status, len(text), baseline_length))
for item in report["found"]:
    report["findings"].append("valid credentials: %s / %s (status %d)" % (item["user"], item["password"], item["status"]))
for user in report["locked"]:
    report["findings"].append("account %s signalled a lockout during the run" % user)
if capped:
    report["findings"].append("stopped at the limit of %d attempts; more pairs remain" % args.max_attempts)
if not report["findings"]:
    report["findings"].append("none of the %d credential pairs worked" % len(report["attempts"]))

if args.json:
    print(json.dumps(report, indent=2))
else:
    print("login check: %s (%d attempts%s)" % (url, len(report["attempts"]), ", capped at %d" % args.max_attempts if capped else ""))
    for entry in report["attempts"]:
        print("  %-20s %-24s %s %s" % (entry["user"], entry["password"], entry["status"], entry["result"]))
    print("findings:")
    for finding in report["findings"]:
        print("  - %s" % finding)
