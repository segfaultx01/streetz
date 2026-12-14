#!/usr/bin/env python3
import argparse
import http.cookies
import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

USER_FIELD = re.compile(r"user|login|email|account|name", re.I)
PASS_FIELD = re.compile(r"pass|pwd|secret", re.I)
AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "api-key", "token", "x-auth-token", "x-token")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def context(verify):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send(method, url, body=None, headers=(), timeout=10, verify=False):
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context(verify)))
    request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    started = time.time()
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, response.read(), time.time() - started
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read(), time.time() - started


def cookies_from(head):
    cookies = {}
    for header in head.get_all("Set-Cookie") or []:
        parsed = http.cookies.SimpleCookie()
        try:
            parsed.load(header)
        except http.cookies.CookieError:
            continue
        for name, item in parsed.items():
            cookies[name] = item.value
    return cookies


def cookie_attributes(header):
    parsed = http.cookies.SimpleCookie()
    try:
        parsed.load(header)
    except http.cookies.CookieError:
        return []
    report = []
    for name, item in parsed.items():
        flags = []
        if not item["httponly"]:
            flags.append("missing HttpOnly")
        if not item["secure"]:
            flags.append("missing Secure")
        if not item["samesite"]:
            flags.append("missing SameSite")
        lifetime = item["expires"] or ("max-age " + item["max-age"] if item["max-age"] else "session cookie, no expiry")
        report.append({"name": name, "length": len(item.value), "digits_only": item.value.isdigit(), "flags": flags,
                       "domain": item["domain"] or "host-only", "lifetime": lifetime})
    return report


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
    return method.upper(), url, [pair for pair in headers if pair[0].lower() not in AUTH_HEADERS], body.rstrip("\n").encode()


def substitute(body, content_type, username, password):
    if username is None and password is None:
        return body
    text = body.decode("utf-8", errors="replace")
    if "{username}" in text or "{password}" in text:
        return text.replace("{username}", username or "").replace("{password}", password or "").encode()
    if "json" in (content_type or "").lower():
        try:
            payload = json.loads(text)
        except ValueError:
            return body
        for key in payload:
            if isinstance(payload[key], str):
                if PASS_FIELD.search(key) and password is not None:
                    payload[key] = password
                elif USER_FIELD.search(key) and username is not None:
                    payload[key] = username
        return json.dumps(payload).encode()
    pairs = [pair.split("=", 1) for pair in text.split("&") if "=" in pair]
    changed = []
    for key, value in pairs:
        name = urllib.parse.unquote_plus(key)
        if PASS_FIELD.search(name) and password is not None:
            value = urllib.parse.quote_plus(password)
        elif USER_FIELD.search(name) and username is not None:
            value = urllib.parse.quote_plus(username)
        changed.append("%s=%s" % (key, value))
    return "&".join(changed).encode()


def absolute(url, reference):
    return reference if reference.startswith("http") else "/".join(url.split("/")[:3]) + reference


parser = argparse.ArgumentParser(description="Log in from a recorded request and analyse the session: cookie attributes, rotation on login "
                                             "(session fixation), authentication requirement of a protected page and logout invalidation.")
source = parser.add_mutually_exclusive_group(required=True)
source.add_argument("--request-file", help="raw login request (method, path, headers, blank line, body)")
source.add_argument("--url", help="login URL (GET, or POST with --data)")
parser.add_argument("--data", help="POST body for --url; may contain {username} and {password}")
parser.add_argument("--username", help="credential substituted into the user field or {username}")
parser.add_argument("--password", help="credential substituted into the password field or {password}")
parser.add_argument("--page", help="URL fetched before the login to collect pre-authentication cookies (default: origin of the login URL)")
parser.add_argument("--protected", help="URL that should require a session; enables the protection and logout checks")
parser.add_argument("--logout", help="logout URL; the protected page is requested again afterwards")
parser.add_argument("--logout-method", default="GET", choices=["GET", "POST"])
parser.add_argument("--success", help="text that marks a successful login (default: status below 400)")
parser.add_argument("--verify", action="store_true", help="enforce TLS certificate checks")
parser.add_argument("--timeout", type=float, default=10)
parser.add_argument("--json", action="store_true", help="print the report as JSON")
args = parser.parse_args()

if args.request_file:
    method, url, headers, body = read_request(args.request_file)
else:
    method = "POST" if args.data is not None else "GET"
    url = args.url
    headers = [("Content-Type", "application/x-www-form-urlencoded")] if args.data is not None else []
    body = (args.data or "").encode()
content_type = next((value for name, value in headers if name.lower() == "content-type"), "")
body = substitute(body, content_type, args.username, args.password)
page = args.page or "/".join(url.split("/")[:3]) + "/"

report = {"target": url, "findings": [], "cookies": [], "steps": []}
status, head, _, _ = send("GET", page, None, timeout=args.timeout, verify=args.verify)
pre = cookies_from(head)
report["steps"].append({"step": "pre-auth page", "status": status, "cookies": sorted(pre)})

started = time.time()
status, head, text, _ = send(method, url, body, headers, timeout=args.timeout, verify=args.verify)
login_ms = int((time.time() - started) * 1000)
post = cookies_from(head)
snippet = text[:300].decode("utf-8", errors="replace")
success = args.success in snippet if args.success else status < 400
location = head.get("Location", "")
report["steps"].append({"step": "login", "status": status, "ms": login_ms, "location": location, "success": success, "snippet": snippet})
if not success:
    report["findings"].append("login failed with status %s: check the credentials, CSRF token or content type" % status)
if success and not post:
    report["findings"].append("no session cookie set on login: the session may be carried in the body or a token")

for header in head.get_all("Set-Cookie") or []:
    for item in cookie_attributes(header):
        report["cookies"].append(item)
        if item["flags"]:
            report["findings"].append("cookie %s: %s" % (item["name"], ", ".join(item["flags"])))
        if item["length"] < 16 or item["digits_only"]:
            report["findings"].append("cookie %s: low-entropy identifier (length %d%s)" % (
                item["name"], item["length"], ", digits only" if item["digits_only"] else ""))

protected = args.protected or location
if protected and post and success:
    protected = absolute(url, protected)
    name = next(iter(post))
    cookie_header = "; ".join("%s=%s" % pair for pair in post.items())
    status_with, _, text_with, _ = send("GET", protected, None, [("Cookie", cookie_header)], timeout=args.timeout, verify=args.verify)
    status_without, _, text_without, _ = send("GET", protected, None, timeout=args.timeout, verify=args.verify)
    step = {"step": "protected page", "url": protected, "with_session": status_with, "without_session": status_without,
            "same_body": text_with == text_without}
    if status_with < 400 and status_without < 400 and text_with == text_without:
        report["findings"].append("protected page %s returns the same content without a session" % protected)
    elif status_with >= 300:
        report["findings"].append("protected page %s answers %s with the session cookie: the session may be stored elsewhere" % (
            protected, status_with))
    chosen = "fixprobe" + secrets.token_hex(8)
    _, head2, _, _ = send(method, url, body, headers + [("Cookie", "%s=%s" % (name, chosen))], timeout=args.timeout, verify=args.verify)
    rotated = name in cookies_from(head2)
    if rotated:
        step["rotation"] = "session id rotated on login"
    else:
        status_fix, _, text_fix, _ = send("GET", protected, None, [("Cookie", "%s=%s" % (name, chosen))],
                                          timeout=args.timeout, verify=args.verify)
        if status_fix < 300 and text_fix == text_with:
            step["rotation"] = "client-chosen value accepted"
            report["findings"].append("session fixation: a self-chosen %s cookie sent with the login opens %s afterwards" % (name, protected))
        else:
            step["rotation"] = "client-chosen value not accepted after login"
    report["steps"].append(step)
    if args.logout:
        logout_url = absolute(url, args.logout)
        status_out, _, _, _ = send(args.logout_method, logout_url, b"" if args.logout_method == "POST" else None,
                                   [("Cookie", cookie_header)], timeout=args.timeout, verify=args.verify)
        status_after, _, text_after, _ = send("GET", protected, None, [("Cookie", cookie_header)], timeout=args.timeout, verify=args.verify)
        report["steps"].append({"step": "logout", "status": status_out, "protected_after_logout": status_after})
        if status_after < 400 and text_after == text_with:
            report["findings"].append("session not invalidated on logout: the old cookie still opens %s" % protected)

if args.json:
    print(json.dumps(report, indent=2))
else:
    print("session probe: %s" % url)
    for step in report["steps"]:
        print("  %s: %s" % (step["step"], ", ".join("%s=%s" % pair for pair in step.items() if pair[0] not in ("step", "snippet"))))
    for item in report["cookies"]:
        print("  cookie %s: length %d%s, lifetime %s, attributes: %s" % (
            item["name"], item["length"], " (digits only)" if item["digits_only"] else "", item["lifetime"],
            ", ".join(item["flags"]) or "HttpOnly, Secure, SameSite set"))
    print("findings:")
    for finding in report["findings"] or ["none"]:
        print("  - %s" % finding)
