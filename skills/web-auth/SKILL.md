---
name: web-auth
description: Test authentication and session handling of a web application. Use when a login form or API login exists, a session cookie or JWT is issued, default or weak credentials are suspected, or a task asks for session, token or credential weaknesses. Logs in from a recorded request, analyses cookie attributes and session rotation, checks logout invalidation, decodes JWTs (weak secrets, alg none, tampering) and runs credential lists.
---

# Authentication and Sessions

Three scripts cover the lifecycle of a credential: getting one (`login_check`), inspecting what it produces (`session_probe`, `jwt_inspect`), and using it elsewhere (`web-access`, `web-ssrf`). They use only the Python standard library and run from the Intent directory.

## Before you run

1. Target hosts must be inside the task scope.
2. Request files are raw HTTP: request line, headers, a blank line, the body. Copy the login request from the traffic capture (`traffic_get <id>`) or from the API description.
3. `{username}` and `{password}` mark the credential fields. Without them the scripts fill the fields whose names look like `user`, `login`, `email`, `account`, `name` and `pass`, `pwd`, `secret` (form and JSON bodies).
4. TLS certificates are not verified by default (lab and self-signed targets); add `--verify` to enforce them.

## 1. Credentials: `login_check.py`

```bash
python3 ${SKILL_DIR}/scripts/login_check.py --request-file login.txt --users admin,user,support --passwords admin,password,admin
python3 ${SKILL_DIR}/scripts/login_check.py --request-file login.txt --users-file users.txt --passwords-file /opt/streetz/wordlists/passwords/10k-most-common.txt --mode grid --delay 0.1
python3 ${SKILL_DIR}/scripts/login_check.py --request-file apilogin.txt --users admin --passwords "admin,Admin123,changeme" --success token --stop-on-success
```

`login.txt`:

```
POST /login HTTP/1.1
Host: host.example.com
Content-Type: application/x-www-form-urlencoded

username={username}&password={password}
```

| Option | Meaning |
|---|---|
| `--users`, `--users-file`, `--passwords`, `--passwords-file` | the lists to test; sources: reused passwords from `record_intelligence`, product defaults (`admin/admin`, `tomcat/tomcat`, `guest/guest`), breach passwords from the OSINT phase, the wordlists under `/opt/streetz/wordlists` |
| `--mode pair` / `grid` | users[i] with passwords[i], or every user with every password |
| `--success` / `--failure` | text that marks a success or a failure in the body; without them a status below 400 after a failing baseline counts as success |
| `--lockout` | text that marks a locked account; 423, 429 and the word "lock" are reported as lockout signals too. Add `--stop-on-lockout` to skip the remaining passwords of an account after a signal |
| `--max-attempts N` | optional stop after N requests (default: every pair) |
| `--delay` | seconds between attempts (default 0.5; 0 on lab targets) |

Word lists: default credentials come from the product fingerprint (`whatweb`, `nuclei default-login` templates, `/opt/streetz/wordlists/passwords/default-passwords.txt` and `tomcat-betterdefaultpasslist.txt`); common passwords are in `/opt/streetz/wordlists/passwords` (`500-worst-passwords.txt`, `darkweb2017_top-1000.txt`, `10k-most-common.txt`, `100k-most-used-passwords-NCSC.txt`), usernames in `/opt/streetz/wordlists/usernames`. Every pair in the lists is tried; `--delay` sets the pace.

## 2. Session: `session_probe.py`

```bash
python3 ${SKILL_DIR}/scripts/session_probe.py --request-file login.txt --username support --password support --protected /account --logout /logout --logout-method POST
python3 ${SKILL_DIR}/scripts/session_probe.py --url "https://host.example.com/login" --data "username=support&password=support" --protected /account
```

| Option | Meaning |
|---|---|
| `--request-file` / `--url` with `--data` | the login request (authentication headers in the file are dropped) |
| `--page` | URL fetched first to collect pre-login cookies |
| `--protected` | URL that should need a session; enables the protection, rotation and logout checks |
| `--logout`, `--logout-method` | logout request sent with the session, then the protected page is requested again with the old cookie |
| `--success` | text that marks a successful login (default: status below 400) |

What it reports:

- Cookie attributes: missing `HttpOnly`, `Secure`, `SameSite`; identifier length and character class (digits only or under 16 characters is reported); lifetime (session cookie or expiry).
- Authentication requirement: the protected page with and without the session cookie; the same body for both is a finding.
- Rotation: the login is repeated with a self-chosen `session=<random>` cookie. If the server does not issue a new value and the self-chosen value opens the protected page, that is session fixation.
- Logout: if the old cookie still opens the protected page after logout, the session is not invalidated server-side.

Token-based logins (JSON API returning a token) show `no session cookie set on login`: continue with the token in `web-access` and `jwt_inspect`.

## 3. Tokens: `jwt_inspect.py`

```bash
python3 ${SKILL_DIR}/scripts/jwt_inspect.py --token "eyJ..." --url "https://host.example.com/api/me"
python3 ${SKILL_DIR}/scripts/jwt_inspect.py --token-file token.txt --secret secret --wordlist ${SKILL_DIR}/wordlists/jwt-secrets.txt
python3 ${SKILL_DIR}/scripts/jwt_inspect.py --token-file token.txt --wordlist /opt/streetz/wordlists/passwords/10k-most-common.txt
python3 ${SKILL_DIR}/scripts/jwt_inspect.py --request-file me.txt
```

`me.txt` carries the token in an `Authorization: Bearer` header, or a `{token}` placeholder anywhere in the request.

| Check | Offline | Online (`--url` or `--request-file`) |
|---|---|---|
| Header | `alg` symmetric (`HS*`), `none`, asymmetric; `jku`, `x5u`, `kid`, `x5c`, `jwk` key injection points | `alg none` with and without the signature, `alg None`, empty HS256 signature, original signature over a payload with elevated roles |
| Payload | identity and role claims, missing `exp`, lifetimes over a year | whether the tampered role is reflected |
| Secret | `--secret` or `--wordlist` HMAC check for HS256/384/512 | |

A variant counts as accepted when the server answers below 300 and differently from the anonymous request. The original token is the baseline; the anonymous request drops the `Authorization` header.

Symmetric secrets: try the application name, `secret`, `key`, `jwt_secret`, strings from the source and configuration files, then `${SKILL_DIR}/wordlists/jwt-secrets.txt` (common signing secrets) and the password lists under `/opt/streetz/wordlists/passwords`. A cracked secret lets you forge any identity: build tokens with the script's scheme (`base64url(header).base64url(payload).base64url(HMAC-SHA256)`) and use them in `web-access`.

## 4. Chain

1. `login_check` finds `support / support` → `session_probe` shows the cookie without `HttpOnly` and a session that survives logout → `jwt_inspect` on the API token shows `alg none` accepted → forge an admin token → `web-access` shows the admin endpoints accept it → `report_finding` for each distinct weakness with its own proof.
2. Record working credentials and cracked secrets with `record_intelligence` (type credential) so later intents reuse them.
3. Chain into other classes: the session token becomes the identity for `access_diff.py` (web-access), the login request becomes the starting point for `xsstrike` (reflected XSS in the error message), the user enumeration comes from the different response timing or body of `login_check` (a fact).

## Write back

- `report_finding`: `vulnclass` `Weak Credentials` (critical: a working login is access), `Insecure Session Management` (missing cookie attributes: low; session not invalidated on logout: medium; session fixation: high), `JWT Weakness` (`alg none` accepted or weak secret: critical, forgery gives any identity; missing expiry: low). `evidence` = the script lines, cookie header, the forged token and the response that accepted it; `traffic_refs` for the proving `curl` request; `intent_id`.
- `record_fact`: users that exist (different failure text or timing), lockout policy, token lifetime and claims.
- `record_intelligence`: credentials, secrets, cookies, tokens.

## Rules

- A lockout is information: record the policy as a fact, then wait it out, spread the attempts across accounts or lower the pace, and continue.
- Never put working credentials or tokens into finding titles that the UI renders as Markdown; keep them in `evidence` and `record_intelligence`.
