---
name: web-access
description: Test authorisation of API and page requests across identities. Use when several accounts or roles exist (admin and user, two users, API tokens), an endpoint takes an object id (order, invoice, document, message, profile), or an admin function is reachable by a normal user. Replays one request as several identities and anonymously and flags the same data for a lower-privileged identity (IDOR, BFLA, missing authentication).
---

# Access Control Testing

Authorisation bugs are found by comparison: the same request sent as different identities must return different data or a denial. `access_diff.py` replays a recorded request with identity headers you supply and reports where the answers match.

## Before you run

1. Target hosts must be inside the task scope, and the accounts you use are test accounts or ones you obtained during the engagement (`web-auth`, `record_intelligence`).
2. Collect at least two identities of different privilege and, when possible, two of the same privilege (admin, user A, user B). Tokens come from the login request (`session_probe`, `login_check`, the API login seen in the traffic capture).
3. TLS certificates are not verified by default; add `--verify` to enforce them.

## 1. Record the request

Take one request per function from the traffic capture (`traffic_get <id>`, `traffic_search`) or write it:

```
GET /api/orders/{id} HTTP/1.1
Host: host.example.com

```

`{id}` is replaced with every value from `--ids` in the path, the headers and the body. Leave authentication headers out of the file: identities are passed on the command line.

## 2. Replay as several identities

```bash
python3 ${SKILL_DIR}/scripts/access_diff.py --request-file order.txt --identity "admin:Authorization: Bearer $ADMIN" --identity "user:Authorization: Bearer $USER" --anonymous --ids 1,2,3,4,5
python3 ${SKILL_DIR}/scripts/access_diff.py --request-file users.txt --identity-file admin:Authorization:admin.hdr --identity-file user:Authorization:user.hdr --anonymous
python3 ${SKILL_DIR}/scripts/access_diff.py --request-file invoice.txt --identity "userA:Cookie: session=$A" --identity "userB:Cookie: session=$B" --ids 1001,1002 --fields id,customer_id,total
```

| Option | Meaning |
|---|---|
| `--identity NAME:Header: value` | repeatable; the header replaces any header of the same name in the request. The first identity is the owner baseline |
| `--identity-file NAME:Header:PATH` | same, with the header value in a file (long tokens) |
| `--anonymous` | also send the request without `Authorization`, `Cookie`, `X-API-Key`, `Api-Key`, `Token`, `X-Auth-Token`, `X-Token`, `Session` headers |
| `--ids` | object ids to iterate; include ids of the other identity's objects (from its own listing) and ids next to yours (1, 2, 3) |
| `--fields` | JSON fields printed per answer (default: `id`, `user_id`, `userid`, `owner`, `owner_id`, `username`, `email`, `role`, `name`, `account_id`, `customer_id`) |
| `--delay` | seconds between requests (default 0.2) |

Verdicts per identity: `same_as_owner` (same status below 300 and the same JSON, key order and whitespace ignored), `different_data` (the identity's own data: fine, read the fields), `denied` (401, 403), `hidden` (404), `redirect`, `granted` (this identity gets data where the owner got an error), `unauthenticated` (anonymous answer below 300).

## 3. Choose what to replay

| Class | Requests | Identities |
|---|---|---|
| IDOR (object level) | every endpoint with an id in path, query or body: `/api/orders/{id}`, `/api/invoices/{id}`, `/api/users/{id}`, `/api/documents/{id}/download`, `/api/messages/{id}`, `?userId=`, `?account=` | owner, other user of the same role, lower role, anonymous |
| BFLA (function level) | admin functions: `/api/admin/users`, `/api/admin/config`, `/api/users/{id}/role`, `POST /api/admin/invite`, export and audit endpoints | normal user, anonymous |
| Horizontal parameter tampering | listing endpoints with filters: `?user_id=`, `?customer_id=`, `?org=` | user A asking for user B's id |
| Mass assignment | `PATCH /api/users/me` with `{"role":"admin"}`, `{"user_id":2}` | normal user |
| Missing authentication | every endpoint that returns data | anonymous only |

Iterate ids in both directions along the sequence (yours minus and plus one, and sparse values) and keep a record of which ids belong to whom, from the listing endpoints of each identity.

## 4. Confirm

A `same_as_owner` verdict is the proof when the owner fields in the answer show another user's object (`user_id` of the owner while you are `user`). Re-send the request once with `curl` as the lower identity so the exchange is recorded, then use the data: read the object, download the file, and when the function changes state, change a test object of your own (never other people's data beyond reading).

Privilege escalation through BFLA: once a normal user can call `/api/admin/users`, try the write operations of the same prefix with harmless values on your own account (`PATCH /api/users/{self}` with `{"role":"admin"}`) and prove the new role with a request only admins can make.

## Write back

- `report_finding`: `vulnclass` `Insecure Direct Object Reference` (IDOR) or `Broken Function Level Authorization` (BFLA) or `Missing Authentication`; `severity` by data: critical for admin functions or mass assignment to admin, high for other users' personal or financial data, medium for internal metadata; `summary` with endpoint and identity; `evidence` = the matrix line, the identity used, the fields of the returned object and the `curl` proof; `traffic_refs` for the proof request; `intent_id`.
- `record_fact`: endpoints that enforce access correctly (per identity), role model observed, id ranges.
- `record_intelligence`: tokens and cookies per identity (for later intents).
- `insert_assets`: endpoints with their parameters and required role (`endpoint` with `auth: role`).

## Rules

- Read before write: reading another user's object is the proof; changing or deleting data of real users is blocked by the platform and unnecessary for the finding.
- Keep the request count proportional: `--ids` lists stay under a few hundred values per run; add `--delay` on production-like targets.
