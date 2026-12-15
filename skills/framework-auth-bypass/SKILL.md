---
phase: "assess→exploit"
name: framework-auth-bypass
description: 'Invoke this skill when the target is a known framework (Laravel, Symfony, Next.js, Spring, Rails, ASP.NET, Django, Express) and the question is whether the framework request handling runs before or around the app check: HTTP method override, middleware ordering, Server Actions with no permission check, route-model binding, path normalisation, alternate routers, and cache keys that ignore a header. Not for object-level authorization (access-control) and not for injection.'
---
# Framework-layer authorization bypass

Two primitives where the framework's own request handling runs *before* (or around) the application's
check. Both pay because the application's authorization is real — it just is not the code that answers.

Distilled from `kb/cards/classes/framework-auth-bypass.md` and
`hackerone/references/framework-auth-bypass.md`.

## Hard boundaries

- Only in-scope hosts and only our own accounts and records.
- A bypass claim needs the plain request as a control in the same session. The override succeeding is the
  weakest possible evidence; without the control it is nothing.
- Do not exhaust the framework's debug surfaces; one probe each, record the verdict.

## Primitive A — HTTP method override vs middleware ordering

Some frameworks honour `_method` / `X-HTTP-Method-Override` / `X-Method-Override` and resolve the verb
before the route's authorization middleware runs, so a route protected only on `POST` is reachable as
`GET` with the override, or the reverse.

Procedure (run every control, in this order):
1. Plain protected request → record status (baseline).
2. Same path, wrong verb, no override → record (`405`? `403`? `404`? read `Allow`).
3. Same path, wrong verb, `_method=<protected verb>` in the body for a form endpoint.
4. Same path with header override, both directions (`GET`→`POST` and `POST`→`GET`).
5. Same request with the override on a path that is *not* protected — if that also behaves strangely, the
   override is global and the finding is the ordering, not the endpoint.
6. Re-read the object to prove the action happened.

Only steps 3/4 producing a state change that step 1/2 refused is a finding. Record all six verdicts.

## Primitive B — Next.js Server Actions without a permission check

Server Actions are POST endpoints with a generated action id; the page's guard does not travel with the
action. Discovery:
1. Read the built RSC payload / bundle for `$ACTION_ID_`, `"use server"`, and action ids in chunks.
2. The request shape is `POST <page path>` with `Next-Action: <id>` and a JSON array body matching the
   action's arguments; a wrong argument shape returns a type error that names the expected shape (that
   error is a free signature oracle).
3. Call the action directly with an unauthenticated or lower-privilege session and with our own object id.

The finding is a state change performed by a session the UI would not allow to perform it — read the record
back with the privileged session.

The same shape exists elsewhere under other names: Rails `_method` + `authenticity_token` ordering, Spring
`HiddenHttpMethodFilter`, Laravel `@csrf` only on the form route, ASP.NET `X-HTTP-Method-Override` with
`[HttpPost]`-only attributes, Django CBV `dispatch` order.

## Phase 0 — identify the framework version first

`Server` header, `X-Powered-By`, error page shape, cookie names (`laravel_session`, `JSESSIONID`,
`csrftoken`, `.AspNetCore.`), bundle comments, `/robots.txt` for admin paths. Version drives which
primitives exist; write it to a fact before testing.

## Phase 1 — map the routers, not just the routes

The same resource is often served by two routers (frontend controller vs API controller, legacy vs v2,
SPA vs SSR, mobile app API). The bypass usually lives in the second router. Enumerate by prefix:
`/api/v1/` vs `/api/v2/`, `/admin/` vs `/_admin/`, `.json` suffix, `?_method=`, `X-Requested-With`.

## Phase 2 — path and header normalisation

- Path: `//`, `/./`, `%2e%2e`, trailing `.`, semicolons (`/admin;x=1/`), case, double-encoding.
- Headers that change the cache key or the route: `X-Forwarded-*`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-HTTP-Method`, `X-Method-Override`.
- A CDN that keys the cache on path but not on a header lets a lower-privileged response be cached under
  a privileged key — prove with two sessions and the cache header (`X-Cache: HIT`).

## Phase 3 — severity and proof

- Medium: a bypass that reaches the same data the caller can already read another way.
- High: a write, a role change, or another tenant's data through the ordering defect.
- Critical: the bypass is reachable unauthenticated and performs a privileged action.

The report carries the six-step table from Primitive A (or the action-id walk for B) with the control column
filled, and the re-read that proves the effect.

## Pitfalls that produced false positives

- The override "working" on a public route proves nothing; the control must be the same route without it.
- A `405` is not a restriction until you read `Allow` and try the listed verb.
- A `403` from a WAF is not the framework's answer; check the body and the request id header.
- Server Action ids rotate per build; a stale id returns a generic error, which is not a bypass.
- Do not read a uniform catch-all `404` as "route absent" when the app, not the proxy, owns 404s.

## Recording (mandatory)

- `insert_assets` for each router variant and action id.
- `record_fact` per control/variant pair, six rows for Primitive A.
- `report_finding` with the control table and the re-read.
- `record_coverage` per router with the verdict.

## Definition of done

Every protected route in the selected router has the six-row table; every Server Action found in the
bundle has a verdict; each negative names the control that proved it.
