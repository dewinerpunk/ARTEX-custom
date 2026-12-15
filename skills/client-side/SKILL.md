---
phase: "assess→exploit"
name: client-side
description: 'Invoke this skill when testing browser-side bugs: CSRF and state-changing GETs, clickjacking and framing, DOM XSS and postMessage/receiver issues, client-side path traversal in SPA routers, token storage, and method-confusion on protected endpoints. Not for server-side injection (hunt-* skills) and not for authorization on an object (access-control).'
---
# Client-side — CSRF, framing, DOM, method confusion

529 disclosed reports (CSRF 421, UI redressing 108), 15.3 % paid, median $300. The paid ones share one
shape: the bug is in a *state-changing* action whose protection is assumed rather than checked, and the
proof is that the server executed it without the protection in place.

Distilled from `kb/cards/classes/client-side.md` and `hackerone/references/client-side.md`.

## Hard boundaries

- Never change another user's state. Use two of our own accounts and revert anything written.
- A CSRF claim needs the server to act, not just the request to be deliverable. Prove the action happened
  (read the record back), then prove the protection was absent (a control with the token behaves the same).
- No bulk framing/enumeration; one page per verdict.

## Phase 0 — inventory the state-changing surface

From the map, list every request that writes: profile, password, email, MFA, payment method, order,
invite, role, API key, webhook, delete. Mark for each: verb, whether a token/CSRF header/`Origin` check is
present, whether it is form-encodable (`application/x-www-form-urlencoded`, `multipart/form-data`,
`text/plain`) — a JSON-only endpoint with a required custom header is not CSRF-able by a plain form.

## Phase 1 — CSRF

1. Capture the legitimate write with a token present; confirm it succeeds.
2. Replay with the token removed, and with a token from a different session.
3. Replay with `Origin: https://attacker.example` and `Referer` altered — is either checked?
4. If token removal still writes, the control is only client-side. That is the finding.
5. `SameSite` matters: read the cookie. `SameSite=Lax` blocks a cross-site form POST; `None` without
   `Secure` does not. State the cookie attributes in the report.

State-changing GET is its own finding (logout, unsubscribe, delete-by-link, order-by-link). Prove the
effect, then show a third-party page can issue it (`<img src=…>`).

## Phase 2 — framing and clickjacking

Read `X-Frame-Options` and `Content-Security-Policy: frame-ancestors` on every authenticated page, not just
the root. A page that can be framed and carries a state-changing button is the finding; the exploit is a
click-bait overlay, so the report must name the action the victim would take. `ALLOW-FROM` is not
implemented by Chrome — do not treat it as protection. Frame-busting JS alone is bypassable with
`sandbox="allow-forms allow-scripts"`; say so.

## Phase 3 — DOM and messaging

- Trace `location.hash`, `location.search`, `document.referrer`, `postMessage` data and `window.name` into
  `innerHTML`, `eval`, `document.write`, `srcdoc`, `setAttribute('href')`. `tools/sinks.py` gives the
  sink→source chain and the escape context.
- `postMessage` receivers: missing `origin` check, `*` target, or an origin check with `indexOf`/`endsWith`
  (bypassable). Prove with a local page in the browser, never against a third-party origin.
- Client-side path traversal: a SPA router that fetches `/<path>` from a query parameter can be walked to
  `//attacker.example` (protocol-relative) or `..%2f..%2f`.
- Token storage: `localStorage` tokens are readable by any XSS; that is a finding only with the XSS.

## Phase 4 — method confusion on protected endpoints

Where the framework routes by `_method`, `X-HTTP-Method-Override`, or treats the verb as part of identity:
send the protected action as the un-protected verb and compare. **Run the plain-request control first** —
if the plain request behaves the same, the override is inert and there is no finding. This overlaps
`framework-auth-bypass`; use that skill when the target is a framework with a known override primitive.

## Phase 5 — proof and severity

- Low: framing on a page with no sensitive action; a token-less logout.
- Medium: CSRF on a state-changing account action, DOM XSS with limited reach.
- High: CSRF that changes credentials, payment destination, or deletes data; stored XSS on a shared page.

The report shows the honest browser mechanics: form-encodable body, cookie attributes, and the record read
back after the forged request.

## Pitfalls that produced false positives

- A missing CSRF token is only a finding if a browser can deliver the request (no preflight, no custom
  header, form-encodable body).
- `SameSite=Lax` blocks cross-site form POSTs; check before claiming.
- A `403` with a token present is not proof the token is checked — the token may be malformed.
- Framing a page that has no state-changing control is Low at best, often informational.
- "The response was 200" is not "the action happened": read the object back.

## Recording (mandatory)

- `insert_assets` for each state-changing endpoint and each framable page.
- `record_fact` per phase with the control and the variant side by side.
- `report_finding` with the write proven by a re-read and the protection absence proven by a control.
- `record_coverage` per endpoint family.

## Definition of done

Every state-changing endpoint has a CSRF verdict (token checked / not / not applicable) with the cookie
attributes recorded; every authenticated page has a framing verdict with the header that produced it.
