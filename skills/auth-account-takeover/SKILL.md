---
phase: "assess→exploit"
name: auth-account-takeover
description: 'Invoke this skill when testing authentication and session handling on an authorized target: login and legacy/mobile login paths, OTP and MFA steps, password reset and magic links, SSO/OAuth callbacks, JWT and cookie sessions, invitation and deeplink re-entry — and when chaining any of them to account takeover. Not for plain user enumeration or rate-limit testing on their own.'
---
# Authentication and Account Takeover

Every entry point that ends in an authenticated state, and every step that is supposed to prove
identity. The prize is account takeover; the discipline is proving it only between accounts you own.

Distilled from `kb/cards/classes/auth-session.md`, `kb/cards/classes/account-takeover.md` and
`hackerone/references/auth-session.md` (901 reports, 18.4 % paid; the Critical tail is ATO).

## Boundaries (hard)

- Prove takeover only between two accounts the task owns. Never authenticate as, reset, or take over a
  real user, staff account, or any identity the engagement did not issue.
- OTP/SMS/email that reaches a phone or inbox: `ask_operator` once with the exact step. Never
  self-register, never guess a code, never brute-force a factor (that is credential stuffing, out of
  scope and off-policy on most programs).
- A leaked token is a finding only when you show **who else can read it** and **what it grants**.
- No rate-limit-only reports; batch them with a real weakness.

## Phase 0 — map every door

List each path that ends authenticated: web login, mobile/app login, legacy `/v1` or `/v2` login,
SSO/OAuth callback, SAML, magic link, OTP, password reset, invite accept, "remember me", deeplink or
push re-entry, embed/widget that forwards auth. For each: endpoint, method, parameters, factor(s),
cookie/token issued, and what the server checks before issuing it.

Compare transports: the mobile/legacy endpoint usually lags the web fix (different path, extra
`undefined` fields, different param names, double slashes).

## Phase 1 — what proves identity, and how to remove it

For each door, in order: replay a used code; reuse a code from the other account; send an empty/null/
wrong-type factor; drop the MFA step from the body; swap the session cookie for the other account's;
replay an old `state`; edit `redirect_uri`; call the endpoint with no factor but a valid first step.
Then try the same authenticated action on the second door the feature has (web vs app vs API).

## Phase 2 — MFA and step bypass

- Alternate endpoint: double slash, legacy path, different host, internal API, GraphQL mutation.
- Body tampering: add/remove `mfa_token`, `otp`, `step`, `trusted`, `remember`; change their type.
- Response tampering: does the client trust `{"mfa_required":false}` it receives?
- Re-entry below the gate: deeplink, push, intent, OAuth callback that lands in an authenticated screen.
- Factor reset path: enroll a new factor without the old one; disable MFA without re-auth.

## Phase 3 — sessions and tokens

- JWT: `alg: none`, RS256→HS256 key confusion, weak HMAC secret, `kid` traversal, `exp`/`iat`/`sub`/
  `role` tampering, tokens accepted from another issuer or audience, long-lived refresh, no rotation.
- Cookies: HttpOnly/Secure/SameSite, fixation (client-chosen value accepted), not invalidated on
  logout/password change/MFA change.
- Placement: token in URL, Referer, logs, `localStorage`, service-worker cache, analytics; who can read
  it and from where.
- CORS on auth endpoints: origin reflection with credentials turns a read into a session leak.
- Cross-session: token from account A accepted where B's is expected; session survives password change.

## Phase 4 — reset, OTP, verification

- Reset token: predictability (length, timestamp, counter), reuse after use, no expiry, bound to a
  different user or email, leaked via Referer or `Host` header poisoning of the reset link.
- Email/identifier tampering: `email` parameter on reset/verification, unicode normalization
  collisions, case/whitespace variants, plus-addressing.
- OTP: same code for two accounts, code accepted after expiry, code accepted for another phone,
  verify endpoint without a challenge, response-code oracles.
- Verify an address you do not control; check whether the "verified" state is trusted downstream.

## Phase 5 — OAuth/OIDC

`redirect_uri` exact-match bypasses (path, subdomain, userinfo `@`, suffix, port, encoded separators),
missing or reusable `state`, PKCE downgrade, code reuse/race, token leakage in fragment/logs,
pre-auth account linking by email (login CSRF / takeover by linking), implicit flow, client
impersonation. Map the provider and the client separately: the provider may be strict while a client
accepts anything.

## Phase 6 — chain to takeover

State the chain explicitly: what the attacker has at the start (a used code? a leaked token? the
victim's email?), what the victim does or does not need to do, what the attacker gains (session,
password change, data), and the measured effect. Without the chain it is a control weakness, not ATO.

Severity: login with someone else's credentials = Critical; MFA bypass with only the password = High/
Critical; session fixation or non-invalidation = Medium/High; weak policy, enumeration, rate-limit gaps
= Low (batch, do not file alone).

## Recording (mandatory)

- `insert_assets` for every auth endpoint and parameter found.
- `record_fact` per door with the identity contexts (A/B/anonymous), the exact request and the proving
  response line. Name the skill and phase: "skill auth-account-takeover, phase 2".
- Store any session you obtain as a task credential (never in fact text); mark which account owns it.
- `record_coverage` per door: `reported`, `no_issue_found` only after every factor/transport was tried,
  `needs_follow_up` when a factor needs an OTP or a second identity, `ruled_out` with the control that
  killed it.
- `report_finding` only with the chain from Phase 6 and a replayable pair; counterevidence lists the
  variants that failed.

## Pitfalls

- "No rate limit on login" alone is rarely paid; pair it with a weak policy or a feasible
  enumerate+guess path.
- User/email enumeration is informational unless the program says otherwise.
- A 200 from a login endpoint is not a session; check the issued cookie/token is usable.
- Do not touch another user's account to prove takeover — use the two you own.
- Re-test the fixed path before reporting: an endpoint that once bypassed may now be closed.
