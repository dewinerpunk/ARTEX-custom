---
phase: "all"
name: pt-checklist
description: Feature-based and class-based vulnerability testing checklist across registration, auth, sessions, payment, uploads, APIs and every OWASP class.
---

# pt-checklist — self-contained ARTEX topic skill

Source: ARTEX pentest references/testing-checklist.md (inlined because worker sandboxes cannot read /app/skills).

# Vulnerability Testing Checklist

Driver for Phase 3. Two ways to use it: by **feature** (registration, auth,
checkout…) and by **vulnerability class** (IDOR, SSRF, XSS…). Walk the relevant
sections for each feature and role in the app. Confirm exploitability with the
least intrusive proof, then capture clean repro.

> Authorized testing only. Keep it non-destructive; don't touch real user data
> or availability unless scope explicitly allows.

## This checklist is the index — deep dives live elsewhere

This file is the quick "what to test" driver. For the full "how to exploit"
methodology (payloads, DBMS/cloud specifics, chains to RCE, bypass techniques),
load the matching deep-dive reference. They layer *under* this checklist — same
topics, much more depth:

| Checklist section | Deep-dive reference |
|-------------------|---------------------|
| B1 Access control & IDOR/BOLA | `ssrf-idor-misconfig.md` (Module 5) |
| B2 Injection (SQL/NoSQL → RCE) | `injection-to-rce.md` |
| B5 SSRF (incl. cloud metadata) | `ssrf-idor-misconfig.md` (Module 4) |
| B7 File upload | `logic-deser-auth.md` (Module 8) |
| B12 CORS | `ssrf-idor-misconfig.md` (Module 6) |
| B11 JWT / token manipulation | `ssrf-idor-misconfig.md` (§5.6) |
| B15 Deserialization | `logic-deser-auth.md` (Module 8) |
| B16 HTTP request smuggling | `waf-and-smuggling.md` (§2) |
| B17 Business logic / race conditions | `logic-deser-auth.md` (Module 7) |
| B18 Security headers & misconfig | `ssrf-idor-misconfig.md` (Module 6) |
| A2 Auth: MFA bypass, OAuth/OIDC | `logic-deser-auth.md` (Module 9) |
| A5 Password reset chains | `logic-deser-auth.md` (Module 9) |
| WAF bypass (general, parser desync, encoding) | `waf-and-smuggling.md` (§1, §3, §4) |
| WAF bypass (SQLi-specific tamper / sqlmap) | `injection-to-rce.md` (Module 6) |

Note the WAF coverage is intentionally split: SQLi-specific tamper chains and
sqlmap/ghauri usage live in `injection-to-rce.md`; the general WAF-architecture,
HTTP request smuggling, protocol-confusion, and multi-layer encoding methodology
lives in `waf-and-smuggling.md`. They complement rather than repeat each other.

## Table of contents
- Part A — Feature-based testing
  - A1 Registration
  - A2 Authentication (incl. OAuth, 2FA)
  - A3 Session management
  - A4 Account / post-login
  - A5 Forgot/reset password
  - A6 Contact/upload forms
  - A7 Purchase & payment flows
  - A8 Banking / multi-tenant flows
- Part B — Vulnerability-class testing
  - B1 Access control & IDOR
  - B2 Injection (SQLi, command, NoSQL, LDAP, template)
  - B3 XSS
  - B4 CSRF
  - B5 SSRF
  - B6 XXE
  - B7 File upload
  - B8 Open redirect
  - B9 Host header injection
  - B10 SSO / SAML
  - B11 JWT
  - B12 CORS
  - B13 WebSockets
  - B14 GraphQL & REST API
  - B15 Deserialization
  - B16 HTTP request smuggling
  - B17 Business logic
  - B18 Security headers & misconfig
  - B19 WordPress / CMS
  - B20 Denial of service (only if in scope)

---

# Part A — Feature-based testing

## A1 Registration
- Duplicate registration / overwrite an existing user.
- Weak password policy; reuse of existing usernames.
- Insufficient or bypassable email verification; disposable emails accepted.
- Registration over HTTP (no TLS).
- Username collisions that overwrite app routes (e.g. registering `admin`,
  `images`, `api` if profiles map to `/username`).
- Mass-assignment at signup (send extra fields like `role`, `isAdmin`).

## A2 Authentication
- Username enumeration (login, signup, reset — differing responses/timing).
- SQLi / NoSQLi auth bypass on username/password fields.
- Credentials transmitted over TLS only; no secrets in URL/query.
- Account lockout / rate limiting on login; then test **bypasses**: rotating
  IPs, `X-Forwarded-For`, user-agent changes, null byte, case/encoding tricks.
- Lack of re-authentication / password confirmation on sensitive actions
  (change email, change password, manage 2FA).
- Default/weak credentials; CeWL-built target wordlists for spraying (within
  program limits).

### OAuth 2.0 / OIDC
- `redirect_uri` validation: open/loose validation, subdomain allowance, path
  not validated (chain with open redirect), weak regex, encoded-char bypasses.
- `state` parameter: missing (CSRF/login-CSRF), predictable, not verified.
- Authorization `code` reuse, brute force, cross-client validity.
- `client_secret` validation; PKCE present and enforced for public clients.
- Pre-account-takeover via unverified email or phone-number signup linking.
- Scope escalation; token leakage via Referer or open redirect.

### Two-factor (2FA/MFA)
- Response/status-code manipulation to skip the 2FA step.
- Code leakage in response; code reuse; codes valid across users.
- No brute-force protection on the OTP; null/`000000` accepted.
- Missing integrity validation; backup-code or remember-device bypass.

## A3 Session management
- Identify the real session cookie among many; decode it (Base64/hex/URL/JWT).
- Flip bits/bytes to learn which token segments matter.
- Cookie attributes: `HttpOnly`, `Secure`, `SameSite`, domain scope, expiry.
- Session fixation: compare token before vs after auth (should rotate).
- Replay a session from a different IP/device; concurrent sessions allowed?
- Sensitive data encoded in the cookie (tamper to another user's value).
- Failure to invalidate session on logout, password reset, email change, 2FA.

## A4 Account / post-login
- IDOR on the parameter carrying the user/account ID (view/edit other users).
- CSRF on profile changes (email, password, address).
- Email-change validation: server-side check, confirmation flow, what if the
  link is never confirmed.
- Profile-image URL leaking user/email IDs; EXIF/geolocation not stripped.
- Account deletion + recovery edge cases; re-auth on sensitive operations.

## A5 Forgot / reset password
- Session not invalidated on logout/reset.
- Reset token: uniqueness, expiry, single-use (invalidated after use).
- Host-header poisoning of the reset link (password-reset poisoning).
- IDOR/parameter tampering on the account identifier in the reset flow.
- Token sent over HTTP; sequential/predictable tokens; leak via Referer.
- Weak password policy; old password displayed; reusing an older valid link.

## A6 Contact / upload forms
- Anti-automation (CAPTCHA/rate limit) to prevent mail flooding.
- File upload allowed? (route to B7.)
- Blind/stored XSS (route to B3).

## A7 Purchase & payment flows
- Tamper product ID / price / quantity (buy high-value at low price).
- Voucher/gift: tamper count/value, reuse old codes, guess codes, parameter
  pollution to apply twice.
- Cart IDOR: add/delete/view items in another user's cart.
- Shipping address tampering (ship to self / two addresses); stored XSS in
  address fields.
- Payment method/amount tampering across main and sub requests/responses;
  CVV in cleartext; first/third-party processor behavior.
- Order tracking IDOR / brute force; out-of-stock and negative-quantity logic.
- Wishlist cross-user manipulation; post-purchase cancel/modify of others' orders.

## A8 Banking / multi-tenant flows
Horizontal authorization ("user A vs user B") across every statement,
transaction, transfer, payee, deposit/loan, tax, and bill-pay function. Also:
fund-transfer amount/recipient tampering, adding payees without validation,
schedule-transfer manipulation, and cross-customer status enquiries. These are
all IDOR/access-control instances — see B1.

---

# Part B — Vulnerability-class testing

## B1 Access control & IDOR  (OWASP A01:2025 — highest yield)
- Test **every** object reference (numeric ID, UUID, hash, filename, account
  number) as a lower-privileged and as an unauthenticated user.
- Horizontal (other users' data) and vertical (user → admin) escalation.
- Function-level authZ: call admin/privileged endpoints directly; force-browse.
- Multi-tenant isolation: org A accessing org B's objects.
- Method/parameter tricks: change `GET`→`POST`, add `id`/`user_id`, wrap IDs
  in arrays/JSON, parameter pollution, mass assignment of `role`/`owner`.
- IDs in JS/responses leaking valid object references.

## B2 Injection  (A05:2025)
**SQLi** — entry-point detection (special chars, encodings, boolean logic);
confirm with time delays per DBMS:
```text
Oracle      dbms_pipe.receive_message(('a'),10)
SQL Server  WAITFOR DELAY '0:0:10'
PostgreSQL  SELECT pg_sleep(10)
MySQL       SELECT sleep(10)
```
Conditional (blind) variants wrap the above in `CASE WHEN <cond>`. Use sqlmap
on saved requests (`-r req.txt`); for WAFs try null bytes, inline comments,
case/encoding, and tamper scripts.
**Also test:** NoSQL injection (`$ne`, `$gt`, JSON operators), OS command
injection (time-based, redirected output, OOB), LDAP injection, and SSTI
(`{{7*7}}`, `${7*7}`, `<%= 7*7 %>` per engine → often RCE).

## B3 XSS
- Reflected, stored, and DOM-based; test every reflected sink and stored field.
- Context matters: HTML body, attribute, JS string, URL, template.
- Filter/WAF evasion: tag/attribute variation, event handlers, HTML entities,
  double encoding, newline breaks, polyglots, method switching (POST↔GET).
- Blind XSS in admin-viewed fields (contact forms, user-agent, logs) — use an
  OOB collector.
- Impact: session theft, account actions, CSP review.

## B4 CSRF
- Token tied to the user session and validated; behavior when token absent or
  request method changes.
- Token tied to a non-session cookie; Referer/Origin validation gaps.
- `SameSite` cookie posture; JSON/preflight bypasses; method override.

## B5 SSRF  (A01:2025 — folded into access control)
- Find URL-taking parameters (`url=`, `dest=`, `redirect=`, `path=`, `feed=`,
  `host=`, `callback=`, `img=`, `domain=`, plus admin/debug toggles).
- Basic localhost / internal-range payloads; then bypasses: HTTPS, `[::]`,
  decimal/octal/hex IP, IPv4-in-IPv6, malformed/short-hand IPs, enclosed
  alphanumerics, DNS-rebinding, redirect-to-internal.
- **Cloud metadata** targets (high impact):
```text
AWS    http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>
       (IMDSv2 requires a token header — test whether it's enforced)
GCP    http://metadata.google.internal/computeMetadata/v1/  (needs Metadata-Flavor header)
Azure  http://169.254.169.254/metadata/instance?api-version=2021-02-01  (Metadata: true)
DO     http://169.254.169.254/metadata/v1.json
```
- Blind SSRF via OOB interaction; gopher/file schemes where reachable.

## B6 XXE
- Switch content-type to XML and inject an external entity referencing
  `file:///etc/passwd`, internal URLs (SSRF), or OOB DTDs.
- Blind XXE via out-of-band exfiltration; XInclude; SVG/Office/SAML XML sinks.

## B7 File upload
- Bypasses: null byte, content-type, magic byte, client-side only, blacklist
  extension, double extension, homoglyph.
- Path traversal in filename to overwrite system files; archive (zip-slip).
- Image library attacks (ImageMagick), pixel/decompression bombs (DoS — scope).
- Metadata leakage; serving uploaded HTML/SVG (stored XSS); webshell where the
  upload dir is executable.

## B8 Open redirect
- Params: `next`, `url`, `target`, `redirect`, `redirect_uri`, `return`,
  `continue`, `dest`, `checkout_url`, path-based `/redirect/<payload>`.
- Bypasses: single slash, URL encoding, whitelisted-domain prefix/suffix,
  `//`, `https:`, backslashes `\/\/`, null byte, `°`/unicode tricks.
- Chains: phishing, OAuth token theft, SSRF.

## B9 Host header injection
- Arbitrary `Host`; duplicate/ambiguous Host headers; absolute-URL request
  line; line-wrapping; override headers (`X-Forwarded-Host`, `X-Host`).
- Impact: password-reset poisoning, cache poisoning, routing/SSRF.

## B10 SSO / SAML
- Fuzz internal paths once redirected to the IdP; insert `public/` before
  `internal/`.
- SAML: signature wrapping (XSW), signer-identity not checked, `AssertionConsumer
  ServiceURL` tampering, XXE/XSLT in the response, UUID/email swap to a victim,
  token replay across SPs sharing the IdP.

## B11 JWT
Quick index — full exploitation (alg confusion, `alg:none`, secret brute force,
`kid`/`jku`/`x5u` injection, jwt_tool commands) is owned by
`ssrf-idor-misconfig.md` §5.6 (Token Manipulation). Test here:
- `alg:none` accepted; algorithm confusion (RS256→HS256 using the public key
  as HMAC secret).
- Weak/guessable signing secret (brute force); `kid` injection / path traversal;
  `jku`/`x5u` pointing to attacker-controlled keys; expired/unverified claims.

## B12 CORS
- Reflected `Origin` with `Access-Control-Allow-Credentials: true`.
- Whitelisted `null` origin; sloppy regex (suffix/prefix/substring matches);
  trusting subdomains that are themselves takeoverable.

## B13 WebSockets
- Intercept/modify messages; cross-site WebSocket hijacking (Origin not checked);
  auth/token handling; message-level access control; content injection.

## B14 GraphQL & REST API  (OWASP API Security Top 10:2023)
- **GraphQL:** introspection enabled; field/level authZ (BOLA/BFLA); query
  depth/complexity limits (DoS); batching/alias abuse; injection via args.
- **REST/API:** BOLA (API1 — object-level IDOR), broken auth (API2), object
  property-level authZ / mass assignment (API3), unrestricted resource
  consumption (API4), function-level authZ (API5), sensitive business-flow
  abuse (API6), SSRF (API7), misconfig (API8), improper inventory — shadow/old
  API versions (API9), unsafe consumption of third-party APIs (API10).
- Version pivoting (`/v1` vs `/v2`), verb tampering, content-type confusion,
  and missing rate limits.

## B15 Deserialization  (A08:2025 — software & data integrity)
- Identify serialized blobs (Java `rO0`, PHP `O:`, .NET, Python pickle, Ruby).
- Test for insecure deserialization → RCE with known gadget chains (ysoserial
  family); also signature/integrity bypass of signed objects and updates.

## B16 HTTP request smuggling
- CL.TE / TE.CL / TE.TE desync between front-end proxy and back-end; HTTP/2
  downgrade smuggling. Impact: cache poisoning, request hijacking, authZ bypass.
  Test carefully and only in scope — easy to cause collateral impact.

## B17 Business logic
- No fixed payload; reason about intended flow and break invariants: skip
  required steps, replay/abuse state, negative/overflow values, race conditions
  (parallel requests on balance/coupon/inventory), price/quantity tampering,
  workflow bypass. High-impact and tool-invisible.

## B18 Security headers & misconfig  (A02:2025 — now #2)
- Missing/weak: CSP, HSTS, `X-Frame-Options`/frame-ancestors, `X-Content-Type-
  Options`, Referrer-Policy, cache-control on sensitive responses.
- Verbose errors/stack traces, debug endpoints, directory listing, exposed
  `.git`/`.env`/actuator/phpinfo, default creds, open cloud storage.

## B19 WordPress / CMS
- `wp-login` brute force / XML-RPC amplification; user enumeration; exposed
  `wp-config` backups and logs; vulnerable plugins/themes; `load-scripts.php`
  DoS; XSPA. Use `wpscan` with an API token for vuln data.

## B20 Denial of service  (only if explicitly in scope)
- Cookie bomb, pixel/frame flood, ReDoS, cache-poisoned DoS (CPDoS),
  GraphQL deep-nesting / API unrestricted resource consumption. Most programs
  prohibit active DoS — confirm scope before any availability testing.

