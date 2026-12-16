---
phase: "assess→exploit"
name: web-access-control
description: "Invoke this skill when testing authorization and identity on a web app or API: IDOR/BOLA/BFLA, tenant isolation, JWT and OAuth weaknesses, session and cookie flaws, mass assignment, forced browsing of privileged routes, CSRF, and the race/logic bugs that let one identity act as another. It assumes two identities we control and requires the boundary to be demonstrated across them."
---

# Web access control: identity, boundary, object

Access control is the highest-yield class on a multi-user product and the one most often reported wrong: a 200
written up as a breach when it was the caller's own object, a 403 written up as "secure" when it was the wrong
test. Each rail runs five beats — **fires, detect, decide, exploit, prove** — and inherits `operator-protocol`.

## Boundaries (before every request)

1. **Writes only against our own objects, accounts and tenant.** A stranger's record is read once to prove the
   boundary, never modified, deleted or re-created.
2. **Every write test needs an object we own.** "Change someone's role to prove mass assignment" damages a real
   account and proves nothing we could not prove on ours.
3. **OTP, login, registration, reset and any write whose notification rule may fire are paced**: one at a time,
   at least 30 s apart, at most 3 per identity per session, each recorded; a code-send retry is a new counted
   request. On the first burst or rate-limit answer, stop the class and say so.
4. **No denial of service, no load.** A race test is a handful of concurrent requests on one action we own,
   never a load tool, never an unbounded id sweep that costs the target real work.
5. **Enumeration is bounded and stated** — the cap is named before the walk starts.
6. **Record as you go**: identity, request line, response, control, before the next step.

## 0. The two-identity rule

**A boundary exists only when account A's session returns what A must not see, or performs what A must not do,
and the same request from account B is the control.** Nothing else is a finding: an unauthenticated 200 is an
authentication bug, and a second identity is what makes it authorization. Stand up **A** and **B** before the
first authz request — same role for a horizontal test, lower role for a vertical one, both created through the
product's own flow. Record per identity: account id, tenant id, role names, email/phone, and one owned object
per type with its id.

**The proof packet — three requests, one object:**

```http
GET /api/invoices/8842  Authorization: Bearer <B>   -> 200, body.owner_id = B   # exists, it is B's
GET /api/invoices/8842  Authorization: Bearer <A>   -> 200, same object          # A reads what it must not
GET /api/invoices/8842  (no credential)             -> 401                       # not public
```

Then the discriminator: `GET /api/invoices/99999999` with **A** → `404`; without it, a catch-all that answers
200 to anything is not a boundary failure. Save the packet as **one** exchange in the traffic record, so a
reviewer sees that the only difference between the two request lines is the credential — two browser tabs are
not that.

| result | meaning |
|---|---|
| A→B's object 200, B→own 200, anon 401, random id 404 | **boundary broken, proven** |
| A→B's object 403, B→own 200 | control holds; `ruled_out` with this pair |
| A→B's object 401 | token rejected — auth bug, not authz; retest the session |
| A→B's object 200 with `[]` / `null` / `{"data":{}}` | likely filtered; check totals and a sibling field |

**A-only is not an authorization verdict.** Until B has a verified session, every row exercised only
with A (even when the endpoint returns data or answers 200) is an **own-account baseline** and stays
`needs_follow_up`, never `ruled_out` or `no_issue_found` — record the exact next A-vs-B request and
the object ids B will own. A 401/404 on A's own member id or another id is an id-type oracle, not a
boundary result. If B signup is blocked by a bot check, see `auth-flows` (two self-solve attempts
max, then ONE operator-assisted solve; stop automated retry loops).

## 1. IDOR / BOLA (object level)

**Fires.** Any object addressable by id: `/api/orders/1001`, `?account=`, `?doc=`, `/files/<uuid>`,
`{"invoice_id":8842}`, `X-Object-Id`, a GraphQL `id:` argument, a Relay global id (`base64("Invoice:8842")`).
**Detect.** Keep everything byte-identical and vary the **carrier**, because authorization is often attached to
one and not the others: path → query → JSON body → form field → header → multipart part → GraphQL argument.

**Decide by id shape** — it tells you how to obtain the id:

| shape | tell | route |
|---|---|---|
| incremental int | `1001 → 1002`, gaps | bounded walk, ±20 around a known id, then stop |
| UUIDv4 | random-looking | not enumerable; you need a leak primitive first |
| UUIDv1 / ULID / ksuid | time-ordered | regenerate from a known timestamp, or take neighbours |
| hash / base64 / hex | decodes to `Type:id` | decode, edit, re-encode; try unpadded and url-safe |
| composite | `tenant:123/doc:456` | swap **one** component, then the other; tenant swap is the money |
| slug / invoice no. | `INV-2026-0042` | walk the sequence; receipts and PDFs leak others |

**Object-type coverage — sweep the set, not the first hit.** Invoices and receipts · bookings · passengers ·
documents and attachments · messages and threads · addresses · payment methods and cards · subscriptions ·
files and avatars · support tickets · API keys · notifications · drafts and deleted objects (`?status=deleted`,
`?include_archived=1`, trash endpoints) · the `/me` and `/profile` variant of every one.

**Tenant isolation is a separate axis.** The tenant id travels in the body (`organizationId`, `company_id`), a
header (`X-Tenant-Id`, `X-Org`) or the path (`/orgs/<id>/members`). Test all three against B's tenant with A's
token; a switch-tenant endpoint that trusts the client is the same bug with a shorter walk.

**Exploit.** Read the object, then take the verb ladder on the same id: `GET` → `PUT`/`PATCH` → an action route
(`/cancel`, `/approve`, `/resend`) → `DELETE`. Stop at the first write that succeeds on an object we own — a
read proven across the boundary plus a write proven on ours is a complete chain. **Prove** with the object's
bytes as served to the wrong identity, including the field naming its true owner, plus the 401/404
discriminators; for GraphQL, the node query, its response, and the same query as the other identity.

## 2. BFLA, forced browsing, verb tampering

**Fires.** A role split (user/admin/staff/support/owner) or a UI-hidden route: `/admin`, `/internal`,
`/backoffice`, `/api/v1/admin/*`, a feature flag gated only in the client.
**Detect.** Harvest privileged routes from the JS bundle and the spec — the client knows every route it can
call. Build the **role matrix**: rows = endpoints, columns = anon / A (low) / B (same) / admin if we hold one;
each cell is a status plus a one-line body check.

**Bypass set, in this order, stopping at the first that leaves the 401/403 behind:**

```
/admin/  /admin/.  /admin/%2e/  /admin..;/  /admin%20/  /admin%00/  //admin  /./admin  /Admin  /ADMIN
X-Original-URL: /admin      X-Rewrite-URL: /admin      X-Forwarded-Host: localhost
X-Forwarded-For: 127.0.0.1  X-Real-IP: 127.0.0.1       X-Custom-IP-Authorization: 127.0.0.1
HEAD /admin   OPTIONS /admin   PATCH /admin   TRACE /admin     /api/v2/admin -> /api/v1/admin
```

**Method swap on a resource we own** is the cheapest BFLA test: `GET /api/users/<me>` is authorized, so try
`PUT`, `PATCH`, `DELETE`, and `POST /api/users/<me>/role` — a handler that checks the session but not the action
is extremely common. **Batch and filter injection**: append a foreign or privileged id to a bulk body
(`{"ids":[<mine>,<theirs>]}`, `?id=1&id=2`, `{"user_id":<foreign>}` on a create that assigns ownership), and try
`?fields=role,balance,email` or `?expand=owner` on an endpoint you may read. **Prove** with a privileged
function's response — admin list, settings, user roster — served to the low identity, its token visible in the
request; a 403 that becomes 200 through one header is the finding, so name the header.

## 3. Mass assignment

**Fires.** A create or update body exists and the model has fields the UI never shows: `role`, `roles[]`,
`is_admin`, `is_staff`, `verified`, `email_verified`, `status`, `balance`, `credit`, `tier`, `plan`,
`tenant_id`, `organization_id`, `owner_id`, `user_id`, `permissions[]`, `features`, `limits`, `created_at`,
`deleted_at`.
**Detect.** Send them on **registration**, **profile update**, **every PATCH**, and any nested create. Include
wrapped and array shapes, because the binder may accept what the serializer does not document:

```json
{"email":"a@x.tld","role":"admin"}   {"user":{"role":"admin","verified":true}}
{"profile":{"isAdmin":true},"settings":{"permissions":["*"]}}
[{"op":"replace","path":"/role","value":"admin"}]        // JSON Patch / RFC 6902
{"plan":"enterprise","_method":"PUT"}                     // form + method override
```

**Decide.** Read the response **and re-read the object**: a field echoed but absent on re-fetch was ignored by
the binder. A role that changed but grants nothing new is a field write — report the state change it is, not
privilege escalation. **Prove** on our own account, before and after: the stored field and the capability it
unlocks (the admin endpoint now answering 200, the roster it now returns, the price it now lets us set).

## 4. JWT

**Fires.** Three dot-separated segments or `eyJ`, in a header, cookie, body or URL. Decode first and write
header and claims to a fact; every claim is a question. **Detect and decide, in cost order:**

```
alg:none          {"alg":"none","typ":"JWT"} + trailing dot, no signature; also "None","NONE","nOnE"
HS/RS confusion   the RS256 public key (/jwks.json, /.well-known/jwks.json) used as the HS256 secret
weak HMAC secret  hashcat -m 16500 <jwt> <wordlist> (small curated list first)
kid injection     {"kid":"../../dev/null"} / {"kid":"/proc/self/environ"} / SQLi in kid /
                  {"kid":"http://our-host/key"} where kid is resolved as a path or URL
jku/x5u/jwk/x5c   point the header at a key set we host, or embed our JWK; also test a kid+jwk mismatch
crit abuse        {"crit":["exp"],"exp":<far future>} — libs that ignore unknown crit values
claim tampering   role, roles[], scope, is_admin, sub (→ another user's id), tenant_id, email, aud, iss,
                  exp, iat, nbf — one at a time; if you cannot re-sign, test an expired token anyway
audience/issuer   aud must be this API, iss this issuer, and a token minted for a sibling service must
                  not be accepted here
```

**Decide.** Two failure modes look like success: the token accepted but its claims ignored (role re-derived
from the database — good design, record it), and the token rejected only by the gateway while the origin
accepts it (hit the origin host or a direct path). `alg:none` refused by a patched library is not the end: move
to weak secret, then confusion, then `kid`. **Prove** with the forged or tampered token and the privileged
response it returned, plus the exact signing command, so a reviewer can regenerate it.

## 5. OAuth / OIDC

**Fires.** `/authorize`, `/oauth`, `/callback`, `/sso`, `client_id=`, `redirect_uri=`, `response_type=`,
`code=`, `id_token=`, "Sign in with …".
**Detect — the redirect is where the code goes:**

```
https://target/cb                      exact, the control
https://target/cb/../evil              traversal after the registered prefix
https://target/cb?x=https://evil       parameter appended to an exact-match value
https://target/cb#@evil                fragment trick against a prefix matcher
https://target.evil.com/cb             suffix match on the registered host
https://evil.com/?target/cb            substring match
https://target/cb.evil.com             subdomain appended to a trusted prefix
http://target/cb                       scheme downgrade
```

Then the flow: **`state` missing or unvalidated** (drop it, replay it, use another session's); **code reuse**
(redeem the same code twice — the second must fail; a refresh issued from it is the proof); **implicit
`response_type=token`** where code flow was expected (the token lands in the fragment and in `Referer`); **PKCE
absent** on a public client (strip `code_challenge`, redeem); **scope escalation** (`scope=admin openid` on an
`openid`-only registration); **`prompt=none`** to mint an id_token without consent; token leakage in `Referer`.

**Pre-account takeover is its own rail.** Register at the IdP with an address that already exists at the target
but is unverified there; if the target links accounts by email without checking `email_verified` in the
id_token, you hold the victim's account. Test with an address we control that is already our **other** account —
a two-identity test, never a victim's. **Prove** with a code or token issued to a redirect we control, redeemed
for a session that is not ours; or an account merge that lands us in the other identity's account. Both
artefacts, plus the client registration that makes it a misconfiguration and not a policy.

## 6. Session and cookie

Checklist, one-line verdict each: `Secure`, `HttpOnly`, `SameSite` (`None` without `Secure` is a bug), `Path`, `Domain`.

- **Fixation**: set a session cookie we choose before login, log in, see whether the value survives.
- **Rotation**: the id must change at login, password change, role change and MFA step-up — compare before and
  after.
- **Logout invalidation**: keep the cookie, hit `/logout`, replay it. A 200 on an authenticated endpoint means
  logout was client-side. Same test on password change and "log out other devices".
- **Remember-me**: base64 of `user:hash`, a signed but non-expiring value, or a token that survives a password
  change. Decode it; try another identity's value.
- **Session in URL** (`;jsessionid=`, `?sid=`) leaks via `Referer`, logs and shared links; a JWT in
  `localStorage` plus any XSS is a theft primitive — record the chain even when the XSS is another skill's.

**Prove** with the cookie value before and after the event and the authenticated response that should have been
refused; for fixation, the attacker-chosen value authenticating as the other identity.

## 7. CSRF — mechanics live in `web-origin`

This class' interest in CSRF is which **identity** the forged action lands on; the token/method bypass ladder
and the browser primitive are in `web-origin` rail 2 (one home, no duplicate list here). The authz question
only: does the state change cross a boundary (A's cookie causes B's data to change, or a role escalation on our
own account)? With header auth this is not the class — record the negative and the reason.

## 8. Race conditions

**Fires.** A one-time or value-bearing action: redeem a coupon, apply a referral, withdraw, transfer, vote,
claim a reward, submit an order, accept an invitation, create a unique handle.

**Detect — the widest window first, then the tightest.**
1. **Sequential double-send** (widest window): two requests back to back. A second success proves no
   atomic check at all — the cheap version.
2. **Connection-reuse race**: 10–20 requests over one HTTP/1.1 keep-alive connection, released together.
3. **Last-byte synchronisation**: send every request's headers and body except the final byte, then
   release the last byte of all of them at once — the server processes them in the same millisecond.
   `race-the-web`, `turbo-intruder`, or a small script holding sockets open.
4. **Single-packet attack (HTTP/2)**: 20–30 requests multiplexed in one TCP packet via HTTP/2 frames;
   the strongest alignment available and the only reliable one against modern servers.

```
# shape, not a signature: N requests, one barrier, one action
for i in $(seq 1 15); do curl -s -H "Authorization: Bearer <A>" -X POST \
  -d '{"coupon":"SAVE50","order":<our own>}' https://h/api/coupon/redeem & done; wait
```

**Decide by what moved.** A balance credited twice · two coupons on one order · a withdrawal accepted twice ·
one invitation accepted twice · a limit of N exceeded · two handles for one name · a vote counted twice ·
one-time token redeemed twice. A correct implementation answers one 200 and N-1 `409`/`429`, or serialises
the writes — that is the control, and it must be recorded. A partial effect (credit doubled but only after
the 3rd burst) means the window is narrower: tighten the alignment before declaring it closed.

**Prove** with the final state read back through the product (balance, order total, coupon count) plus the count
of successful responses: the burst's responses are noise, the ledger is the evidence. Quote the alignment
method used, because "concurrent" with no method is not reproducible.

## 9. Business logic

**Fires.** Anything computing money, entitlement or approval: cart, checkout, coupon, wallet, subscription,
refund, invoice, approval workflow, quota.

- **Negative and zero**: `{"amount":-100}`, `{"quantity":0}`, `{"price":"-1"}`, `{"total":0}` on our own order.
  A credit that raises the balance is the proof.
- **Currency and unit**: switch the currency after the price is fixed (`USD` toward a weaker one, or an
  unsupported code that falls back), minor units where major are expected, `1e3`, rounding, strings where
  numbers are expected.
- **Quantity and stacking**: coupon stacking, a coupon on an already discounted line, reuse after cancellation,
  a referral credited to both sides repeatedly, a discount larger than the line.
- **Client-supplied truth**: `price`, `unit_price`, `discount`, `shipping`, `tax`, `total`, `plan_id`, `tier`,
  `is_free`, `trial_days` — anything the server does not overwrite from its own catalogue.
- **Step order and approval**: step 3 without step 2, `confirm` before `pay`, approving our own request,
  submitting as the approver, re-opening a closed request, editing the amount **after** approval, cancelling
  after fulfilment; and entitlement — a paid feature on a free-tier token, a limit checked only in the client, a
  download URL that outlives the subscription.

**Decide.** Follow the money and the state machine, not the endpoint's name; when a human approval sits in the
path, name it as a gate and run the bypass routes in `operator-protocol` before rating past the record you
proved. **Prove** with the ledger, order or entitlement as the product shows it, plus the requests that got
there — a 200 on a write is a step, the changed total is the finding.

## 10. Enumeration economics

Prefer ids the product hands you; a guessed id costs live requests and yields a weaker artefact than a printed one.

1. **Harvest first**: list endpoints with a large `limit`, exports, PDFs and receipts, email bodies and headers,
   notification feeds, share links, `Referer`, JS bundles and `__NEXT_DATA__`, GraphQL node lookups,
   `/sitemap.xml`, the mobile API (usually less protected), and our own object's audit tab.
2. **Derive second**: decode composite and base64 ids; regenerate time-ordered ids (UUIDv1, ULID) from a known
   timestamp; walk a bounded window around an id we hold.
3. **Brute last**, bounded, and only when the id is sequential and the object type is worth it. Stop at the first
   confirmed foreign object plus its control.
4. **An unobtainable id is a verdict, not a note.** It is a precondition **owned by the victim**: write it as
   such, name what would obtain it (a public listing, a leak primitive, a second tenant), and cap severity at
   what was proven — mechanism proven, data canary. Never spend a wave on a random UUIDv4 space; if a leak is the
   only route to another tenant's uuid, chase the leak first.

## 11. The coverage ledger for this class

One row per endpoint × object type × identity pair. A row missing these fields is not a verdict:

- **`actor`** — the identity that made the request, by our label (`A`, `B`, `anon`, `admin`), with role and
  tenant. "user" alone is not an actor.
- **technique** — `skill:web-access-control` plus the sub-class: `idor-path`, `idor-body`, `bfla-verb`,
  `forced-browse`, `mass-assign`, `jwt-alg-none`, `oauth-redirect`, `session-fixation`, `csrf-token`,
  `race-redeem`, `logic-price`.
- **`control`** — what the control was and what it returned: "B own token 200; A 200; anon 401; id 99999999
  404", in that order.
- **verdict** — `confirmed` (with the finding), `ruled_out`, or `needs_follow_up`; plus the re-open condition: a
  second tenant, a new export endpoint, a role we did not hold, a spec change.

**A `ruled_out` requires the request pair showing 401/403 from the wrong identity on the same object the owner
can read**, both stored in the traffic record and quoted in the row. "Tried a few ids, got nothing" is not a
verdict; "12 ids across 3 shapes, all 403; owner 200 on the same id; anon 401" is. Write the row in the step of
that cell's last request; a class left `todo` fails the round audit, and an exclusion needs a reason naming the
missing prerequisite.

## Tools

The traffic record is the evidence store; traffic search finds where an id, tenant id or role name already
appeared before you guess one. A two-session diffing proxy (Autorize-style) only flags candidates — each is
proven by the three-request packet. `jwt_tool` / `hashcat -m 16500` for tokens (decode by hand first), `ffuf -b
<cookie>` for a bounded id sweep, `curl` + `jq` for the proof pair and the two-identity body diff.

## Completion self-check

- [ ] Two identities exist, both ours, each with an owned object per tested type, recorded.
- [ ] Every confirmed finding carries the three-request packet: wrong identity 200, owner 200, and the anon 401
      or random-id 404 discriminator.
- [ ] Every object type on the surface was swept, not just the first that answered.
- [ ] Every write test touched only our own object; no stranger's record was modified or deleted.
- [ ] Every phone-ringing request is counted, paced and logged, and the count is in the finding.
- [ ] Each coverage row names the actor, the sub-class technique, the control and what it returned.
- [ ] Every `ruled_out` has its 401/403 pair from the wrong identity stored, not just asserted.
- [ ] No finding rests on a 200 alone: the object's bytes, or the changed state read back, is attached.
