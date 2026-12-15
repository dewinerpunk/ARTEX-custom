---
phase: "assess→exploit"
name: h1-framework-auth-bypass
description: Framework/routing-layer authorization bypass from disclosed reports: method override, Next.js Server-Action entry points, RPC action IDs.
---

# h1-framework-auth-bypass — HackerOne disclosed-report techniques (self-contained)

# Framework-Layer Authorization Bypass

Two primitives where the *framework's own request handling* runs before (or around) the app's
permission check, so the check never executes: HTTP method override vs. middleware ordering, and
Next.js Server Action IDs called without a session. Corpus coverage is uneven - method override is
present in the 12,559-body corpus (2.6% of hits below), Server Actions are absent from it entirely
(`--grep "server action|x-nextjs|Next-Action|nextjs"` returns 0), so the Server Action material is
distilled from a public writeup, not counted from reports.

## Primitive A - HTTP method override vs. middleware ordering

The mechanism: `Route::get('/p', ...)->middleware('auth')` registers a GET-only route. The request
arrives as `POST` with `X-HTTP-Method-Override: GET` (or `_method=GET` in the body).

1. The middleware chain evaluates the **real** verb, `POST`. It does not match the route's `GET`,
   so the route-scoped auth middleware is skipped.
2. Laravel (or the equivalent kernel) then applies the override; the router/controller dispatch sees
   `GET`.
3. The controller executes with **no auth middleware having run** and no identity check.

Delivery shapes, both usually accepted: header `X-HTTP-Method-Override: GET`, and body/query
`_method=GET`. Seen live on a Laravel API: `POST /api/front/models/{modelId}/thumbs` with the
header + `{"thumb":"base", ...csrf fields}` -> `200 []`, for both the caller's own model id and a
foreign one.

### Detection procedure (run ALL controls before believing it)

1. **Read the `Allow` header, not the status.** A `405` on `GET` proves nothing about which verb the
   route is registered for; if the response says `Allow: POST`, the GET-only theory is void (corpus
   206894 returns `Allow: POST, OPTIONS` with a `200`; corpus 3676308 shows a 405 body naming the
   supported verb: `"Method 'GET' is not supported"`).
2. **No-modifier control (the load-bearing step).** Send the identical request as plain `POST` with
   the same cookies, body and query. If plain `POST` returns the same status and body, the override
   changed nothing, the endpoint simply accepts POST, and there is no auth bypass to report.
3. **Validation-error oracle.** Send an empty/short body (`{}`). A controller-level validation error
   (seen live: `400 {"error":"Invalid input params","data":{"thumb":["thumb Feld wird benötigt"]}}`)
   proves the controller was reached, but not *why* - reach was already established by step 2.
4. **CSRF probe.** On session-bound endpoints a missing token returns the app's own CSRF error (seen
   live: `400 {"error":"CSRF token missed or incorrect"}` with no csrf fields). That proves the
   endpoint expects a session; combine with step 2 before calling it an auth bypass.
5. **Object-swap comparison (this is the finding).** Replay with a foreign object id and your own
   session. Identical success for own and foreign id = no ownership check = BOLA/IDOR. The auth-skip
   is the *reach*; the BOLA or the write is the *impact*.
6. **Enumerate the surface.** Count how many routes/controllers the same modifier reaches before
   choosing severity - a counted route-map sweep (507+ GET-only entries, 56 controllers reached for
   foreign users) is what turns a mechanism into an impact statement.

### Same primitive, other bug classes
- **CSRF / ATO.** Carrying `_method=post` inside an OAuth callback URL let a forged GET trigger a POST
  handler with no CSRF protection -> account takeover (corpus 423022, discourse, high, 88 votes).
  Rails-style forms use `_method=put` in the body (corpus 209004, 217358).
- **Cache poisoning.** A CDN in front of a host that accepts `x-http-method-override` let the attacker
  change the downstream method and poison cached objects for other users (corpus 1160407, gitlab, high).
- **Method as an access-control axis generally.** The verb is part of the resource identity on some
  servers (cache keys, WAF rules, route tables), so a verb the front door never sees is worth trying
  even when no framework override is involved.

## Primitive B - Next.js Server Actions with no permission check

A Server Action is a server function the browser can call by reference. The client receives an
action ID; the ID selects a function, it does **not** authorize the caller. Hiding the admin button
protects nothing.

### Entry point

    POST /<route> HTTP/2
    Host: <target>
    Accept: text/x-component
    Next-Action: <action-id>
    Content-Type: text/plain;charset=UTF-8

    <json-array-of-arguments>

Simple arguments travel as a JSON array; more complex ones use a different encoding, so the
browser's own request is the reference for route, ID and argument format. Action IDs observed in the
wild are 40- and 42-char lowercase hex - match `[0-9a-f]{40,}` so longer IDs are not cut short, but a
hex string is only a *lead* until the bundle shows it used as an action reference. Modern builds
generate encrypted/non-deterministic IDs and prune unused actions; **obfuscation is not
authorization**, and a reappearing-but-new ID after a deploy just means re-harvest.

### Discovery procedure
1. **Capture the real request.** Browse the App Router page and watch the network for a request
   carrying `Next-Action` - it yields ID, route and argument encoding together. Supporting clues:
   `self.__next_f` inside the HTML, responses with `Content-Type: text/x-component`, and files under
   `/_next/static/chunks/` (that path alone does not prove a page uses Server Actions).
2. **Map IDs to export names.** Read the chunk JS around each ID reference; names (`saveMedia`,
   `getUserName`, `getPresignedUrl`) tell you which business operation to attack. Paste
   `scripts/nextjs_action_harvester.js` into the page console (or run it through `browser_exec`'s
   `js(...)`) to list candidates - it is a starting point, not an inventory: lazy-loaded chunks and
   other bundle formats are missed, and the list needs refreshing after each deploy.
3. **Replay without a session.** Drop cookies and `Authorization` in Repeater, keep route, ID and
   argument shape. For a read-only, zero-argument action send `[]` first. **Never** blind-send empty
   args to actions whose name implies import, delete, sync, or email.

### Reading the response

| Response | What it means |
|---|---|
| `200` + React payload | Inspect the *result*. Numbered chunks (`0:`, `1:`) are protocol framing, not proof. |
| HTML or a redirect | Probably a page response / login flow / routing mismatch - re-check against the browser capture. |
| `500` / error digest | The call failed; check arguments. An error does not establish why. |
| `401` / `403` | Rejected. For authorization evidence, compare roles/ownership rather than noting the code. |

The proof is an **unauthorized result**: an anonymous caller reading private data or performing a
restricted operation. A status code, a visible ID, or a public function name is not enough.

### Three outcome shapes that paid
1. **Generic write -> identity -> admin API.** One action accepted a caller-chosen collection slug and
   a record body, and accepted sensitive fields including `enableAPIKey` and the API-key value. Chain:
   create the user (`{"collectionSlug":"users","toProcessData":[["new",{...}]],"useAsTitle":"email"}`),
   set `{"enableAPIKey":true,"apiKey":"<attacker-chosen>"}` on the returned id, then call the
   product's own API with `Authorization: users <key>` (recorded reach: `/api/users` 52 rows, one
   collection 172 contracts + 524 vendors, `/api/roles` 19, another 900+ internal records). The write
   alone was not the bug - the report had to show what the new identity could read.
2. **Read -> change -> upload.** 29 session-free actions on one page. Three bulk reads returned 18.5 /
   17.8 / 8.3 MB (16,000+ records); a media action returned 48 items plus their S3 URLs; a save action
   accepted 23 editable fields for any id taken from the read responses (write, then read back to
   confirm); and a presign action `getPresignedUrl(["poc.html","image"])` returned a signed URL for a
   dev bucket, usable with a plain `PUT`. Note: the `AKIA...` id inside a presigned URL is not an AWS
   secret key - the finding is that an anonymous caller could obtain upload permission at all.
3. **Over-returning lookups.** A lookup taking an email returned the full record (name, email,
   employer, UUID, timestamps) and an empty string or `%` wildcard returned a whole page of users;
   a second lookup whose page only needed "is this domain a partner + agency name" also returned the
   internal employee owning the partnership plus MSA status and expiry (14 domain probes -> 9 internal
   contacts). The extra fields *are* the impact when they are other people's PII or contract data.

### Authorization discipline while testing
- Understand an action before automating it; replayed writes must target records you control and be
  read back to prove the change (and the original state restored).
- Report hosts masked, and treat recorded action IDs as build-specific, non-transferable examples.
- For remediation wording and re-test: require identity + role/tenant/resource permission *inside* the
  action, parse only the fields the operation needs, return a deliberate shape, and scope upload
  permissions (path, content type, lifetime). Re-test by repeating the original request with no session
  and with an under-privileged user, and confirm both denial and that no data changed.

## Query recipes (verified against the corpus)
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "X-HTTP-Method-Override|_method=|method override" --limit 8
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "Method Not Allowed|allow: (post|get)" --limit 6
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "laravel" --limit 6
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "server action|x-nextjs|Next-Action|nextjs"   # 0 hits by design

## Pitfalls
- **The override request succeeding is the weakest possible evidence.** Without the plain-POST control
  (Primitive A step 2) a `200` just means the route accepts POST. A live first run of this exact
  pattern was a false positive for that reason - see the control-run pitfall in `references/access-control.md`.
- A `405` on one verb is not a method restriction; read `Allow`. Never theorise about method-override or
  middleware ordering before reading it.
- Reach is not impact: in the counted sweep, 55 of the 56 controllers reached by skipping middleware were
  stopped by a controller-level ownership check. File the one without the check (and count the rest as
  context), not the mechanism.
- Server Action IDs are per-build and are being made non-deterministic; a stale ID list and a "no results"
  harvester both mean re-harvest, not "no bug".
- Validate what a `200 []`-style response actually changed. Preference-setting endpoints and no-op
  confirmations prove reach, not data impact.
- Never carry a target host, action ID, or victim identifier out of a source report or writeup into your
  own testing - only the technique transfers.

