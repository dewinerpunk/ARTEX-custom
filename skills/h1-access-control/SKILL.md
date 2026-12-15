---
phase: "assess→exploit"
name: h1-access-control
description: IDOR/BOLA/BFLA access-control techniques from disclosed reports: object id discovery, role swaps, cache-mediated leaks.
---

# h1-access-control — HackerOne disclosed-report techniques (self-contained)

# Access Control / IDOR / Privilege Escalation

Corpus: 1,394 reports - 19.9% paid, median $500, mean $1,807, max $35,000. Severity mix:
medium 486, high 296, low 273, critical 152. Loudest programs: nextcloud 122, deptofdefense
103, shopify 92, security 76, gitlab 63. This is the highest-earning *practical* class for a
web hunter: cheap to test, and escalates cleanly to Critical when it crosses a tenant or role.

## Signals inside the corpus (share of the 1,394)
- `admin` appears in 20.0% - the interesting endpoints cluster near admin/management surfaces.
- `role|permission` 18.2% - role transitions and permission toggles are prime targets.
- `invite|member` 13.7% - invite/join flows trust attacker-supplied org/team ids.
- `delet` 12.0%, `bypass` 12.0% - destructive verbs and requirement bypasses.
- `api/v1|v2` 6.5%, `graphql` 4.4%, `tenant|organization|workspace` 5.8%, `export|csv` 2.7%.

## How the bugs actually look
- Change one numeric id in a request and get someone else's object: `/php/client_manage_handler`
  with `photo_ids` deleted other stores' images (report 404797, $600). "No check for res_id or
  ownership" is the whole finding - but the paying detail was that it was a destructive verb.
- Statistics/metrics endpoints: `app.mopub.com/web-client/api/orders/stats/query` leaked other
  users' order statistics by editing one field (544329). Analytics endpoints are under-tested.
- Privilege transition through a feature, not a role field: import/create features assign
  server-side templates (GitLab `Projects::CreateService`, 446585, $11,000) and "install a
  package" build steps ran as root (semmle workers, 692603, $1,500).
- Requirement bypass: enforcing 2FA only on the main submission form left the embedded
  submission form unguarded (418767, $10,000). Any requirement enforced in ONE code path is
  worth finding the second path for (API, mobile, embedded, legacy, v1 endpoint).
- Ownership "by assumption": a coworker's public Google Calendar exposed internal meetings -
  the fix was a permission default, the report still paid $1,000 (489284).

## Testing recipe
1. Make two accounts in different tenants/roles. Record every id you own (numeric, uuid,
   `gid://`, base64 of an id, slugs).
2. Replay each request of account A with account B's session and A's object ids - one variable
   at a time. Cover GET *and* the mutating verbs (POST/PUT/PATCH/DELETE); read-only access is
   Low, write/delete is High.
3. Hunt the alternate code paths for the same feature: mobile app API, `/v1/` vs current,
   GraphQL (`node(id:)`, mutations, introspection), export/CSV/PDF jobs, invitation and
   share-link flows, webhook/callback configs.
4. Try id substitution where the id is *derived*: sequential ids, timestamps, ids leaked in
   responses, `Download as .zip`/CSV exports that include hidden columns.
5. Check the threshold: does the same request work with the object id of a user in a different
   organization, or with a role you do not hold? That difference is the severity.

## Escalation ladder (what moves a report up a rating)
read other's object (Low/Medium) -> PII or financial data (High) -> cross-tenant or role
escalation (High/Critical) -> write/delete at scale (Critical) -> admin/tenant takeover or
code execution (Critical).

## Cache-mediated credential disclosure (a high-yield sub-class)
An owner-scoped endpoint that answers `403` without a session can still disclose the owner's
credential if a cache sits in front of the service and keys on the URL alone. Signals, all read from
response headers: an intermittent `200`/`403` mix rather than a deterministic answer; `x-cache-status:
STALE` (or `HIT`/`Age:`) on a response that itself declares `Cache-Control: no-cache`; and a
`x-backend`/`Server` value naming the specific upstream service. Test it by probing *unauthenticated*
repeatedly (40+ times, sequentially and concurrently) and diffing what comes back against a value the
authenticated session was just issued. Distinguish "cache of a stable secret" from "minted per call" by
calling the endpoint authenticated ~10 times and counting distinct values. Sweep the neighbouring
owner-scoped endpoints the same way to find out whether it is one route or a class.

**Before you believe a hit, kill these three false positives** (each one fooled a first run):
1. `ipHash`/`ip`/geo/country fields are derived from YOUR address - two sessions on one host are
   *supposed* to share them; they are not credential material.
2. Comparing `str(value)` makes `null == null` look like a shared cached object - skip null/empty.
3. An anonymous caller legitimately receives its **own** guest `csrfToken`/`sessionHash`/websocket
   token. "The anonymous response contains credentials" is the normal case; the only meaningful test is
   whether it carries a value a *named* session was just issued (fingerprint both, intersect).
Also: body-byte comparison is useless on config endpoints (fresh csrf/tab/guest values per call) - use
credential field fingerprints. Correct negative signal: `Cache-Control: no-cache` +
`x-cache-status: BYPASS/MISS` + `cf-cache-status: DYNAMIC` on every session-bearing route, with the
only `HIT` on a credential-free public route.

**Re-check the finding's own endpoint before re-reporting it.** A stale-cache credential leak can be
fixed under you: on the same target, an owner endpoint that once leaked went to 6/6 `403` for anonymous
callers with a `no-cache` response and a freshly minted value on each authenticated call - i.e. the
mechanism was gone and the finding needed marking remediated, not re-testing.

## Impact phrasing that worked
- "Any authenticated user can read/delete any other user's <object> by changing <field>."
- Name the blast radius: tenants affected, records exposed, action possible without victim
  interaction.
- If you only proved a read, say exactly which data and why it is sensitive - paid reports that
  oversold a read got downgraded.

## Query recipes (through the `terminal` tool)
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Insecure Direct Object Reference" --min-votes 30
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "graphql" --weakness "Improper Access Control" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "delete" --weakness "Privilege Escalation" --limit 10

## Pitfalls
- **A route→redirect decision endpoint is a negative until you show reflection.** Endpoints like
  `/route-access?pathname=`, `canActivate`, `resolve`, `route-info` return the router's answer
  (`{"status":302,"redirect":"/become-a-model"}`) and the SPA raises a `RedirectError(redirectUrl)`
  from it, so the open-redirect test is: does an attacker-shaped `pathname` (`//evil.tld`,
  `https://evil.tld`, `/\evil.tld`, `%2f%2f`, CRLF, `javascript:`) reach the `redirect` value? If the
  table is static, identical for a cookie-free request and for a privileged session, and every probe
  returns "no redirect" (204) or a WAF block, it is informational only - capture the few routes it
  does redirect and move on. Record it as a negative rather than filing it.
- **A 405 is not evidence of a method restriction — read the `Allow` header.** A GET-only theory built
  on `405 Method Not Allowed` is void if the response says `Allow: POST`: the route is registered for
  that other verb, and `GET` was simply the wrong method. Never theorise about method-override or
  auth-middleware ordering before reading `Allow`.
- **Always run the no-trick control before claiming a request modifier did something.** A
  method-override / `_method` / header-swap "auth bypass" must be shown to fail *without* the modifier.
  If the plain request returns the same status and body, the modifier is inert and the finding is a
  false positive (seen live: `POST` + `X-HTTP-Method-Override: GET` → `200 []`, and the plain `POST`
  also → `200 []`; the "GET-only route" returned 405 to `GET` because it was POST-registered).
  Repeatability of a wrong explanation is still a wrong explanation. Full probe set + verdicts:
  `references/framework-auth-bypass.md`, or run `scripts/method_override_probe.py` through the
  `terminal` tool to get all five probes and the verdict in one shot.
- **When a reach is credential-free, test it with credentials first.** "Reached the controller with no
  session" often degrades once a valid parameter set is supplied — validation runs *before* the
  controller's own guards, so a field-name-error response proves reach but not action. Supply the real
  enum/values and see if a gate appears (seen live: a KYC webhook returned field-validation errors
  unauthenticated, then `403 only available on non-production environments` once given valid values).
- **A missing CSRF token is only a finding if a browser can deliver it.** Check, in order: does the
  route accept `POST` (a form cannot send PUT/DELETE); does it parse
  `application/x-www-form-urlencoded`; and is there any `Access-Control-Allow-Origin` for a preflight?
  JSON bodies are commonly CSRF-exempt *by design* precisely because cross-site JSON needs a preflight.
- Duplicates are dense here; check the feature's history before assuming first report.
- A rate-limit finding is not an access-control finding - different class, different severity.
- "I changed the id and my own data came back" is not a finding. Prove a boundary: another
  user, another tenant, or a role you do not have.
- 2,254 of 12,559 reports have a `bounty_amount`; absence means undisclosed, not unpaid.
- Some reports blank asset identifiers with block characters - the technique transfers, the
  target does not.

