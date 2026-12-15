---
phase: "assess→exploit"
name: access-control
description: 'Invoke this skill when testing object-level or function-level authorization on an authorized target: IDOR/BOLA on wallet, card, transaction, invoice, payment, loan, order, case or account objects; BFLA on admin/merchant/invite/export routes; two-identity replay, id shapes and alternate code paths, and cache-mediated credential disclosure. Not for recon and not for JWT mechanics (api-security) — this is the object boundary test those surfaces feed.'
---
# Access Control — IDOR, BOLA, BFLA

Object-level and function-level authorization testing. This skill is for an authorized engagement
only, and it is the highest-value practical class on most web estates: cheap to test, and it escalates
cleanly when it crosses a tenant or a role.

Distilled from `kb/cards/classes/access-control.md` and the disclosed-report playbook
(`hackerone/references/access-control.md`); the corpus behind it is 1,394 reports, 19.9 % paid,
median $500. Use it after `api-recon` has produced the surface, and alongside `api-security`
(which covers the JWT/OAuth mechanics this skill then applies to an object).

## Boundaries (hard)

- Only in-scope hosts and only identities the task owns (two accounts, two roles, or an operator-supplied
  session). Never test a real customer's object with someone else's account.
- Proof is a cross-object **read or write** with a replayable request/response pair. A 401/403 is not a
  negative until it has been tried with two identities, on both the read and the mutating verb, and on
  the alternate code paths in Phase 3.
- Mutating verbs need the finding's own mechanism and the smallest request that demonstrates it: create
  the object yourself, prove one cross-entity swap, restore where reversible, record every touched id.
  No bulk enumeration, no deletes at scale, no data export.
- Registration/OTP that triggers an SMS: `ask_operator` once with the exact step. Never self-register
  and never guess an identity.

## Phase 0 — build the object model (static first)

From the endpoint map, bundles/docs and any recorded traffic, list every request that carries an
object reference in path, query or body. For each, record: endpoint, verb, id field name, id shape
(numeric / uuid / base64 / slug / composite / opaque token such as `paymentToken`, handoff or invite
code), object family (wallet, card, transaction, invoice, loan, order, case/entity, registration,
document, user), and whether the verb reads or mutates.

Cheap signals to rank the list: `admin|manage|role|permission|invite|member|export|csv` in paths, and
any endpoint whose id is server-derived but accepted from the client.

## Phase 1 — two identities

Create or obtain two accounts that differ in **owner and role** (different tenant/org is ideal; a
normal user vs a merchant/admin is the fallback) and one unauthenticated context. Record every object
id each identity owns. Sessions arrive as cookies or bearer tokens; keep them out of the fact text
("session A/B"), store them in the task credentials if the platform offers it.

## Phase 2 — the replay matrix (the core)

For each endpoint from Phase 0, run the same request with one variable changed:

| # | session | object id | expected | proves |
|---|---------|-----------|----------|--------|
| 1 | A | A's | 200 | control |
| 2 | A | B's | 200 = BOLA | horizontal |
| 3 | B | A's | 200 = BOLA | horizontal, both ways |
| 4 | none | B's | 200 = missing auth | vertical |
| 5 | low role | admin's | 200 = BFLA | function level |

Cover GET **and** the mutating verbs the endpoint actually registers (read the `Allow` header; POST/PUT/
PATCH/DELETE). Run the matrix on the read path and, when it hits, on the write path — write is a higher
severity. Count the result: "3 of 40 enumerated ids returned another user's rows; 37 rejected" is a
measurement; "the endpoint is vulnerable" is a claim.

## Phase 3 — derived ids and alternate code paths

- **Derived ids**: sequential integers, timestamps, ids leaked in other responses, base64 of a
  predictable value, `gid://`/composite forms, export downloads that include hidden columns.
- **Alternate paths for the same feature** (a requirement enforced in one code path is the classic):
  mobile app API, legacy `/v1/` vs current, GraphQL (`node(id:)`, mutations, introspection), export/CSV/
  PDF jobs, invitation and share-link flows, webhook/callback configuration, portal vs API for the same
  record.
- **Function-level**: a standard user calling invitation, role-change, billing or admin routes; an
  admin route reachable at a sibling prefix or with a different verb.

## Phase 4 — cache-mediated credential disclosure (a high-yield sub-class)

An owner-scoped endpoint behind a cache can return another owner's credential even when it answers 403
without a session. Read the response headers: an intermittent 200/403 mix, `x-cache-status: STALE|HIT`
with `Cache-Control: no-cache`, an `x-backend` naming the upstream. Probe unauthenticated 40+ times
(sequentially and concurrently), fingerprint the credential fields the authenticated session was just
issued, and intersect. Kill the three false positives before believing it: (1) IP/geo fields are
derived from the caller; (2) `null == null` is not a match; (3) an anonymous guest token is its own
credential, not the named session's. Re-check the endpoint at report time: a fixed cache still looks
like a leak in old notes.

## Phase 5 — escalation and proof

Ladder: read another's object (Low/Medium) → PII or financial data (High) → cross-tenant or role
escalation (High/Critical) → write/delete at scale (Critical) → admin/tenant takeover (Critical).
State the blast radius (tenants, records, actions without victim interaction) and name what the defense
actually blocked. If only a read is proven, say exactly which fields and why they are sensitive; do not
oversell a read.

## Pitfalls that produced false positives

- **405 is not a method restriction** — read `Allow`. A GET-only theory built on 405 dies if it says
  `Allow: POST`.
- **Run the no-trick control** before claiming a request modifier (method override, header swap) did
  anything; if the plain request behaves the same, the modifier is inert.
- **A credential-free reach may degrade with real values**: field validation runs before the guard, so
  "reached the controller" is not action. Supply the real enum/values and see whether a gate appears.
- **A missing CSRF token is only a finding if a browser can deliver it** (form-encodable POST, no
  preflight requirement).
- **"I changed the id and my own data came back" is not a finding.** Prove a boundary or record a
  precise negative.
- Check for a duplicate finding on the same endpoint, parameter and privilege level before reporting;
  a genuinely different entry point or role is a separate finding.

## Recording (mandatory)

- `insert_assets` for any endpoint/param discovered by this skill.
- `record_fact` after each phase: object model, matrix result, escalation. Include the count, the
  identity contexts (A/B/anonymous) and one verbatim request/response line each.
- `report_finding` only with two identities and a replayable pair; fill counterevidence with the
  variants that were rejected.
- `record_coverage` per endpoint family with outcome `reported`, `no_issue_found`, `ruled_out` or
  `needs_follow_up`. A single 401 with no second identity is **`needs_follow_up`**, never
  `no_issue_found`.
- Name the skill and phase in the fact detail, e.g. "skill access-control, phase 2 matrix".

## Definition of done

Every object endpoint from Phase 0 has a matrix row for each verb it registers and each identity
context; every "clean" verdict names the identity pair and the response that proved it; every
"blocked" verdict names the missing prerequisite (no second account, no valid object token, no role).
