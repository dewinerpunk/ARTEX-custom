---
phase: "recon"
name: asset-programme
description: "Invoke this skill when a task targets one asset (host:port / web service) for a full pass, especially a continuation round. Defines the phase order (surface map, auth/session, object access, function access, business logic, injection, upload/SSRF, payment arithmetic, client/transport), the persisted ledger that makes the next round start where this one stopped, the evidence bar for a claim, the prerequisite-class escalation ladder, and the cost discipline that stops a round from burning its budget on one region."
---

# One asset, one programme — phases, ledger, escalation

A round that starts with a fresh brief re-maps what is already mapped. This skill makes every round a
continuation: the same phase order, a ledger written as you go, and a hand-off that the successor can
read.

## 1. Phase order (never reorder without a recorded reason)

1. **Surface map** — every route, parameter, bundle, source map, auth wall and error shape, per
   identity (anonymous and authenticated). Save it before testing anything.
2. **Auth and session** — login, logout, CSRF on state changes, cookie flags, password reset, OTP
   flow, MFA bypass, account enumeration (bounded sample only).
3. **Object access** — IDOR/BOLA read and write on every object reference: GUIDs, numeric ids,
   attachments, notes, files.
4. **Function access** — who may call what: every form, action and API route tried with no session,
   with the owner's session, and with a second identity.
5. **Business logic** — price derivation, workflow stages, receipt and approval flags, coupons,
   credit arithmetic, duplicates and replays.
6. **Injection** — SQL/NoSQL, template, header/host, log, XPath. Error-based and time-based per input.
7. **Upload and SSRF** — file type/extension bypass, stored XSS via upload, URL-fetch fields, callback
   registration, renderers.
8. **Payment arithmetic** — amount, currency, rounding, zero/negative, verify/settle replay. Reach
   only: never move real money.
9. **Client and transport** — cache deception/poisoning, CORS, CSP, clickjacking, HSTS, open redirect,
   token leakage in bundles.

A class is closed only by a recorded negative that names the exact request tested. "Nothing found" is
not a closure.

## 2. The ledger (write it while you work, not at the end)

Per asset, keep one line per cell: `host | class | identity | status | evidence-path | note`, plus:

- **prerequisite table** — for every claim, each variable: what it is, whose it is, how the attacker
  obtains it, whether that is proven, and what happens without it.
- **counted writes** — one line per record the round created or modified, with the restore.
- **pacing log** — every request that can ring a phone or send a code: time, identity, target, count
  (cap: 3 per identity per session, at least 30 s apart).

At hand-off, the ledger *is* the deliverable: a successor must be able to read "closed, evidence" and
"next open cells" without asking anything.

## 3. Evidence bar

A claim ships with:

- the request and the response, recorded (proxy journal, HAR, or the panel's own traffic binding);
- **one control** — the same request without the thing being tested, or from a third identity showing
  the difference;
- **one variant** — the same request with the thing changed, showing the oracle move;
- the read-back that proves the server persisted it (a second, fresh session);
- the restore, if the round wrote anything.

A status code alone is never proof. The *difference* between control and variant is proof.

## 4. Escalation ladder

Grade every finding by **what the attacker must already hold**:

- **P0** — nothing: an anonymous caller, the public catalogue, a record they created themselves.
  Push it to the farthest safe rung (terminal state, the record's own downstream consequence) and
  report it.
- **P1** — a value obtainable with bounded, measurable effort (an enumeration priced by a paced
  sample, a self-registered account). Measure the cost; report the cost, never a sweep claim.
- **P2** — a value from somewhere else (another tenant's id with no oracle, a state only someone else
  can set, an on-path position). State the ceiling and the missing variable; never write "the
  attacker just needs X".

Escalate by chaining, not by adjectives: combine sibling defects that a single attacker can reach in
one flow (create → accept → advance → complete) and report the union once, with the extra rungs as
steps. Mark the individual findings duplicates of that chain.

## 5. Cost discipline

- Retire a region after ~10 intents with no new evidence; record the negative and move to the next
  cell.
- One order/record per pass, reused across steps, restored at the end.
- A long page that intermittently answers `504 upstream request timeout` is retried (the edge is
  flaky, not the target's answer): retry the same request, do not conclude "down".
- If the budget or the deadline is close, stop and write the ledger: a clean hand-off is worth more
  than one more unverified page.

## 6. Hand-off format

```
ASSET: <host>   ROUND: <n>   IDENTITY: anon | <account>
CLOSED: <class/identity=status (evidence-path)> ...
NEXT:   <class/identity> ... (ordered)
PREREQ: <variable | whose | obtainable? | proven?> ...
OPEN QUESTIONS: <what only the operator can answer>
```
