---
phase: "all"
name: high-impact-only
description: "Invoke at the start of every hunt round and again the moment a candidate appears. It turns a broad class rail into a High/Critical-only hunt: choose which classes can pay here, reject the ones whose outcome needs an admin, a victim action or access you cannot get, then drive the candidate through gate naming, the seven bypass routes, honest re-rating and a gate-passing report in the same wave. Not a recon skill and not a replacement for the class skills (sqli, idor, business logic) — it decides what is worth spending an intent on and what happens after a hit."
---

# High-impact only

A round that closes ten clean cells and ships one Medium is a failed round. The unit of success is a
finding whose **proven** outcome an attacker acts on: money moved, an account taken over, another
person's object read or written, or bulk personal data. Everything else is a lead.

## 1. Pick the class that can pay on this host

Rank candidates by the outcome they can reach, not by how easy they are to test:

| tier | outcome | classes that typically reach it |
|---|---|---|
| A | money moves, settlement changes, balance or limit altered | token-economy-and-payment-flows, business-logic-payments, race-condition, mass-assignment |
| A | another identity is taken over | account-takeover, oauth-misconfiguration, json-web-token, auth-flows, hunt-mfa-bypass, hunt-session |
| A | another person's object is read or written | access-control (BOLA/BFLA), power-pages-object-auth, hunt-shadow-api |
| A | bulk personal data or secrets exposed | info-disclosure-secrets, hunt-cloud-misconfig, hunt-source-leak |
| B | server-side execution or internal reach | hunt-sqli, hunt-ssrf, hunt-file-upload, command injection, deserialization |
| C | client-side or metadata | xss, clickjacking, cors, headers — only when chained into tier A |

Do tier A first, in both phases. A tier-C class earns an intent only if you can name the tier-A outcome
it chains into ("self-XSS into the merchant console session" is a chain; "missing header" is not).

## 2. The rejection test (write it before spending the intent)

For every class ask one question:

> Can I demonstrate the attacker's outcome end to end, today, with only what an anonymous visitor or
> our own two test identities can hold?

If the answer is no because the chain needs **an operator/admin to approve**, **a victim to click**, **a
secret we cannot obtain**, or **infrastructure we cannot reach**, then:

- close the cell `x` with that one-line reason in the ledger, and
- do not spend a second intent on it this round.

An unprovable Medium is out of play. A false Critical is worse than no report: it burns triager trust
and the next report from this account is read with suspicion.

## 3. When a candidate appears — the same-wave ladder

Do not queue any of this for "after the mapping". Work it now:

1. **Pair + control.** One recorded request that shows the effect, one control that shows the difference
   (the same request without the manipulated field, or from the other identity). No pair, no finding.
2. **Name the gate.** One sentence with its owner: "needs the merchant's approval", "needs a victim's
   GUID", "needs the payment in a transition state". If you cannot name it, you have not found the
   boundary yet.
3. **Run the seven routes**, one request each, cheapest first:
   (a) is the check server-side or only in the client; (b) can the field the gate reads be written by us;
   (c) can the subject the gate sees differ from the subject the outcome uses (cheap object approved,
   expensive one provisioned); (d) can the gate be satisfied with an object we own; (e) is there a
   parallel route to the same outcome (another endpoint, the workflow trigger, the API behind the page);
   (f) does the reviewer read a different copy of the data than the consumer acts on; (g) can we act
   between the gate and its consumer — swap the object or the value after approval.
4. **Re-rate from what was proved.** Each link of the chain is `proven`, `unproven` or `absent`. Severity
   never sits above the highest proven link. An approval nobody observed is `unproven`, not `none`.
5. **Skeleton and gate in the same wave.** Write `report.md` from the standard (title, summary, affected
   scope, the request, feature and purpose, how the bug exists, severity, preconditions/variables,
   reproduction with the actor per step, evidence with sha256, impact counted, chain table, root cause,
   remediation, limits), then `python3 tools/report_gate.py --strict report.md` must PASS before you call
   it a finding. A report whose numbers you did not re-measure is not sendable.

## 4. Two phases, one matrix

`anon` first: it is the cheapest proof and it survives triage best because it needs nothing from the
victim. Then `auth` with the identities the task carries: the same class re-run as the second identity is
where BOLA, BFLA and ATO actually show. A class tested in one phase is half a cell.

## 5. Carry-over discipline

Every artifact, credential, confirmed fact and closed cell from earlier rounds is already in the task.
Consume it. Re-extracting a surface that was mapped last round, or re-finding a bug that is already on the
panel, is the most expensive way to produce nothing — one intent on new surface beats three on old.

## 6. Anti-patterns that cost us rounds

- Reporting nine steps of one defect as nine findings. One root cause, one report, the steps inside it.
- Re-testing a host that already carries the finding; bind the traffic or escalate the chain instead.
- Calling a state write a payout. A 302 into a "completed" field proves the write, not the money.
- Closing a round with the rail open and no verdicts. Every open class ends `c`, `F`, `b` or `x`.
- Loading this skill and then hunting tier-C surface. The skill is a filter, not a preface.
