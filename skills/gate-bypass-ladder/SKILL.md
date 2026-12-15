---
phase: "exploit"
name: gate-bypass-ladder
description: 'Invoke when a finding stops at a gate — a login, an approval, an entitlement check, a signature, a "done" stage — and before you accept that ceiling: name the gate and its owner in one sentence, then run the seven bypass routes cheapest first (client-side only, field you can write, subject swap, own-object satisfaction, parallel route, reviewer/consumer divergence, action between approval and use). Use when a bug is real but blocked, when severity depends on passing a human or a state transition, or when a test says "requires a merchant account" and stops. Ends with either the escalated finding or the failed routes written down as coverage.'
sources: hackerone_corpus, operator_experience
---
# Gate-bypass ladder — name the gate, then attack it seven ways

A finding that stops at a gate is not finished; it is a finding with a named boundary. Write the
boundary down before testing anything else:

    Gate: <one sentence>            e.g. "an operator must approve the receipt before payout"
    Owner: <who enforces it>        e.g. "the product's review queue", "the PSP", "the victim"

If you cannot name the gate in one sentence with an owner, you have not found the boundary yet — you
found a 403.

## The seven routes, cheapest first

Run them in order, one request per route, and record the answer to each.

1. **Server or client?** Is the check enforced by the server at all, or by the SPA/JS that simply does
   not render the control? Replay the request the UI would send after the gate with a tool that ignores
   the UI. A 200 here retires the gate entirely.
2. **Is the gating field writable by us?** The stage, the status, the amount, the verified flag, the
   package id. Try the field the check reads, in the create *and* in the update, in body and in query.
3. **Does the gate see a different subject than the outcome uses?** A cheap object shown to the reviewer
   and an expensive one provisioned; order A approved, order B delivered; a reference id checked while
   the amount comes from the body.
4. **Can the gate be satisfied with something we own?** Our own record, our own account, our own
   payment, our own uploaded file — if the gate is satisfied and the *outcome* crosses to another
   subject, the gate is bypassed by construction.
5. **Is there a parallel route to the same outcome?** Another endpoint, the workflow trigger, the mobile
   API behind the same page, the export, the webhook. Enumerate from the route space, not from the UI.
6. **Does the reviewer read a different copy of the data than the consumer acts on?** A report view vs
   the record, a cache, a lookup by id vs a join, a stored snapshot vs a live read. Write in one place,
   have the consumer read another.
7. **Can we act between the gate and its consumer?** Swap the object or the value after approval and
   before fulfilment; re-post the accepted request with different content; replay an approved token on a
   second object.

## Recording the result

For every route: the exact request, the response status and the field that moves the oracle, and a
verdict `bypassed` / `closed` / `not-tested (reason)`.

- `bypassed` → this is now the escalated finding. Re-rate from the outcome, not from the mechanism that
  came before the gate.
- every route closed → ship the proven ceiling with `Gate: …` in Limits and the seven rows listed. That
  list is real coverage: the next agent does not repeat it.
- `not-tested` → say why (no account, no SMS budget left, target rate-limited) and stop; never guess.

## Traps

- A 302 is not a bypass; follow it and diff the body.
- A stored field is not an outcome; whoever reads that field next must be identified, and if a human
  reads it, the human is the gate (route 3 and 6 are your only real options then).
- A gate that "should not apply" to your test account is still a gate; test with an account the rule
  treats normally.
- Never force a conclusion. If the gate holds, the finding is the smaller true thing — that is a result,
  not a failure.
