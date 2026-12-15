---
phase: "report"
name: impact-chain
description: 'Invoke after a class skill produces a hit and before it is reported: turn the observed behaviour into the strongest impact the evidence actually supports — enumeration to data, disclosure to credential, read to write, write to account takeover — one hop at a time, each hop with its own recorded request/response, and stop at the last hop that is proven. Use whenever a finding looks "low" and whenever a triager could reasonably call it informational.'
sources: hackerone_corpus, operator_experience
---
# Impact chain — one hop at a time, stop at the proof

A finding is worth what it reaches, not what it exposes. An unauthenticated read of a payment object is
medium alone; the same read plus a transition endpoint plus a pre-verify record is a money bug. The job
is to walk the chain and stop exactly where the evidence stops.

## The ladder (each rung needs its own recorded pair)

| rung | from | to | what must be recorded |
|---|---|---|---|
| 1 | reflection / error text | internal names, versions, stack | the full body, the header set |
| 2 | object read | object *class* read (all users, all tenants) | 2 objects you own + 1 you do not, counted |
| 3 | object read | credential / secret material | the field name and the value class, never the secret itself |
| 4 | read | write (same object) | the mutating request, the before/after read |
| 5 | write | role or tenant escalation | the privileged action performed as the low identity |
| 6 | escalation | account takeover / money movement | the exact end state, one account, restored where possible |

Rules:

- **Prove each hop before attempting the next.** A gap in the chain is where triage rejects the report.
- **Do not jump to rung 6.** Money movement and real refunds are out of bounds; demonstrate the
  reachable state machine and its precondition instead, and say so.
- **Count, don't enumerate.** "1 of 1 held GUIDs returned the record; 0 of 1 random GUIDs did" beats
  "could enumerate all records". Never harvest a corpus of third-party data.
- **State the precondition honestly** and score both ends: what it is with the precondition, and what
  it becomes without it.
- **Stop when a hop is not provable.** Record the exact request that failed and the reason; that
  becomes the "Limits" section, and the finding keeps the rung already proven.

## Checklist before leaving this skill

- [ ] The strongest proven rung is named, with its request/response pair.
- [ ] Every unproven hop is listed as a limit with the request tried, not as a guess.
- [ ] The impact paragraph counts something (records, fields, ids) instead of describing a possibility.
- [ ] The severity matches the proven rung; the higher score and its condition are stated.
- [ ] Nothing outside the task scope or the engagement's test accounts was touched.

Then hand to `report-standard` and pass the gate.
