---
phase: "assess→exploit"
name: business-logic-payments
description: 'Invoke this skill when testing money-handling logic on an authorized target: amount, currency, fee, discount, limit and eligibility fields; signed or server-issued payment payloads; multi-step checkout, refill and order state machines; idempotency and replay; sibling API versions and async workers; refund, chargeback and payout flows. Not for object-level authorization (access-control) or JWT/OAuth mechanics (api-security).'
---
# Business Logic — amount, currency, limit and payment flows

Logic bugs live where the server trusts a number, a sequence, or a state the client should not own.
On a payments estate they are the highest-severity cheap bugs: often one request, no auth bypass needed.

Distilled from `kb/cards/classes/business-logic.md` (1,568 reports, 17.0 % paid, median $500),
`kb/cards/classes/business-logic-errors.md`, `kb/cards/classes/hidden-parameters.md`, and
`hackerone/references/business-logic.md` + `token-economy-and-payment-flows.md`. Use it after
`api-recon` produced the routes and `access-control` mapped the objects.

## Boundaries (hard)

- **No real money.** Never complete a live payment, refund, top-up or payout. Test only in the
  documented sandbox, with test cards/merchant credentials, or stop at the last step before money moves
  and report the reachable-but-unproven state honestly.
- A money bug is only a finding with a **replayable request/response pair** and the before/after amount
  or state. "It looked like it might" is not a finding.
- Mutating tests are single-shot: one tampered request, one object, restore where reversible, record
  every touched id. No bulk, no loops that could move real balance.
- Amount/balance numbers in evidence are the proof; never paste a real customer's transaction, card or
  balance. Test-account ids only.

## Phase 0 — map the money contract (client first)

Read the shipped JS/bundle and the documented merchant API for the purchase/checkout layer. For each
money operation list: endpoint, verb, the fields that carry **value** (`amount`, `price`, `total`,
`fee`, `commission`, `discount`, `currency`, `quantity`, `limit`, `min`, `max`), the fields that carry
**identity** (`userId`, `merchantId`, `recipient`, `account`), and which of them the **server issued**
(a signed digest, a server-built payload, a payment token) versus which the client authors.

The bug shape to hunt: a server-issued object the client can edit, or a value the server re-derives on
one path and trusts on another.

Also record the status-code vocabulary on the happy path (signature mismatch, price mismatch,
eligibility, insufficient funds) — that mapping is the oracle for every later test.

## Phase 1 — the one-field tamper matrix (the core)

Change exactly one field per request, keep everything else (including any signature) as issued:

| field | values to try | what a 200 proves |
|---|---|---|
| `amount` / `total` / `price` | 0, 0.01, 1, x100, negative | server trusts client amount |
| `currency` | swap to a cheaper/zero-decimal one | conversion or rounding bypass |
| `quantity` | negative, zero, huge | negative-quantity credit |
| `fee` / `commission` / `discount` | 0, negative, >100 %, own merchant id | fee or split manipulation |
| `userId` / `recipient` / `account` | second owned account, then a ghost id | money-order primitive (highest) |
| `productId` / `plan` / `level` | other tier, unlisted id | entitlement escalation by price |
| `promoCode` / `campaign` | own, expired, another user's | reuse / stacking |
| signature/digest | absent, empty, tampered, replayed | unsigned or replayable payload |

Controls to run alongside: valid body + bogus signature (must fail), identical re-post (idempotency),
and the documented happy path (must pass). Record the table even when everything fails — a closed
class with a tamper table is a real result and bounds the target.

## Phase 2 — sibling-version and path divergence (highest yield, one request)

The same operation is usually exposed several times: `/v1/` vs `/v2/`, web vs mobile/app plane,
synchronous vs async/worker-fed route, merchant portal vs public API, test vs production host. Send
the **same** body to each and compare. One implementation enforcing and another not *is* the report.

Discriminating pairs: signed vs authored payload (`Invalid digest` vs `200`), fresh vs reused
idempotency key, eligible vs ineligible account, correct vs chosen amount, user vs merchant role.

## Phase 3 — sequencing, state and limits

- **Limit only in the UI:** probe the cap, not the label — exceed a quota, batch N+1, parallelize two
  requests that each pass a per-request check but break a per-account total (race/TOCTOU). Two
  simultaneous identical refund or redeem requests is the classic double-spend; keep it to one pair.
- **Multi-step flow:** skip a step, replay a completed step, reorder steps, reuse a one-time token,
  jump straight to the final callback. The order/state machine is server-enforced or it is not.
- **Rounding and conversion:** fractional amounts, currency with different decimals, tax/fee computed
  after rounding — a fraction that rounds in the attacker's favour at scale.
- **Hidden parameters:** try the documented body plus `amount`, `discount`, `status`, `verified`,
  `role`, `isPaid`, `bypass` — servers often accept and act on undocumented fields.

## Phase 4 — impact, then stop

State the primitive in money terms: "charge N for an order worth M", "credit self X with no payment",
"refund twice", "pay from another user's balance", "unlimited top-up at 0.01". Escalate one snapshot
(one extra unit, one repetition), not a bulk run. If the flow needs a live payment to prove it, stop
and report the reachable step with the exact precondition — never move real money.

Write the finding with: the two requests (control + tampered), the amount before/after, the currency,
and the replay command. A PoC that a triager can run against a test account is what gets paid.
