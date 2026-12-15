---
phase: "assess→exploit"
name: h1-token-economy-and-payment-flows
description: Token economy, payment and checkout tamper techniques from disclosed reports.
---

# h1-token-economy-and-payment-flows — HackerOne disclosed-report techniques (self-contained)

# Paid-currency / payment-flow hunting (tokens, credits, in-app purchases)

Use for any target whose money is an internal currency (tokens, coins, credits, gems, balance) that
a user buys, spends on perks, or pays out. Written from a live assessment where the currency was
priced through a third-party cashier; the primitives transfer to any signed-payload checkout.

## 1. Map the contract from the client, not from guesses

* Drive the real purchase wizard in a browser with network capture, and read the shipped JS for the
  API layer (`openapi`-style wrappers such as `e.post("/purchase/digest/purchase", t, r)`). The
  interesting object is usually *server-issued and handed to the client* in the config endpoint
  (`GET .../purchase/digest/config` returning `{request: {...}, digest: "<40 hex>"}`), not authored by
  the client.
* Record the status-code vocabulary while you are there; the same target answers with distinct codes
  per failure mode (signature mismatch `503`, price mismatch `418` teapot, eligibility/permission
  `400 "...not allowed"`, balance `400 noEnoughTokens/insufficientFunds`). That mapping is your oracle
  for every later test, so capture it on the happy path first.
* If the request has no product id and identifies the item by `tokensSum`+`currencySum`+`pricingLevel`,
  the server either re-derives the product from those numbers (test it) or trusts them (the bug).

## 2. Signed-payload tamper bisect (the payment-bypass test)

Change exactly one field at a time, keep the server's own signature, and post to the issuer's endpoint:
`tokensSum` (x100), `currencySum` (0.01, negative), `user`/`userId`/`recipient` (your second account,
then a ghost id), `type`/`productType`, `level`, `promoCode`/`campaign`, `expiresAt` (2030), plus a
bogus signature and an absent signature as controls.

* Every field rejected + bogus signature rejected -> the signature is real and covers the whole object;
  write it up as a closed class with the tamper table (this is what bounds the target's positives).
* Any field accepted, or a bogus signature accepted -> you have the bug: the accepted object is now
  attacker-authored, and the amount/recipient are yours to choose.
* A single field being unsigned is normal and worth a report on its own when it is the credited amount,
  the charged amount, or the recipient identity (**crediting a third-party user id from a signed
  payload is a money-transfer primitive, not a cosmetic issue**).
* Also test whether the *whole* signed object can be replayed: identical re-post -> new invoice id each
  time is a billing-hygiene note, not a vuln, unless a *paid* object can be replayed to double-credit
  (only provable with a completed payment).

## 3. Sibling-version divergence (highest yield, one request)

The same operation is usually exposed several times: `/v1/` vs `/v2/`, web plane vs app/VR plane,
`synchronous` vs `asynchronous` worker-fed route. Send the **same** body to each. In the source
assessment `/api/front/purchase/digest/refill` answered `400 "Refill is not allowed to the user"` while
`/api/front/v2/purchase/digest/refill` answered `200 {"purchaseType":"tokensRefill"}` for the identical
request, and the async route also accepted a fully client-authored object with no signature. That pair
*is* the report: two implementations, one enforcing, one not.

Great discriminating pairs to run:

| test | enforcing answer | broken answer |
|---|---|---|
| signed vs authored payload | upstream `Invalid digest` | `200` + job accepted |
| fresh vs reused idempotency key (`uniq`, `requestId`, `idempotency-key`) | `Uniq was already processed` | `200` both times |
| eligible vs ineligible account | `Refill is not allowed to the user` | `200` |
| correct vs chosen amount | `price mismatch` | `200` |
| other-role session (model/studio/admin) with a user payload | `403 Forbidden` | job accepted |

## 4. Charge-without-card-entry flows are the real crown jewels

"Refill", "one-click top-up", "auto-refill", "instant purchase" re-use a **stored payment method**, so
any missing check there is unbounded: a missing signature or missing CSRF means an unauthorized charge.
Test, in this order: (a) does the route verify the signature at all, (b) does it verify per-user
eligibility, (c) does it consume the idempotency key, (d) is CSRF enforced, (e) does it accept an
attacker-chosen amount/currency/user. Report the gap even when the final credit step cannot be observed,
and state the exact funded-account follow-up that would pin the severity.

## 5. Verify the credit, never the client state

* Read the balance/entitlement from the server before and after every accepted request
  (`GET .../config/initial` -> `user.tokens`, a subscriptions list, an entitlements endpoint).
* When the flow is asynchronous, the state arrives on a push channel. Subscribe to the user's channels
  (`userPurchaseCompleted#<uid>`, `userPurchaseDeclined#<uid>`, `userRefillProcessorError#<uid>`) and
  capture the outcome frames; the HTTP `200` only means "job accepted".
* A push-based app usually re-fetches entitlement from the server after applying a "success" UI state,
  so check whether the post-purchase effect does a real API call or only a local store update:
  a local (`redux`) update plus an immediate server re-fetch makes URL-parameter "purchase succeeded"
  spoofing cosmetic - say so explicitly instead of inflating it.

## 6. Error oracle and internal-service disclosure

Routes that proxy to an internal billing service often echo the upstream body:
`{"error":"Server error: `POST https://pay-lan.api-bgp.tech/api/v2.1/deprecated/refill` resulted in a
500 ... {"error":101,"errorMess":"Uniq is required"}"}`. That is (a) a CWE-209/CWE-200 finding on its
own (internal host, internal path, error schema, numeric error semantics) and (b) free documentation of
the internal checks; provoke it by dropping one required field at a time on the *deprecated* sibling
route, which is usually far less defensive than the current one.

## 7. Adjacent surfaces worth one probe each (all were clean in the source assessment)

* `GET <payment config>` with `?uniq=`, `?.css`, and **anonymous**, checking `cf-cache-status`/`Age` and
  diffing the body for user identifiers - a cached per-user payment config is a High, a `DYNAMIC`
  no-cache answer is a one-line negative.
* ID-based resources around an order: `/purchase/{id}`, `/invoices/{id}`, `/orders/{id}`,
  `/payment/callback`, `/purchase/notification`, `/billing/callback` - GET+POST, a route that answers
  anything other than `404` is worth opening.
* Other value stores on the same object: prize/lottery claim, gift redemption, promo-code application,
  fan-club/subscription status flips, "verified card" bonuses, media unlock-by-payment. For each, test
  whether the price lives in the request (tamper) or on the server (closed), and whether the state
  route creates the entitlement or only mutates an existing one (`"...not found"` = creation refused).
* Negative amounts on currency spends: `>= 0`, `integer`, and `min: 1` guards are usually where the
  token-creation bug would be, so test `0`, `-100`, `0.5`, `"0"` and report the exact validation
  messages you get back.

## 8. Reporting the negatives well

A payment assessment's value is mostly the closed classes: for every tamper you tried, keep the exact
sent body, status and response, and put the discriminating request in a table. Say plainly which
positive is a *validation/authz gap* whose money impact needs a funded account, and which is confirmed
money movement; triage trusts that honesty far more than an inflated claim.

