---
phase: "assess→exploit"
name: h1-business-logic
description: Business-logic and workflow-abuse techniques from disclosed reports.
---

# h1-business-logic — HackerOne disclosed-report techniques (self-contained)

# Business Logic, Design Violations and Denial of Service

Corpus: 1,568 reports - 17.0% paid, median $500, mean $1,476, max $12,000. Severity mix is
unusually soft (498 unrated, 377 low, 373 medium, 175 high, 102 `none`), because this bucket
absorbs the reports nobody wanted to classify. Top programs: security 144, nextcloud 89,
shopify-scripts 83, ibb 75, curl 51.

## Why this bucket is noisy (read before trusting the label)
40.7% of bodies mention a workflow/state word, 12.8% quotas, 11.4% email verification, 8.6%
`bypass`, but the same label also holds subdomain takeovers (154425, 424669) and cache
poisoning (409370). Treat "Violation of Secure Design Principles" as a catch-all: read the
body, not the label.

## Boundary sweep: probe the cap, not the limit
For every `limit`/`offset` parameter, walk the boundary in single increments and read the clamp.
Worked example (measured): `limit=999` 718KB, `limit=1000` 719KB, `limit=1001` → `400` (hard ceiling
1000), **`limit=0` → the maximum** (a caller who asks for nothing gets the biggest page:
**719,167 bytes anonymous on one endpoint, 94,679 vs 20,939 on another** - 950x and 4.5x per request,
uncached, origin-served). Record bytes **and item counts**, and compare anon vs authenticated (both
endpoints answered the same for a cookie-free caller). Two more routes ignored `limit`/`offset`
entirely (a fixed 232KB set, `x-cache-status: HIT`) while a third clamped correctly (`limit=0` → 196
bytes) - a correct sibling endpoint in the same codebase is what makes the defect a defensible report
instead of a design choice. Reproducible number from a single request: "719KB per anonymous GET".

## Missing-optional crash (unhandled exception)
Validation that lists only the *declared* required fields lets a request through when a value the
handler actually needs is absent - the deserialized contract is smaller than what the handler
dereferences. Measured pair, each re-run 3/3 deterministic: `?year=2026` → `500 "Unexpected error"`
(18 bytes) while the same call plus `gender` → `200` (72KB), and a route whose validator explicitly
lists `offset` as required yet answers `500` when it is omitted (43 bytes) instead of that 400.
Method: build a known-good parameter set, drop **one** parameter at a time, classify 400 (validated)
vs 500 (unhandled); a precise field error is a negative control worth recording - 11 other endpoints
answered correctly, which is what proves the two crashes are bugs and not the app's error style.
Also re-test the crashing call with unusual value types (that is where a file path or SQL fragment
would surface) and re-run it 3x before writing it up, so "intermittent" is not mistaken for
deterministic (a param-reconstruction bug in the harness once produced exactly that false signal).

## The recurring shapes
- **Limit that only exists in the UI / on one path.** Rate limits, quotas, trial caps and
  "one per account" rules enforced client-side or on a single endpoint: 11.4% of the bucket
  touches verification, 12.8% quotas. Test the API directly and the second (mobile/legacy/v1)
  endpoint.
- **Unbounded work from one small request** (the `Uncontrolled Resource Consumption` label is
  499 reports corpus-wide): "Pixel flood" - a tiny image declaring an enormous dimension made
  image tooling time out (390, $500); an invalid hex sequence `?%xx` in a URL broke every page
  containing it on Twitter mobile, including DMs and timelines (500686, $1,120).
- **Shared-state and caching side effects.** Cache poisoning behind a header made a HackerOne
  redirect permanently unusable (409370, $2,500). Anything that writes to shared state from a
  request you control is worth a DoS test.
- **Invitation / sharing / multi-step flows.** Parameter pollution in share buttons rewrote the
  shared link (105953); harvesting every private invite by chaining "leave program" + `security@`
  forwarding (334205, $2,500). Chain two innocuous features and the invariant breaks.
- **Sequence and ordering.** Reusing a one-time token, replaying a completed step, completing
  steps out of order, or cancelling after a paid step took effect.

## Testing recipe
1. Write down the rule the business thinks it enforces ("one trial per account", "free tier
   max 5 projects", "only the owner can invite"). Then violate it on every transport: web UI,
   mobile app, direct API, GraphQL, admin panel, webhook, invite link.
2. Look for the missing server-side check on the *second* action of a flow, not the first.
3. Race it: send the same request N times concurrently (or place/cancel simultaneously) and
   check for double credits, double redemption, or two resources for one payment. Races are
   rare in this corpus (1.8%) but each one paid.
4. For DoS: prefer depth over width - one malformed request that blocks a shared resource
   (cache, queue, index, autoscaling) is a finding; a single slow request is not.
5. Quantify: how many requests, what time window, what does the victim see. State the
   attacker's cost.

## Severity guide
Unbounded resource consumption with real availability impact: Medium/High (those that paid sat
at $1-3k). Financial or entitlement bypass: High. Access to other users' data through a logic
hole: High/Critical. "I can send 1000 requests" without a measurable effect: low, often `none`.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "race condition" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Uncontrolled Resource Consumption" --grep "timeout|crash" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "rate limit" --weakness "Business Logic" --limit 15

## Pitfalls
- Duplicates and "won't fix" dominate; check whether the program accepts this class at all
  before spending hours.
- DoS proofs must be safe: never run a load test against the target. Reproduce the single
  request that triggers the effect and stop.
- A missing rate limit on login is normally an auth-brute-force finding (see
  `references/auth-session.md`), not a business-logic one.
- Programs that pay $500 for logic bugs pay $1,000+ when the impact is money or data;
  orient the report toward the money.

