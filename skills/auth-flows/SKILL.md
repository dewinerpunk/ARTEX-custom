---
phase: "recon→exploit"
name: auth-flows
description: 'Invoke when a finding needs an authenticated identity: sign-up, email/phone verification, password set, sign-in, session capture, token refresh, logout, second identity, and the hand-off into access-control or business-logic testing. Covers where an identity may come from (operator-seeded session, operator-supplied OTP, engagement mailbox), how to keep A/B sessions named and reproducible, and the hard limits (never the owner personal inbox, never a real customer, never mass SMS). Use before any authenticated request and whenever a target answers 302 SignIn.'
sources: operator_experience, hackerone_corpus
---
# Auth flows — get a real identity, then test as it

Most valuable bugs live behind a login. This skill is the missing rung between "anonymous surface is
clean" and "the account-level logic is testable". Use it before declaring an authenticated phase
blocked.

## Boundaries (hard)

- Only identities the operator supplied or approved for this task. Two at most unless stated.
- Never self-register with a phone/e-mail that is not the engagement's. Never trigger an SMS without
  one `ask_operator` naming the exact step.
- Never read the owner's personal mail or SMS. Only the engagement mailbox / number.
- Account creation and profile writes are mutations: record them, keep them minimal, never touch a
  real customer's data.

## Identity ladder (cheapest first, use the first rung that works)

1. **Seeded session** — operator pastes a cookie jar / bearer token into `task_credentials`. No flow
   needed: replay `Cookie:` / `Authorization:` exactly, rename as `identity=A`.
2. **Replayed login** — the target's own form, driven with a recorded recipe: GET login page, extract
   the anti-forgery token (`__RequestVerificationToken`, `csrf`, `_token`, `authenticity_token`),
   POST credentials, keep the cookie jar. Verify by fetching a page that shows the account.
3. **Operator-assisted OTP** — the flow reaches a code screen, call `ask_operator` once with the exact
   step and the destination (masked number/address), wait, enter the code, continue.
4. **Engagement mailbox** — an approved mailbox the worker can read via a provided helper, scoped to
   this engagement only. Only when the operator has provisioned it.

If every rung fails, record a `blocked` fact naming the exact wall (status code, body, which rung) —
never a vague "needs auth".

## Session hygiene

- One directory per identity: `sessions/A.jar`, `sessions/B.jar`; never paste tokens into fact text.
- Verify each session before testing: a page or endpoint that echoes the account identifier.
- Capture the session's expiry behaviour (cookie Max-Age, token `exp`); refresh before a long matrix.

## The hand-off

Once A and B are live and verified, the work is `access-control` (owner-vs-non-owner matrix) or
`business-logic-payments` (amounts, limits, idempotency). Hand over with: identity labels, the object
ids each owns, and the exact request template.

## Done

Two verified identities (or one + anonymous control), their session files, a recorded login recipe in
the pack, and an authenticated surface list — or a blocked fact that names the wall precisely.
