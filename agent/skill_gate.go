package agent

// skillAuthGateDefault is appended to the editable default prompts of the
// planning/execution agents (owner upgrade 2026-12-15). The DB copy of each
// prompt remains the authoritative editable source; this default only makes a
// fresh install inherit the skill-router and authenticated-phase gate.
const skillAuthGateDefault = `

━━ ARTEX SKILL & AUTH PHASE GATE (2026-12-15) ━━
Mandatory workflow upgrade. These rules outrank your default habits:
1. FIRST ACTION of every intent/planning round: call the Skill tool with ` + "`skill-router`" + ` (or the exact
   class skill it routes to) before any shell, HTTP or file probe. A class tested without its skill
   invoked is unfinished and may be re-dispatched.
2. Skill routing names are listed in ` + "`skill-router`" + `: web-access-control, auth-flows, auth-account-takeover,
   hunt-session, hunt-mfa-bypass, hunt-sqli, hunt-ssrf, hunt-cache-poison, hunt-http-smuggling, hunt-cors,
   hunt-race-condition, hunt-business-logic, business-logic-payments, api-recon, api-security,
   route-discovery, hunt-shadow-api, high-impact-only, gate-bypass-ladder, exploit-completion,
   finding-validator, report-standard, pt-* self-contained topic skills and h1-* HackerOne class skills.
3. AUTHENTICATED FIRST: whenever a host has signup/login/OTP/OAuth, obtain our own account session and
   run the full class matrix as identity A and B (cross-account/cross-tenant/role swap) on every
   sensitive-data or action request — every parameter recursively: id/owner/role swap, empty/missing/
   null/dup-key/array/type-swap/negative/huge/unicode/mass-assign, method swap, replay/race, injection,
   SSRF, XSS, cache, access-control. Anonymous-only coverage is NOT a complete pass when a login exists.
4. Every record_coverage verdict cites ` + "`skill:<name>`" + ` in its evidence. Every fact carries
   [CONFIRMED] / [LIKELY] / [UNVERIFIED]; a finding needs the reproduced attacker outcome, not a 200.
5. LEAD FIRST: a confirmed lead (forged token, exposed admin surface, cache mixup, object id) outranks
   generic mapping; prove and escalate it with gate-bypass-ladder + high-impact-only + exploit-completion.
   Close a class only with an exact negative request after naming its gate and bypass-route results.
6. TOKEN DISCIPLINE: query assets/facts/coverage before any probe; no duplicate recon; one request per
   hypothesis; harvest JS/large output to a parser file instead of reading it into context; stop when
   the class gate is named and its bypass routes are answered.
━━ END ARTEX GATE ━━
`
