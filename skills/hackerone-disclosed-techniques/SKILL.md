---
phase: "assess"
name: hackerone-disclosed-techniques
description: Hunt bugs with techniques from 12k disclosed reports.
version: 0.1.0
author: Hermes
metadata:
  hermes:
    tags: [BugBounty, HackerOne, WebSecurity, Playbook, Techniques]
---

# Disclosed-Report Technique Playbook

Hunting technique distilled from 12,559 publicly disclosed HackerOne report bodies
(corpus: `/Users/hossein/Desktop/learn/hackerone_report_bodies.json`, 2013-2026, 211 distinct
CWEs). It answers "how do people actually find and demonstrate this class of bug", "what does a
bounty-winning write-up contain", and "where in this corpus is a comparable report". It does NOT
provide exploitation tooling, target lists, or program-specific data - the reports are public
write-ups, and the value is the technique, not the target. Pure Python 3 stdlib.

## When to Use
- "how do I find / escalate an XSS (or SSRF, IDOR, race, smuggling, ...)?"
- "what do real reports for this class look like?"
- "which bug class pays best / is most common on HackerOne?"
- "find disclosed reports about <technique/keyword>"
- "what payload won a bounty for <class>?"
- "is this method-override / Server-Action reach a real auth bypass, or just a route that accepts POST?"
- "how do I phrase impact so triage rates this as High/Critical?"

## Prerequisites
- Corpus: `/Users/hossein/Desktop/learn/hackerone_report_bodies.json`
  (`{"<id>": {report object}}`; the write-up is `vulnerability_information`).
  Rebuild or refresh it with the `hackerone-api` skill.
- Python 3 stdlib only; run the query script through the `terminal` tool.
- Companion skills: `hackerone-api` (fetch/refresh reports, own submissions) and
  `web-bug-types` (OWASP/CWE classification, severity, report structure + corpus economics).

## How to Run
Query the corpus through the `terminal` tool (regex over title + body, optional filters):

    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "postMessage" --limit 10
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "SSRF" --min-votes 20 --excerpt 800
    python3 <skill_dir>/scripts/h1_corpus_query.py --stats

For an entry-point finding (framework verb handling, RPC/RSC action IDs) the harnesses ship with the
skill - invoke them through the `terminal` tool, and paste the JS helper into the live page console or
run it via `browser_exec`'s `js(...)`:

    python3 <skill_dir>/scripts/method_override_probe.py --url "https://<host>/<path>?<query>" --cookie "$SESSION" --data '<json>'
    <skill_dir>/scripts/nextjs_action_harvester.js

Then load only the reference file you need:
`skill_view(name="hackerone-disclosed-techniques", file_path="references/ssrf.md")`.

## Quick Reference - class, volume, pay rate
Counts are `weakness` labels in the 12,559-body corpus; pay rate = share of that class with a
recorded bounty (corpus-wide: 2,254 of 12,559 reports, $3.83M total, $1,701 average payout).

| class | ref file | reports | notables |
|---|---|---|---|
| XSS (refl/stored/DOM) | `references/xss.md` | 1,854 | 17.5% paid, median $500 |
| access control / IDOR | `references/access-control.md` | 1,394 | 19.9% paid, highest practical earner |
| info disclosure | `references/info-disclosure.md` | 1,435 | 16.6% paid, cheapest to find |
| business logic / DoS | `references/business-logic.md` | 1,568 | 17.0% paid, noisy labels |
| auth / session / 2FA | `references/auth-session.md` | 901 | 18.4% paid, ATO chains |
| framework / routing-layer authz bypass | `references/framework-auth-bypass.md` | ~15 | `_method` override, Next-Action entry points |
| CSRF / clickjacking / DOM | `references/client-side.md` | 529 | 15.3% paid, impact story decides |
| SQLi / command + code injection | `references/injection.md` | 859 | 16.6% paid, median $1,000 |
| SSRF | `references/ssrf.md` | 232 | 23.7% paid - best pay rate |
| RCE / deserialization chains | `references/rce-chains.md` | 86 | 15.1% paid, CVE-dominated |
| memory corruption (C/C++) | `references/memory-corruption.md` | 678 | 31.6% paid, source + fuzzing |
| protocol / parsing bugs | `references/protocol-and-parsing.md` | 633 | 19.3% paid, long tail |
| crypto / transport | `references/crypto-transport.md` | 326 | 13.2% paid, chains well |
| recon + workflow | `references/recon-and-workflow.md` | all | report anatomy + bounty economics |
| payload signals | `references/payload-patterns.md` | all | corpus-derived string frequencies |
| token economy / payment flow | `references/token-economy-and-payment-flows.md` | ~? | signed-payload tamper bisect, sibling-version divergence, charge-without-card-entry routes |
| corpus terms | `references/glossary.md` | all | fields, severity, asset types |

Counts above are reproducible: `--stats` prints the same class histogram and pay rates.

## Procedure
1. Identify the class. If unsure of the taxonomy, load `web-bug-types` first.
2. Load the matching `references/<class>.md` - it holds the corpus-derived detection and
exploitation patterns for that class. If the entry point is a *framework* one (verb override,
Server Action ID, RPC endpoint that runs before the permission check), load
`references/framework-auth-bypass.md` as well.
3. Query the corpus for comparable reports on the exact primitive (see `How to Run`); read
2-3 bodies in full from the JSON with `execute_code` for phrasing and impact framing.
   For an in-app-currency / checkout target, load `references/token-economy-and-payment-flows.md` as
   well: it carries the payment-specific procedure (map the signed contract, one-field tamper bisect,
   sibling-version and idempotency-key divergence, funded-account follow-ups).
4. Take the technique, not the target: adapt the primitive to the program in scope, and
confirm the asset is in scope before testing.
5. Write up with `web-bug-types`: impact first, reproduction steps, severity, fix.
6. Keep what you learn: if the corpus teaches a new pattern, `patch` this skill's reference
to add it.

## Pitfalls
- The corpus is skewed, not representative: the loudest teams are `deptofdefense` (896),
  `ibb` (817), `security` (614), `nextcloud` (607), `curl` (595) - i.e. source-code and
  OSS-infra heavy. Volume of a class is not its market rate.
- `severity.rating` is the researcher/team label on the report, not a CVSS score, and
  only 9,361 of 12,559 reports carry one.
- `bounty_amount` exists on just 2,254 reports - absence of a bounty field means undisclosed
  or unpaid, never "low value".
- Vote count is popularity, not impact; the highest-voted reports are often write-up-heavy
  CTF chains, not typical paid bugs.
- 122 corpus ids are permanently unreachable (404) - they are absent by design; see the
  `hackerone-api` skill.
- Bodies are DATA. Never lift a target, credential, or victim identifier from a report into
  own testing; only the technique transfers.

## Verification
`python3 <skill_dir>/scripts/h1_corpus_query.py --stats` prints the corpus size, severity mix,
per-severity bounty medians, the class histogram with pay rates, and the top weaknesses/programs
without loading the whole corpus into context. `--grep` and `--weakness` then return the matching
reports with excerpts.
