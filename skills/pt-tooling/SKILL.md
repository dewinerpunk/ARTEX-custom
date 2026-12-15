---
phase: "all"
name: pt-tooling
description: Manual interception and class-specific exploitation tooling with verification discipline.
---

# pt-tooling — self-contained ARTEX topic skill

Source: ARTEX pentest references/tooling.md (inlined because worker sandboxes cannot read /app/skills).

# Exploitation & Manual Testing Tooling

Tooling for the **post-recon** phases: interception, manual verification, and
per-class exploitation. For reconnaissance, asset discovery, content/parameter
discovery, wordlists, and continuous-recon automation, see `recon.md` — that
field guide is the authoritative tooling reference for everything up to and
including discovery (it includes a full tool index in its Appendix B and
production reconftw/BBOT/Axiom configs). This file deliberately does **not**
repeat those; it picks up where discovery ends.

Principle: scanners and crawlers find *candidates*; manual verification confirms
them and uncovers the logic bugs tools miss. Respect program rules (some forbid
automated scanning) and rate limits.

## Interception & manual testing
- **Burp Suite** (Pro for active scan/extensions) — primary manual proxy.
  High-value extensions:
  - **Autorize / AuthMatrix** — access-control / IDOR testing across roles.
  - **Param Miner** — hidden params, cache poisoning, request smuggling probes.
  - **Collaborator** — out-of-band (SSRF, blind XSS, blind XXE) interaction.
  - **JWT Editor** — JWT tampering (alg confusion, none, weak key).
  - **Turbo Intruder** — race conditions, high-rate rate-limit testing.
  - **Logger++**, **Hackvertor**, **InQL** (GraphQL).
- **OWASP ZAP** — open-source proxy/scanner alternative.
- **Caido** — modern lightweight proxy, growing adoption.

## Class-specific exploitation
- **SQLi:** sqlmap (drive from a saved request, `-r req.txt`). **NoSQLi:** manual
  operator injection / nosqlmap.
- **XSS:** dalfox for automation; manual for context-aware payloads; an OOB
  collector (interactsh/Collaborator) for blind XSS.
- **SSRF / OOB:** interactsh, Burp Collaborator.
- **JWT:** jwt_tool, Burp JWT Editor.
- **Deserialization:** ysoserial (Java), phpggc (PHP).
- **SSTI:** tplmap (confirm carefully), manual per-engine payloads.
- **CMS:** wpscan (needs API token for vuln data), droopescan, joomscan.
- **API:** Postman/Insomnia for crafting; graphql tooling (graphw00f,
  clairvoyance, InQL, graphql-cop) — note these also appear in the recon guide's
  GraphQL section, used there for discovery and here for exploitation.
- **Cloud post-exploitation:** ScoutSuite (audit), Pacu (AWS exploitation),
  metadata access via confirmed SSRF.

## Verification discipline
- Reproduce every candidate finding manually before reporting; strip false
  positives.
- Use the least intrusive proof that demonstrates impact — don't escalate
  beyond what's needed to prove the bug.
- Chain low-severity issues (e.g. open redirect + permissive `redirect_uri` +
  missing `state` → account takeover).
- Re-test after fixes and watch for regressions.

## A note on AI-assisted testing
LLM-assisted payload generation, exploit chaining, and triage are now part of
the landscape (and reflected in OWASP's 2025 framing). Use them to accelerate
hypothesis generation and report drafting, but keep a human in the loop: verify
every candidate manually, and never auto-fire intrusive payloads without
confirming scope and impact.

## Hardening your own workflow
- Keep an engagement log (what was tested, when, result) for coverage + the report.
- Snapshot scope and authorization before starting.
- Redact real PII from evidence; store engagement data securely; delete on
  completion per the contract.

