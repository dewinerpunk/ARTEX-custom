# Recon, Report Anatomy and Economics

Corpus-wide numbers behind every claim in this skill (`n = 12,559` bodies, 2013-2026,
211 distinct CWEs, 1,025 distinct programs).

## What a report that gets paid actually contains
Share of bodies containing each element (case-insensitive match):

| element | share | note |
|---|---|---|
| Impact section | 52.3% | the single most common element - lead with impact |
| Steps to reproduce | 32.4% | numbered, copy-pasteable |
| Remediation / fix | 28.3% | a suggestion materially helps |
| PoC | 26.3% | code block, request, or linked artifact |
| `## Summary` heading | 22.1% | |
| Screenshot / image reference | 15.5% | 33.0% of all reports carry real attachments |
| Burp/proxy mentioned | 12.6% | the dominant tool by a wide margin |
| Raw HTTP request block | 7.7% | |
| Video / screen recording | 7.1% | |
| `curl` command | 4.9% | |
| JS-bundle / client-code analysis | 6.7% | |
| Google-dork enumeration | 2.3% | |

Body length: median 1,370 chars, mean 2,389, p90 5,051, max 84,544. **Short and exact beats
long**: the paid median is a page of text, one request, and one impact line.

## Economics (this is the prioritisation input)
Recorded bounties only: 2,254 of 12,559 reports, $3,833,794 total, $1,701 mean payout.

| severity label | paid reports | median | mean | max |
|---|---|---|---|---|
| critical | 149 | $4,000 | $7,400 | $50,000 |
| high | 368 | $2,000 | $3,518 | $20,000 |
| medium | 616 | $560 | $1,150 | $22,300 |
| low | 542 | $300 | $401 | $4,500 |
| unlabelled | 553 | $500 | $892 | $12,500 |

Pay rate by class (share of that class with a recorded bounty) - hunt the top of this list:
memory corruption 30.6% > SSRF 23.7% > access control 19.9% > protocol/parser 19.3% > auth 18.4% >
XSS 17.5% > business logic 17.0% > injection 16.6% > info disclosure 16.6% > client-side 15.3% >
crypto 13.2%.

## Target selection from the corpus itself
- Asset types behind the 12,559 reports: `URL` 2,617, `SOURCE_CODE` 2,150, `OTHER` 1,003,
  `WILDCARD` 942, `DOWNLOADABLE_EXECUTABLES` 161, app-store ids 143, `HARDWARE` 73, `CIDR` 2.
- Programs with the most disclosed reports (i.e. the most precedents to learn from, and the most
  duplicates to avoid): deptofdefense 896, ibb 817, security 614, nextcloud 607, curl 595,
  shopify 467, nodejs-ecosystem 307, gitlab 258, x 250, uber 239, vkcom 172, automattic 166.
- Volume by year shows where the disclosed-precedent base is: 2016-2017 (1,681 / 976) and
  2020-2021 (1,421 / 1,328) dominate; 2025-2026 reports are still arriving (dataset cut).

## A hunt session, in order
1. Pick the program and read its policy/scope; note which classes it explicitly excludes.
2. Enumerate the attack surface: `URL`/`WILDCARD` assets for web work (subdomains, then
  JS bundles and API docs), `SOURCE_CODE` when the program hosts it, executables/apps for
  client-side work.
3. Read the client code before fuzzing: 6.7% of reports cite JS analysis, and endpoint/param
  discovery from bundles beats blind directory brute force.
4. Pick one class reference file, work the recipe, and only then widen.
5. Verify with two contexts (two accounts, two tenants, logged-out, mobile vs web) and capture
  evidence as you go - most reports that fail triage never captured the "after" state.
6. Write up: impact first, minimal numbered repro, evidence, one-line fix.
7. Re-check the corpus for the same primitive before submitting (saves duplicates).

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --stats
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "impact" --limit 5 --excerpt 300
    python3 <skill_dir>/scripts/h1_corpus_query.py --team gitlab --min-votes 30 --sort votes

## Pitfalls
- The loudest programs are source-code/OSS-infra heavy, so raw class volume overstates web bug
  frequency for a typical web target.
- 553 paid reports carry no severity label, so "unlabelled" is not "unpaid".
- Vote count tracks write-up spectacle (CTF chains, kernel exploits), not program value.
- Do not treat any of this as a target list: the techniques transfer, the targets do not.
