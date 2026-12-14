# Corpus Glossary and Data Model

The local corpus is a snapshot of publicly disclosed HackerOne reports; knowing its fields is
what makes the query script and every reference file useful.

## File layout
- Path: `/Users/hossein/Desktop/learn/hackerone_report_bodies.json` (99.8 MB, 12,559 entries).
- Shape: `{"<id>": {report object}}`; ids are the numeric report ids used in
  `https://hackerone.com/reports/<id>`.
- Refresh/extend it with the `hackerone-api` skill (its fetch script is resumable).
- Companion artifacts in the same folder: `h1data/reports.jsonl` (append-only source lines),
  `h1data/body_state.json` (`done` / `gone`), `h1data/class_stats.json` (per-class aggregates).

## Fields worth querying
| field | meaning |
|---|---|
| `vulnerability_information` | the write-up body (median 1,370 chars; empty in 2,701 reports) |
| `title` | report title as submitted |
| `weakness.name` | the CWE label HackerOne assigned (211 distinct) |
| `severity.rating` / `severity_rating` | `none|low|medium|high|critical`, present on 9,361 |
| `bounty_amount` | recorded award, present on 2,254 (string or number) |
| `vote_count` | community votes - popularity, not impact |
| `team.handle` | program handle, e.g. `gitlab`, `curl`, `security`, `ibb` |
| `reporter.username` | the researcher |
| `structured_scope.asset_type` | `URL`, `WILDCARD`, `SOURCE_CODE`, `OTHER`, `DOWNLOADABLE_EXECUTABLES`, app-store ids, `HARDWARE`, `CIDR` |
| `structured_scope.asset_identifier` | the asset itself |
| `attachments[]` | uploaded files (`expiring_url` may be dead) |
| `cve_ids[]` | CVE identifiers when assigned |
| `disclosed_at` / `submitted_at` | timeline; `state`/`substate` carry `resolved`, `duplicate`, `informative`, etc. |
| `visibility` | `full` when the whole body is public (partial disclosures hide parts) |

## Vocabulary
- **Hacktivity**: HackerOne's public activity feed; the usual way a corpus like this gets
  enumerated (metadata only - bodies come from `/reports/<id>.json`).
- **Disclosed / `public: true` / `visibility: full`**: the report, including the write-up, is
  readable. Partial disclosure hides selected fields.
- **Substates seen in the data**: `resolved`, `duplicate`, `informative`, `not-applicable`,
  `retesting`, `triaged`, `spam`, `disclosed`. A duplicate that still paid is common in the
  bounty data.
- **Severity**: the program's label (`none/low/medium/high/critical`), not a CVSS base score.
- **Bounty vs. reputation**: only 2,254 reports expose an amount; the rest may have been paid
  in reputation, or under a program that does not publish amounts.
- **CWE label vs. real bug**: labels are noisy - `Violation of Secure Design Principles` collects
  takeovers and cache poisoning; read the body, not the label.

## Coverage caveats
- 122 corpus ids were listed as disclosed but are no longer public (404 + redirect to
  `/users/sign_in`); they are absent from this file by design.
- The snapshot is not a uniform sample: `deptofdefense` (896) and `ibb` (817) dominate, and
  disclosure acceptance varies wildly by program, so class counts are program-weighted.
- Timestamps are UTC ISO-8601; reports run 2013-2026 with a rise in volume from 2016 onward.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --stats
    python3 <skill_dir>/scripts/h1_corpus_query.py --list-classes
    python3 <skill_dir>/scripts/h1_corpus_query.py --id 827052 --excerpt 1200
