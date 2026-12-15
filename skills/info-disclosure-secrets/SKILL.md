---
phase: "assess→exploit"
name: info-disclosure-secrets
description: 'Invoke this skill when hunting information disclosure that pays: leaked credentials and tokens, source maps and bundles, cloud buckets and object stores, export/download/report surfaces that serve more than the UI shows, framework error oracles, debug routes, and indirect oracles (existence, count, duplicate-detection, reset responses). Not for authorization boundaries on one object (access-control) and not for JWT mechanics (api-security).'
---
# Information Disclosure — secrets, artifacts, exports, oracles

The cheapest class to find and the one with the widest true tail: 1,435 disclosed reports, 16.6 % paid,
median $500, and a Critical tail where leaked tokens and source code sit. Low-effort "publicly
accessible" reports drag the median down; what pays is proving what the leak *enables*.

Distilled from `kb/cards/classes/info-disclosure.md` and `hackerone/references/info-disclosure.md`.

## Hard boundaries

- Only in-scope hosts. Read-only unless the task authorises the minimal write that proves impact.
- Never reuse a leaked credential, never log into anything with it, and never download more than the few
  objects needed to prove the exposure. One record per verdict, fully extracted; no bulk harvesting.
- Third-party PII: extract the field inventory of one record, redact values, never build a corpus.
- Report the capability of leaked material (what the token/secret can do), not the visibility of a field.

## Phase 0 — rank the surfaces before touching anything

From the surface map, order by expected value:
1. **Export / download / print / report** endpoints (CSV, XLSX, PDF, ZIP, "download all"). The single
   most productive surface: they serialize rows, hidden columns, attachments and deleted items the UI
   never renders.
2. **Static artifacts**: JS bundles and source maps, mobile app assets (`strings`, plist, `Podfile`,
   shipped configs), public git/forks, CI build logs, `/.git/`, `.env` in web roots, backups.
3. **Object stores and CDNs**: bucket listing, per-object ACLs, signed-URL policy. Enumerate a fixed
   name wordlist, record which names list, which deny, and which objects retrieve.
4. **Debug and framework routes**: `/_ignition/*`, `/telescope`, `/horizon`, `/livewire/update`,
   `/_debugbar/open`, `/_profiler`, `/storage/logs/laravel*.log`, `/v3/api-docs`, `/swagger-ui`,
   `/actuator/*`, source-map comments in bundles.
5. **Indirect oracles**: existence checks, counters, duplicate detection, reset responses, `Content-Length`
   on 404s, GraphQL introspection/count queries.

## Phase 1 — diff the UI against the payload

For every screen, request the JSON behind it and list fields the UI never renders: emails, internal ids,
flags (`is_admin`, `allowX`, `internal`), pricing rules, other tenants' names, tokens. A field that is
returned but not shown is a candidate; a field that is returned for *another* subject is an
authorization bug and belongs to `access-control`.

## Phase 2 — the export and download check

Request each export with the smallest scope that still returns rows. Compare: column set vs UI, row count
vs the caller's own records, old/deleted items still present, attachments and comments of records that
were partially hidden. Record `N of M` rows and the exact extra columns.

## Phase 3 — the artifact sweep (static, cheap, high yield)

Grep bundles and source maps for `token`, `secret`, `password`, `aws_`, `eyJ`, `BEGIN `, internal hosts,
admin paths, feature flags, and API base URLs. Where a source map exists, reconstruct the module tree and
look for test configs and commented endpoints. For a leaked key or secret: identify the issuer and state
the capability, never exercise it beyond a single harmless read if the scope allows it.

## Phase 4 — the framework error oracle

Elicit the framework's own message with a malformed but safe body (JSON scalar, missing required field,
wrong element type). It maps namespaces, command names and constructor signatures. Before calling a
deserialization bug real, prove class control: `@type`/`@class`/`class`/`__class` keys at top level, nested
and inside arrays — if the response is byte-identical with and without them, the class is route-fixed.

Then compare the error body across `Accept: application/json`, `text/html` and `*/*`. Identical text means
no debug page, no stack trace, no file paths — record that as a negative, not silence.

## Phase 5 — severity and proof

- Low: versions, internal paths, non-sensitive metadata.
- Medium: internal documents, non-privileged PII, emails.
- High: credentials, tokens, source code, another user's private data.
- Critical: mass PII, or a token that grants production/administrative access.

The impact paragraph states what the material can do and who it affects, with a count: `N of M buckets
listable`, `N rows of which X carry national-ID-shaped values`, `one admin hash plus N client records`.

## Pitfalls that produced false positives

- "Publicly accessible" must be tested with a logged-out session; cached or personalized-free responses
  are the usual false positive.
- A bucket name that returns `AccessDenied` settles nothing about its siblings — the policy is per bucket.
- A 200 on a static-looking file is not a leak if the content is public by design; say what is inside.
- An internal hostname in a bundle is Low unless it resolves and answers.
- Do not report the same disclosure twice from a bundle and the API that serves it; one finding.

## Recording (mandatory)

- `insert_assets` for each new host/bucket/endpoint.
- `record_fact` per phase: surfaces ranked, export diff, artifact hits (with the exact byte/field count),
  error-oracle output, bucket matrix (`listable` / `denied` / `object retrieved`).
- `report_finding` only with the retrieved object or the measured count attached; `counterevidence` holds
  the names that were denied and the logged-out control.
- `record_coverage` per surface with `reported`, `no_issue_found`, `ruled_out`, `needs_follow_up`.

## Definition of done

Every ranked surface has a verdict with a recorded request; every leak names what it enables and how many
records it touched; every negative names the control that proved it.
