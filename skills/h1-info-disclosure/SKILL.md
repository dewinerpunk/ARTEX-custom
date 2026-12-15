---
phase: "assess→exploit"
name: h1-info-disclosure
description: Information disclosure techniques from disclosed reports: source maps, tokens, debug endpoints, cloud metadata, leaked configs.
---

# h1-info-disclosure — HackerOne disclosed-report techniques (self-contained)

# Information Disclosure

Corpus: 1,435 reports - 16.6% paid, median $500, mean $1,467, max $39,999. Severity mix:
medium 405, low 326, high 173, critical 98. Top programs: security 158, deptofdefense 148,
nextcloud 88, curl 58, uber 44. Cheapest class to find, but the Critical tail is real: this is
where leaked tokens and source code live.

## How the bugs actually look
- A new UI feature leaks more than the UI shows: "Export as .zip" exposed comments of partially
  disclosed reports (182358, $10,000), and after the fix the same export still served deleted
  attachments (186230, $12,500). Disclosure features are the single most productive surface.
- Secrets in artifacts you can download: a `Podfile` left inside a shipped iOS app exposed a
  GitHub password to all of Shopify's private source (124100, $1,500); a GitHub personal access
  token sat in public Travis CI build logs (215625, $2,000).
- Hidden fields reconstructed indirectly: redacted text brute-forced through a bot's duplicate-
  detection answers (247628, $1,500); a GraphQL query told how many private programs exist
  (310946, $2,000). Indirect oracles count as disclosure.
- Trust-boundary leaks: a browser URI scheme (`sftp://`) bypassed the Tor proxy and exposed the
  user's real IP (253429, $3,000).
- Reachable by default: scores of "employee has X set to public" reports (public calendars,
  shared drives, default-public buckets) - the easiest recurring win in this class.

## Framework error oracle (cheap, repeatable)
A malformed request that reaches a serializer/mapper returns the framework's message verbatim:
`Cannot create an instance of "Vendor\Ns\SomeCommand" from serialized data because its constructor
requires the following parameters to be present : "$a", "$b".` (Symfony Serializer),
`The data must belong to a backed enumeration of type Vendor\Ns\Enum\X` (enums), type errors like
`strtolower(): Argument #1 ($string) must be of type string, array given` (unchecked element types).
That maps the internal namespace, command names and constructor signatures - a probing shortcut worth
its own Low finding (fix: generic `422`). To elicit it safely send a JSON **scalar** body or a body
missing a required parameter; a valid shape executes the command. Before calling the deserialization
itself a vulnerability, prove class control: `@type`/`@class`/`class`/`__class`/discriminator keys,
top level, nested and inside arrays - if the response is byte-identical with and without them, the
class is route-fixed and mass assignment is closed.

Also compare the error body across `Accept: application/json`, `text/html` and `*/*` - identical
text means no debug page (Whoops/Ignition/Django), no stack trace, no file paths. Framework debug
routes are worth the same sweep once per target: `/_ignition/health-check`, `/_ignition/execute-solution`,
`/telescope`, `/horizon`, `/livewire/update`, `/_debugbar/open`, `/_profiler`, `/storage/logs/laravel*.log`.
A uniform `406`/catch-all for unknown paths means the app (not nginx) owns 404s - do not read it
as "endpoint exists".

## Testing recipe
1. Diff the UI against the API: request the JSON/protobuf payload behind each screen and look
   for fields the UI never renders (emails, internal ids, flags, tokens, `is_admin`, pricing
   rules, other tenants' names).
2. Enumerate the export/download/print/report surfaces; check whether they include rows,
   columns, attachments, or comments the UI hides, and whether old or deleted items remain
   retrievable.
3. Search artifacts, not just pages: JS bundles + source maps, mobile app assets (strings,
   `Podfile`, `.plist`), public git repos and forks, CI/build logs, error traces, `/.git/`,
   `/.well-known/`, backups, `robots.txt`/`sitemap.xml`, cloud buckets (`*.s3.amazonaws.com`).
4. Try the indirect-oracle tricks: count endpoints, existence/nonexistence differences, invite
   counters, duplicate detection, password-reset responses, timing, `Content-Length` on 404s.
5. Prove impact with the leaked material's capabilities (what can the token do, whose data is
   it), not with the fact that a field was visible.

## Severity guide grounded in the corpus
Low: version strings, internal paths, non-sensitive metadata. Medium: internal documents,
non-privileged PII, emails. High: credentials/tokens/source code, another user's private data.
Critical: mass PII or a token that grants production/administrative access (see the several
four-figure "export" and "token" reports above).

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Information Disclosure" --grep "token" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "source map|\\.git/|s3.amazonaws" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Information Disclosure" --min-votes 50

## Pitfalls
- Low-effort disclosure reports dominate by count and drag the median to $500; expect triage
  pushback unless you show what the leak enables.
- "Publicly accessible" must be checked with a logged-out session; cached or personalization-free
  responses are the usual false positive.
- Do not test with real third-party data (Hunter.io-style external enumeration in report 489284
  touched real employees) - keep proofs to your own accounts and minimal samples.
- Never reuse a leaked credential found in a report; that is a corpus lesson, not an invitation.

