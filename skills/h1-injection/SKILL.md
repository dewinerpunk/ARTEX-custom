---
phase: "assess→exploit"
name: h1-injection
description: SQLi, NoSQLi, command and code injection techniques from disclosed reports.
---

# h1-injection — HackerOne disclosed-report techniques (self-contained)

# Injection: SQLi, Command Injection, Code Injection

Corpus: 859 reports under SQL/Command/Code Injection - 16.6% paid, **median $1,000**, mean $3,586
(the highest mean of the web classes), max $33,510. Severity skews hard to the top: critical 246,
high 216, unrated 151, medium 150, low 73. Top programs: deptofdefense 134, nodejs-ecosystem 76,
ibb 61, curl 31.

## Corpus signals (share of 792 injection bodies)
- `param|parameter|header|user-agent|cookie` 34.6% - the injection point is usually an unglamorous
  parameter, not the field the UI shows.
- `argument injection` 24.7% and `shell|bash|/bin/sh` 21.0% - a large share is CLI/argument
  injection in wrappers around system tools, not classic SQL.
- `waf|filter|bypass` 14.9%, SQL syntax (`union select|' or |or 1=1`) 8.6%, blind/time-based 7.8%,
  `eval|exec|system` 7.3%, template injection 5.1%, NoSQL 0.4%.

## What the paid reports look like
- **Secondary render paths carry input further than the web app.** A name set to `{{ '7'*7 }}`
  rendered as `7777777` in an email - Uber, Jinja2 SSTI to RCE (125980, $10,000). Test the value
  in every place it travels: emails, PDFs, exports, invoices, push notifications, admin views.
- **Unsubscribe/tracking links are a goldmine.** A `user_id` in an unsubscribe URL was SQL
  injectable (150156 Uber, $4,000); these endpoints are old, unauthenticated and unaudited.
- **Third-party plugins and admin-only AJAX handlers.** A WordPress form plugin exposed its
  "preview form" AJAX action to unauthenticated users, carrying SQLi (273946 Grab, $4,500).
  Enumerate plugin/component endpoints and call them without auth.
- **Secrets + deserialization = code execution.** A Rails session secret committed to a public
  GitHub repo let an attacker forge a cookie whose value was unmarshalled server-side
  (134321 Algolia, $500) - the cheapest RCE chain in the corpus.
- **Feature-introduced file writes**: a new "download directory" feature let GitLab overwrite
  local files, reaching remote command execution (587854, $12,000).
- **Auth-middleware gaps**: OneLogin's WordPress plugin set a default password and left XMLRPC
  reachable, bypassing the SSO gate (138869, $7,000).

## Testing recipe
1. Enumerate inputs that reach a system boundary: SQL/ORM filters and sorts, search params, export
   columns, headers (`X-Forwarded-*`, `User-Agent`, `Referer`), filenames, CLI options, template
   fields, and anything the app passes to a shell or an interpreter.
2. Fuzz the boundary, not the UI: for SQL use a quote/comment probe, then boolean, then time-based
   (the corpus shows 7.8% blind/time-based - the noisy-but-working fallback).
3. For command/argument injection, aim at options rather than metacharacters (`-o`, `--output`,
   `--config`, `@file`, `|`, `;`, `$IFS`) - 24.7% of this bucket is argument injection.
4. For template injection, submit arithmetic that the engine evaluates (`{{7*7}}`, `${7*7}`,
   `#{7*7}`) and then move to sandbox escape payloads for the specific engine.
5. Escalate to code execution only as far as needed to prove it, and keep the proof benign
   (`id`, `whoami`, or DNS callback - never beyond that).

## Severity guide
SQLi on read-only data or an authenticated low-privilege surface: High. Auth bypass, data
extraction at scale, or write access: Critical. Command/code execution: Critical. Template
injection that only reflects: Medium/High until you escape the sandbox.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "SQL Injection" --min-votes 25
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "argument injection|--config|\\$IFS" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "ssti|jinja2|twig|freemarker" --limit 15

## Pitfalls
- Automated scanner output without a manual proof gets closed; show the extracted datum or the
  boolean/time differential.
- Distinguish "the plugin has an advisory" from "this instance is vulnerable": many are dup of
  CVE reports already filed (908 reports reference CVEs).
- Time-based proofs must respect load: a `SLEEP(30)` on a production endpoint is abusive.
- Escaped quotes in a response do not mean "not injectable" - test both quote styles and the
  numeric context, and check headers the app logs.

