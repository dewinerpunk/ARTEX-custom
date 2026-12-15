---
phase: "assess→exploit"
name: h1-protocol-and-parsing
description: Protocol and parsing vulnerability techniques from disclosed reports.
---

# h1-protocol-and-parsing — HackerOne disclosed-report techniques (self-contained)

# Protocol, Parser and Redirect Bugs

Corpus: 633 reports (path traversal 229, open redirect 271, CRLF 58, request smuggling 65) - 19.3%
paid, median $500, mean $1,963, max $29,000. Top programs: nodejs-ecosystem 66, deptofdefense
56, curl 43, ibb 31. The median is low but the tail is enormous: parser bugs in the right place
are $20k Critical.

## Corpus signals (share of 633)
- `redirect` 41.5% - redirect handling is the most common primitive in this bucket.
- `curl|burp|smuggl` 31.6%, parser differences (`differ|bypass|parse`) 23.7%.
- Traversal strings (`../`, `..%2f`, `%2e%2e`) 25.4%; `content-length|transfer-encoding` 16.1%;
  cache 10.4%; CRLF 10.4%; nginx/haproxy/cloudfront 6.2%.

## What the paid reports look like
- **Traversal hidden in a feature, not a path parameter**: GitLab's `UploadsRewriter` copied
  uploads when moving an issue and never validated the file name, giving arbitrary file read
  through the markdown pattern `[x](/uploads/<secret>/<file>)` (827052, **$20,000**, Critical).
  Look for file-copy/rewrite/import features, not just `?file=`.
- **Open redirect: low on its own, High when chained.** A bare `////bing.com` rewrite paid $100
  (504751), a login `?host=` link-poisoning paid $150 (299835), but a `next=` parameter that
  accepted `javascript:` became XSS (683298, $1,540) and an OAuth `redirect_uri` leak of access
  tokens paid $750 High (665651). Always test the redirect parameter for `javascript:`, double
  encoding, `@`, backslashes, and token leakage before rating it Low.
- **Smuggling needs a real parser disagreement**, documented as front-end CL vs back-end TE with
  a Turbo Intruder desync script (726773, $750 High). Confirm with timing/differential, not a
  single anomalous response.
- **Cache and header handling**: cache poisoning/DoS via `X-Forwarded-Port`/`X-Forwarded-Host`
  (409370, in `references/business-logic.md`), host-header routing, and CRLF injection into
  response headers/redirects (10.4% of this bucket).

## Testing recipe
1. For every redirect/return/next/url/callback parameter: try `//evil.com`, `////evil.com`,
  `https://target.com@evil.com`, `\/\/evil.com`, `%2f%2fevil.com`, and `javascript:` + `data:`;
  then check whether credentials or tokens ride along in the redirect.
2. For traversal: find features that copy, move, import, rewrite, extract, or preview files.
  Encode the separator (`..%2f`, `..%5c`, `....//`), double-encode, and try absolute paths.
3. For smuggling/desync: compare front-end and back-end parsing (`CL.TE`, `TE.CL`, `TE.TE`
  obfuscation, `Transfer-Encoding: chunked` variants) with clamped timing tests and a desync
  script; look for the front-end being nginx/HAProxy/CloudFront in front of an app server.
4. For cache issues: unique cache buster first, then check whether your poisoned response is
  served to a second, clean client.
5. Ask what the primitive reaches before rating: file read, token theft and desync are High/Critical;
  a cosmetic redirect is Low.

## Severity guide
Open redirect alone: Low. Open redirect with token/credential leakage or XSS: High. Arbitrary
file read: High/Critical. Working request smuggling or cache poisoning with impact: High/Critical.
CRLF into headers: Medium/High.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Path Traversal" --min-votes 20
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "transfer-encoding|content-length" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Open Redirect" --grep "redirect_uri|token" --limit 15

## Pitfalls
- Many redirect parameters validate the host with a substring match (`startswith`) - the shadow
domain and `@`-tricks are exactly what those miss.
- A "redirect" that only lands on the same site is not a finding; prove external destination
  plus a security consequence.
- Desync tests can disrupt shared infrastructure; keep them non-destructive and stop at proof.
- Cache-poisoning PoCs must not poison a live cache for real users; use a cache buster and a
  short window.

