---
phase: "assess→exploit"
name: h1-xss
description: Web XSS (reflected/stored/DOM), sanitizer bypass and exploitation techniques from disclosed reports.
---

# h1-xss — HackerOne disclosed-report techniques (self-contained)

# XSS (Reflected, Stored, DOM) - 1,854 reports

Corpus: 1,854 reports - **the highest-volume class** but only 17.5% paid; median $500, mean
$1,314, max $16,000. Severity: medium 759, unrated 476, high 282, low 271, critical 44. Loudest
programs: deptofdefense 254, shopify 126, automattic 57, gitlab 57, nextcloud 55. XSS is the
volume game; severity comes from *where* the markup lands, not from the alert box.

## Corpus signals (share of the 1,854 bodies)
- `svg|onload|onerror` 30.7%, attribute-break (`">`, `'>`, `<img`) 23.1%, `<script` 18.6%.
- `document.cookie` 24.4% - cookie theft is still the default impact story.
- `waf|filter|bypass|sanitiz` 23.4% - a quarter of reports are about defeating a sanitizer.
- Stored via file/filename/avatar/profile 12.7%; `preview|render|export|pdf` 9.7%.
- `mutation|mxss|sanitize` 9.8%, `javascript:` URIs 9.1%, CSP mentioned in only 5.5%,
  markdown/bbcode 3.5%, DOM/`postMessage`/`location.hash` 3.2%, `blind` 1.2%.

## Where it actually hides
- **Markup renderers, not raw HTML fields**: wiki/RDoc/Markdown pages (662287 GitLab RDoc, $3,500:
an image-link syntax accepted a `class` attribute), bbcode chat clients (409850 Steam, `$7,500`:
a `[url]` tag accepted a `javascript:` URI inside a React/Electron client, escalated to RCE),
wiki slugs (526325 GitLab: page slug set to `javascript:` plus a markdown link).
- **Filenames and metadata**: upload a file named `"><img src=1 onerror=...>` (1010466, $1,000,
blind XSS in a support-chat uploader, reached via CSRF to skip the token).
- **DOM sources with surprising trust**: a `location.hash` parameter fed an analytics script that
built JS with it (146336 Slack).
- **Preview / export / render pipelines**: HTML to image/PDF/video renderers execute or leak
  markup; 9.7% of the corpus touches these.
- **Admin-only surfaces** (254 reports on deptofdefense) - the classic blind XSS target; the
  corpus mentions blind payload infra in ~1% of bodies and `collaborator`-style tooling in ~1%
  of all reports, so expect to host your own callback.

## Testing recipe
1. Find every place user input is *rendered*, not just reflected: profile/company names, custom
   fields, filenames, wiki/markdown, chat, email templates, PDF/image export, admin review
   screens, error pages that echo the request.
2. Start with a harmless canary (`h1canary<b>1</b>`, then attribute break) to see how the value
   is escaped; only then pick the payload shape. The 23% attribute-break share says context
   escape - not a raw `<script>` - is what usually lands.
3. Assume a sanitizer is present and treat it as the puzzle: nested/mutation tricks (`mXSS`),
   unusual-but-valid HTML (`<svg>`, `<math>`, `<details open ontoggle>`), tag/attribute aliasing,
   `javascript:` in `href`/`src`/`action`, and double-encoding.
4. For stored XSS, prove persistence across sessions, then escalate: read the CSRF token or
   session via a same-origin fetch, act as the victim, or (Electron/Cordova clients) attempt
   local-file or native-bridge access.
5. Blind XSS: plant the canary where a privileged user (support, admin, triager) will render it,
   and keep the callback low-noise.

## Severity guide
Reflected, needs victim to click and paste: Low. Reflected with a one-click delivery link:
Medium. Stored, any user who views a page: High (this is the $1,500-3,500 band). Stored on an
admin/support surface, or leading to ATO/RCE: Critical (409850). "Only alert(1) in my own
session" (self-XSS): informational, and the single most common rejection here.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Cross-site Scripting" --grep "markdown|bbcode|wiki" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "XSS" --grep "mutation|mxss|sanitiz" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "thought|lab|xss hunter|blind xss" --limit 10

## Pitfalls
- Many XSS reports are dup of a fixed report; the corpus shows bypasses are where new payment
  lives (484434: same imgur surface, different bypass, still accepted).
- Do not report a sanitizer bypass without a rendering sink; triage will ask for the alert.
- CSP rarely blocks these reports (5.5%), but do check whether the sink is on a page where the
  script actually runs for the victim.
- 476 of 1,854 carry no severity label - do not assume an unlabelled XSS was paid.

