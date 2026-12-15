---
phase: "assess→exploit"
name: h1-client-side
description: CSRF, clickjacking, DOM and client-side impact chains from disclosed reports.
---

# h1-client-side — HackerOne disclosed-report techniques (self-contained)

# CSRF, Clickjacking, DOM-side bugs

Corpus: 529 reports (CSRF 421, UI redressing/clickjacking 108) - 15.3% paid, median $300,
mean $860, max $10,000. Severity: 205 unrated, medium 139, low 92, high 55, 27 `none`. This is
a low-base, low-median class where *only the impact story* decides payment.

## What the paid reports look like
- **Method confusion on a protected endpoint.** GitLab protected GraphQL mutations with
  `X-CSRF-Token` on POST - a `GET /api/graphql` executed the same mutations with no token
  (1122408, $3,370). Same pattern appears wherever a framework enforces protection per-method.
- **Integrations and OAuth callbacks.** The Slack integration setup flow had no CSRF protection
  so an attacker could bind their own Slack workspace to the victim's account (170552, $2,500).
  Any `state`-carrying connection flow is worth testing with the state removed or replayed.
- **Token present but not verified.** HackerOne's login accepted a request where the
  `authenticity_token` was not properly checked (834366, $500) - "they think it's protected"
  is the finding.
- **App-local transports bypass web protections.** Periscope's Android deeplink performed a
  CSRF-able follow action even though the website required confirmation (583987, $1,540).
- **Framing still works in the real world.** `X-Frame-Options: ALLOW-FROM https://twitter.com/`
  is unsupported by most browsers, leaving Periscope framed (591432, $1,120). Always check the
  header that actually applies, on every subdomain, not just the parent.

## Testing recipe
1. For every state-changing request: replay it (a) without the token, (b) with another
   session's token, (c) as `GET` instead of `POST`, (d) with `Content-Type: text/plain` or
   `application/x-www-form-urlencoded`, (e) with a `Origin`/`Referer` header removed.
2. Check the *oldest* endpoint of a feature - v1 APIs, `/legacy/`, mobile endpoints, embedded
   widgets, and app deeplinks often keep working after the current UI is fixed.
3. For clickjacking: enumerate subdomains and look for missing `frame-ancestors`/`X-Frame-Options`
   or a browser-unsupported `ALLOW-FROM`; the demo must show the framed action being clicked.
4. DOM-side extras in this bucket worth testing: `postMessage` without origin checks, overly
   permissive `Access-Control-Allow-Origin` on authenticated endpoints (81 reports mention ACAO
   corpus-wide), and DOM XSS via `location.hash`/`document.referrer`.
5. Frame the impact: CSRF on a read action is nothing; CSRF on email/password change, 2FA
   disable, integration binding, or payment is High/Critical.

## Severity guide
No impact demonstrated: `none`/Low. State change on the victim's account with security
consequence (email change, 2FA off, integration bind, OAuth grant): High. Leading directly to
account takeover: Critical. Clickjacking: Low/Medium unless a sensitive one-click action is
exposed.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Cross-Site Request Forgery" --grep "get request|method" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "UI Redressing" --grep "x-frame-options|frame-ancestors" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "postmessage|access-control-allow-origin" --limit 15

## Pitfalls
- Modern browsers default to `SameSite=Lax`, so a naive CSRF PoC often fails - verify the cookie
  attributes and that your cross-site request truly carries credentials.
- Clickjacking reports are frequently closed as informational when no sensitive action can be
  framed; pick the action before writing.
- Same-site vs same-origin mistakes in the PoC are the usual false positive; test the real
  cross-site path with a page on a different registrable domain.
- This class has the lowest median ($300) of the web classes - do not invest a week in it.

