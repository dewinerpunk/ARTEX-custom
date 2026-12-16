---
phase: "assess→exploit"
name: web-client-side
description: "Invoke this skill when the caller's input or another user's content is rendered in a browser: reflected, stored or DOM XSS; client-side prototype pollution; postMessage and DOM-sink trust; CSP and browser-side bypasses. It carries the context-decision table, the payload that survives each encoder, and the browser artefact that proves execution — not a scanner guess."
---

# Client-side rails: XSS and the browser as a trust boundary

XSS is the class most often closed on a scan result and most often reopened by a second look. Each rail
runs five beats — **fires, detect, decide, exploit, prove** — and inherits `operator-protocol`. The
proof is always **execution in a browser we control**, with the payload stored or reflected by the
server, and the artefact saved. A reflected `{{7*7}}` or a `nuclei` hit is a lead, never a finding.

## Boundaries

- Execute only in **our own** session and **our own** stored objects. Never fire a payload that would run
  in a real user's browser: no stored XSS left live on a shared page, no payload in a public profile.
- A stored payload is **removed** after the proof unless removal itself is part of the finding; record
  the cleanup request.
- A session token obtained by execution is shown once, then dropped; it is never replayed against the
  user's data beyond the single read that proves the theft (global 2-35: our own data is never impact).
- No scanner as detection: `nuclei`/`dalfox` may seed the list, but the verdict comes from the context
  table below and a browser.

## Rail 1. Reflected XSS

**Fires.** A parameter is echoed into the response: search, error, `next`, a 404 page, a share preview,
a locale/currency switch, an API error envelope rendered as HTML.

**Detect — locate the reflection and its context first.** Send a marker with every special character
`"'><(){}[];:/xq` and find it in the body. Then decide the context, because the context decides the
payload:

| reflection lands in | break out with | note |
|---|---|---|
| HTML text | `<img src=x onerror=alert(1)>`, `<svg onload=…>` | `<script>` may be filtered by an HTML sanitizer |
| attribute value, double-quoted | `"><img …>` | unquoted: `<img …>` alone |
| inside `<script>`, string | `';alert(1)//`, `</script><img …>` | check escaping of `'`, `"`, `\`, `</` |
| `href`/`src` URL | `javascript:alert(1)`, `data:text/html,…` | scheme allowlist may allow `javascript:` |
| inside `<style>`/CSS | `</style><img …>`, `background:url(javascript:…)` | CSS context is rare, high value |
| JSON echoed into HTML | `"</script><img …>"` | JSON encoding (`\u003c`) is the control |

**Decide.** HTML-encoded (`&lt;`) everywhere → the control, record the negative. Encoded for `<` but not
`"` → attribute break. Encoded for quotes but not `'` → single-quoted attribute. `Content-Type:
text/html` on an API echo → the JSON-into-HTML case. A WAF that blocks `<script>` only → event handlers,
`<svg>`, `<details open ontoggle>`, `<math><mtext>`.

**Exploit.** The payload's job is one of: `document.domain` capture into our listener (proves execution
and origin), a cookie read **on our own session**, or a form action rewrite on a page only we load.

**Prove.** The browser console/network artefact showing the listener hit with the target's origin, or a
screenshot of the DOM change. Save the exact request, the encoded payload and the response before the
finding is written.

## Rail 2. Stored XSS

**Fires.** Any field that is written once and read elsewhere: profile name, bio, address, ticket,
comment, filename, invoice note, admin-page display of user input, PDF/e-mail rendering of user data.

**Detect.** Write a marker **in our own account**, read it back from every surface that renders it —
the public profile, the admin panel (a role we hold), the export, the e-mail notification. The stored
XSS is the one that survives a reload and a re-login.

**Decide.** Renderer matters: an admin panel rendering a user field is the highest-impact shape (self-XSS
is not a finding; admin-rendered user content is). Check each sink separately — a field may be encoded on
the profile page and raw in the export CSV opened as HTML.

**Exploit and prove** exactly as Rail 1, but with the artefact being the **reload** of the victim-side
surface (our second account or our admin view) executing. Then clean up.

## Rail 3. DOM XSS

**Fires.** Data from `location`, `document.referrer`, `window.name`, `postMessage` or storage reaches a
sink without server involvement: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
`eval`, `setTimeout(string)`, `Function`, `src`/`href` assignment, `jQuery.html()`, Angular
`bypassSecurityTrust*`.

**Detect — source → sink, in the bundle.** Read the JS (the map in `/map` mode holds it): every
`location.hash`/`search`/`name` read and the sink it lands in. Tools: `dom-invader`-style static pass,
then a manual PoC in the browser. **The fragment is the usual transport** — it never reaches the server,
so a server-side scan cannot see it.

**Decide.** `innerHTML` + `location.hash` → direct. Sanitizer present → check its version against known
bypasses; a `DOMPurify` older than the fix is itself the rail. Client-side router (`/#/path`) → the
route handler is the sink.

**Prove.** The payload in the fragment, the browser network entry or `alert`/console artefact, plus the
DOM snapshot after execution. A sink found in code with no reachable source is `needs_follow_up` with the
source named.

## Rail 4. Prototype pollution

**Fires.** A recursive merge/assign on caller-controlled JSON or query parameters: `_.merge`,
`Object.assign` loops, `qs`/`querystring` parsing, `JSON.parse` into a config object, a query builder.

**Detect — one probe, two surfaces.**
- Server-side (Node): send `{"__proto__":{"polluted":"yes"}}` then read a response that reflects a
  polluted default. Also `{"constructor":{"prototype":{"polluted":"yes"}}}` — the bracket form
  `__proto__[polluted]=yes` is what query parsers accept.
- Client-side: `?__proto__[polluted]=yes` in the URL, then check `({}).polluted` in the console after
  load.

**Decide — pollution to impact.** Pollution alone is Low. The finding is the **gadget**:
- Express/`ejs`/`pug` options polluted → template options → `outputFunctionName` RCE (EJS ≤ 3.1.6).
- `child_process` options (`shell`, `env`, `NODE_OPTIONS`) → command execution.
- `status`/`body` pollution in a framework renderer → response splitting.
- Client-side gadget: a library that reads a polluted key into an XSS sink.
No gadget found → record `no_issue_found` with the pollution probe and the gadget classes tried.

**Prove.** The polluted property read back from a second request in a separate process, and the gadget's
effect (`id` output, a rendered template, a changed status code). Name the library and version.

## Rail 5. The browser trust boundary (postMessage, clobbering, CSP)

- **postMessage without origin check**: a listener that acts on `event.data` without comparing
  `event.origin` is a cross-origin write primitive. Prove with our own page in an iframe posting a
  payload; capture the effect.
- **`document.domain` relaxation**: a subdomain that sets `document.domain = 'example.com'` merges its
  origin with every sibling; XSS on the weakest sibling then reads the strongest.
- **DOM clobbering**: `id`/`name` on injected HTML shadowing `document.x`/`window.x`; try
  `<form id="config"><input name="url" value="//evil"></form>` where the script reads `config.url`.
- **CSP**: `unsafe-inline`/`unsafe-eval` present is the finding's enabler; a strict CSP with a JSONP
  endpoint or an allowed CDN is the bypass; `base-uri` missing allows `<base href="//evil">` for
  relative scripts.

## Completion ladder — sink found, render blocked (SPA / validation)

A `dangerouslySetInnerHTML` / `innerHTML` sink with a write route that stored raw markup is a
**strong stored-XSS lead**, not a closed negative. Prove the render before you write the finding:

1. **Map write and read from the bundle.** Record the exact method, route, JSON shape and render
   component. A raw `<b>` accepted in description and returned by an API is storage proof only;
   execution needs the rendered page.
2. **Satisfy validation by field, from its own errors.** Each 422 key names the missing field; pull
   the exact nested shape (`*_attributes` arrays, `<key>-state-postcode` location keys, enum values)
   from the app bundle and replay the smallest complete object. Try creating with all required
   fields in one request instead of patching an incomplete draft.
3. **If one helper endpoint is 500 (autocomplete, preview), use the real UI.** Drive the wizard with
   Playwright/headless Chrome as A, fill the form through the rendered controls, publish, then open
   the public listing URL in a clean browser as anon and as the second identity. Also try the
   sibling object type (property `/list-place`), another listing, and `?preview=true` / preview API
   before publishing.
4. **Enumerate other sinks for the same stored field.** Listing title/description, property
   description, messages/conversation bodies, inspection notes, saved-search name, profile bio,
   report/abuse forms, email templates, admin moderation screens. A field that rejects `<` on one
   route may be rendered raw on another; test each (write → read-back → rendered page) separately.
5. **Payload ladder when the field accepts markup.** Start canary `<b>canary</b>`; then quote-free
   event tags (`<img src=x onerror=...>`, `<svg onload=...>`, `<details open ontoggle=...>`,
   `<math><mtext>`), attribute break, mXSS/sanitizer variants, `javascript:` in `href`/`src`.
   If Akamai blocks quote+event, try slash-separated/no-space tags, HTML entities, Unicode escapes,
   different context fields and content-types — and record which bytes were blocked vs stored.
6. **Proof.** Browser console/DOM or listener hit with the target origin, first as A then as the
   victim surface (anon or B). A 500 on the only route you tried is recorded as `needs_follow_up`
   with the exact next request, never `ruled_out`.

## Completion self-check

- The class is closed with a `record_coverage` row whose `technique` names the rail
  (`xss-reflected`, `xss-stored`, `xss-dom`, `prototype-pollution`) and whose `control` is the encoded
  request returning the same page with the marker inert.
- Every ruled-out row quotes the encoding that held, not "no XSS found".
- A confirmed row carries the browser artefact path and the cleanup request.
- Reference material: `pentest/references/hacktricks/pentesting-web/xss-cross-site-scripting/`,
  `.../deserialization/nodejs-proto-prototype-pollution/`, `.../postmessage-vulnerabilities/`.
