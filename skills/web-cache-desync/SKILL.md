---
phase: "assess→exploit"
name: web-cache-desync
description: "Invoke this skill when a CDN, reverse proxy or shared cache sits in front of the app, or when a load balancer forwards requests to a second parser: web cache poisoning, cache deception, and HTTP request smuggling/desync (CL.TE, TE.CL, TE.TE, H2 downgrades). It carries the unkeyed-input probe, the desync detection that does not need a second victim, and the proof that a clean client receives the poisoned object."
---

# Cache and desync rails

Both classes live in the seam between two HTTP parsers: a cache that keys on one thing and forwards
another, or a front end and a back end that disagree about where a request ends. Each rail runs five
beats — **fires, detect, decide, exploit, prove** — and inherits `operator-protocol`.

## Boundaries (read before the first probe)

1. **Poison only keys we control and can purge.** The proof needs one poisoned object fetched by our own
   clean client; never leave a poisoned response live for other users, and verify the purge at the end.
2. **No cache-busting lottery.** Every probe carries a unique cache-buster (`?cb=<random>`) so a poisoned
   variant cannot be served to a stranger while we test.
3. **Smuggling is a low-rate class.** Two connections, one controlled pair of requests; never a burst
   that could poison a shared connection for real traffic. Stop on the first cross-user effect.
4. **Record as you go**: the cache key observed, the header that changed the response, the two fetches.

## Rail 1. Web cache poisoning

**Fires.** A cached edge answers (`age`, `x-cache`, `cf-cache-status`, `x-served-by`, `x-varnish`,
`x-proxy-cache`), and any input the cache does not key on influences the response body, a redirect or a
header.

**Detect — find which inputs are unkeyed.**
1. Confirm caching: two identical GETs, second shows `age` > 0 / `HIT`.
2. Send an unknown header that a debug or routing layer might echo: `X-Forwarded-Host: cb.example`,
   `X-Host`, `X-Forwarded-Scheme: http`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`,
   `Forwarded`, `X-HTTP-Method-Override`. Watch body, `Location`, `Content-Type`, `Link`.
3. If the app reflects a parameter into a cached page, that parameter is the unkeyed input: a
   cache-buster on a different parameter keeps the poisoned key stable.
4. Header-normalisation tricks: case, whitespace, duplicate headers, `X-Forwarded-Host` twice,
   hop-by-hop `Connection: close, X-…` (the front drops a header the back trusts).

**Decide — what the poisoned object reaches.** A reflected value in the HTML body → stored XSS for every
cache-hit user. A `Location` header → redirect poisoning. A JSON field (nonce, `apiBase`) → script/API
redirection. A `Content-Type: text/html` on a `.js` path → script execution. The cache TTL is the
finding's exposure window: record `cache-control`, `s-maxage`, `age`.

**Exploit and prove, in this order:** request 1 carries the malicious header with the cache-buster;
request 2 is a **clean** client (no header, same cache key) and receives the poisoned object. Save both
exchanges with the cache status header visible. Then purge and confirm a third clean fetch is normal.

## Rail 2. Cache deception

**Fires.** An authenticated page can be cached by a path suffix the backend ignores and the cache does
not: `/account` cached, `/account/profile.css`, `/account/x.js`, `/account/%2e%2c`, `/account;.css`,
`/account%3f.css`, `/account/..%2fprofile.css`.

**Detect.** Request your own authenticated page with each suffix; a `HIT` (or a second anonymous fetch
returning your data) is the signal. The control: the anonymous fetch of the plain path is a login
redirect.

**Prove.** Our own account's page served to a session-less client — the response body carries our data
(the user field, an order id) and the cache header says `HIT`. Then purge.

## Rail 3. Request smuggling / desync

**Fires.** A front end (CDN, nginx, ELB, Envoy) forwards to a back end on a reused connection, with any
`Content-Length`+`Transfer-Encoding` ambiguity or an HTTP/2→HTTP/1.1 downgrade.

**Detect — timing differential first, no victim needed.**
- CL.TE: send `Content-Length` shorter than a body that also carries `Transfer-Encoding: chunked`; if the
  back end reads chunked, the tail is prepended to the **next** request on the same connection → that
  next request 404/405 or times out. A consistent delay (front waits for the back end that waits for
  more bytes) is the classic signal.
- TE.CL: reverse the sizes; the front forwards the chunked body it does not understand as a whole.
- TE.TE: obfuscate one header (`Transfer-Encoding: xchunked`, `Transfer-Encoding : chunked`, duplicate
  `Transfer-Encoding: chunked` + `identity`); one parser ignores it.
- HTTP/2: `H2.CL`/`H2.TE` — a `content-length` header or `transfer-encoding: chunked` inside HTTP/2 that
  the front copies into the downgraded HTTP/1.1 request; CRLF in a header value (`foo\r\nX: y`) in the
  v2→v1 translator.

**Tools, not guesses.** `smuggler.py`, `h2cSmuggler`, `http2smugl`; Burp's HTTP Request Smuggler
extension. Then confirm by hand with two raw sockets.

**Decide.** Confirmed desync with a **controlled** prefix on our own next request → we can poison the
next request's route or capture a response. A cross-user capture is the high impact and needs the
permission of the impact budget; if it would touch a real user's request, stop at the route-poisoning
proof on our own pair and write the limit.

**Prove.** The two raw exchanges: the smuggled prefix consumed by our second request, with its altered
response; or our own second request answered with the first's response. Save both with timestamps and
the connection reuse shown (`Connection: keep-alive`).

## Completion self-check

- `record_coverage` technique is `cache-poison`, `cache-deception` or `desync-clte|tecl|tete|h2`.
- The control is present: a clean fetch of the same key before poisoning, and after the purge.
- A ruled-out row names what was sent (the header, the obfuscation) and what the edge and origin
  answered — "no cache headers seen" is a negative only when the header list is quoted.
- Reference material: `pentest/references/hacktricks/pentesting-web/cache-deception/`,
  `.../http-request-smuggling/`, `.../http-response-smuggling-desync.md`.
