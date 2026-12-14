# Payload and Signal Patterns in the Corpus

Corpus-derived string frequencies (12,559 bodies + titles, case-insensitive). Use these to pick
the *shape* of a test, and to grep the corpus for real examples of it.

## Payload primitives
| pattern | reports | % | implied test |
|---|---|---|---|
| `payload` | 2,687 | 21.4% | generic payload mention |
| `poc` | 2,753 | 21.9% | the report ships a reproducer |
| `<script` | 598 | 4.8% | raw script tag accepted |
| `onerror=` | 383 | 3.0% | attribute-break path |
| `<svg` | 135 | 1.1% | SVG is the usual bypass carrier |
| `javascript:` | 211 | 1.7% | URI schemes in href/src/redirects |
| `{{ ... }}` | 94 | 0.7% | server-side template arithmetic |
| `${...}` | 174 | 1.4% | JS/EL-style template injection |
| `sleep(`/`pg_sleep`/`waitfor delay` | 113 | 0.9% | time-based SQLi fallback |
| `169.254.169.254` / cloud metadata | 49 | 0.4% | SSRF pivot to credentials |
| `file://` | 89 | 0.7% | local file read via fetch primitives |
| `gopher://` | 6 | 0.0% | request crafting (rare, mostly legacy clients) |
| `..%2f` / `..;/` | 33+5 | 0.3% | traversal with encoded separators |

## Technique and flow markers
| marker | reports | % | implied test |
|---|---|---|---|
| `idor` / `bola` | 251 | 2.0% | object-level authorization |
| `privilege escal` / `privesc` | 232 | 1.8% | role or permission boundary |
| `account takeover` | 276 | 2.2% | the impact framing that gets paid |
| `subdomain takeover` | 634 | 5.0% | dangling CNAME/NS records |
| `open redirect` | 292 | 2.3% | redirect parameter |
| `ssrf` | 357 | 2.8% | server-side fetch |
| `rce` / `remote code execution` | 681 | 5.4% | execution chain |
| `deserializ` | 94 | 0.7% | object deserialization |
| `prototype pollution` | 58 | 0.5% | JS object graph |
| `race condition` | 95 | 0.8% | concurrent duplicate action |
| `cache poison` | 93 | 0.7% | shared cache key |
| `smuggl` | 99 | 0.8% | front/back parser desync |
| `websocket` | 62 | 0.5% | non-HTTP transport |
| `postmessage` | 58 | 0.5% | cross-window messaging |
| `access-control-allow-origin` | 81 | 0.6% | CORS misconfiguration |
| `jwt` / `jsonwebtoken` | 47 | 0.4% | token forgery |
| `oauth` | 253 | 2.0% | flow/`state`/`redirect_uri` |
| `saml` | 53 | 0.4% | assertion handling |
| `2fa` / `otp` / `totp` | 200 | 1.6% | second-factor bypass |
| `mass assignment` | 1 | 0.0% | rare as a label here |

## Tooling actually cited (weak signal for popularity, strong signal for what works)
| marker | reports | % |
|---|---|---|
| `curl` (incl. `curl -` commands 621) | 1,137 | 9.1% |
| `burp` (proxy) | 695 | 5.5% |
| `python` | 484 | 3.9% |
| `asan`/`sanitiz`/`valgrind` | 272 | 2.2% |
| `fuzz` | 178 | 1.4% |
| `collaborator`/`interactsh`/`dnslog` | 116 | 0.9% |
| `grep`/`gf`/`tomnomnom` style pipelines | 160 | 1.3% |
| `gobuster`/`ffuf`/`nuclei`/`amass` | 40 | 0.3% |
| `CVE-20xx-...` references | 908 | 7.2% |

## How to use this file
1. Match the primitive to the sink you found (SSRF + rendered SVG? read `references/ssrf.md`,
   then query for the `fill="url(` pattern).
2. Query the corpus for the exact string you plan to use and read 2-3 real bodies:

    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "onerror=" --limit 10
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "X-Forwarded" --limit 10

3. Prefer the least-noisy primitive that proves the bug; the corpus shows long, clever payloads
   are rarely what gets paid.

## Pitfalls
- Percentages are over ALL bodies, including 2,701 with empty write-up text, so they understate
  prevalence among reports that actually document a technique.
- Strings like `curl` or `python` are context, not proof: a body may mention curl to say it did
  not help.
- These are public post-fix write-ups; the payloads are historic. Adapt, do not paste - a fixed
  target will not reproduce someone else's exploit.
