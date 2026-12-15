---
phase: "assess→exploit"
name: h1-ssrf
description: SSRF detection, bypass and exploitation techniques from disclosed reports.
---

# h1-ssrf — HackerOne disclosed-report techniques (self-contained)

# SSRF and Server-Side Fetch Bugs

Corpus: 232 reports - **23.7% paid, the highest pay rate of any web class**; median $1,000, mean
$2,225, max $25,000. Severity: medium 84, high 55, critical 41, low 35. Top programs:
deptofdefense 20, nextcloud 18, gitlab 18, h1-ctf 13, stripo 11. If a feature makes the server
fetch a URL, this is where the money is.

## Corpus signals
- `localhost|127.0.0.1` appears in 727 reports corpus-wide; cloud metadata IP `169.254.169.254`
in 49; `file://` in 89; `gopher://` in 6 (rare because modern clients block it).
- The class is small (232) but pays nearly one in four, and 41 are Critical - usually because the
  pivot reaches metadata or an internal admin plane.

## Where the server fetches for you
- **Import / fetch-by-URL features**: GitLab project import accepted `remote_attachment_url`
  (CarrierWave) and pulled an arbitrary URL server-side (826361, $10,000). Avatars, "import from
  URL", feed/webhook testers, screenshot and PDF generators, image proxies, link previews.
- **File processing**: an SVG/HTML upload is parsed before the type check, so `url()` / `xlink:href`
  inside it triggers a server-side fetch (223203 Shopify, $500; 265050 Rockstar emblem editor,
  $1,500 blind with a `#fragment` trick to keep the value absolute). Content-Type and extension
  are checked separately - mismatch them.
- **Trusting the `Host` header**: reverse-proxy misrouting let a request reach
  `${HTTP_Host}/admin/api/graphql` and return internal responses plus the
  `X-Shopify-Access-Token` header (429617, $1,000); GitLab's Jira OAuth callback fetched the
  attacker's `Host` unauthenticated (398799, $4,000).
- **Infrastructure protocols, not HTTP**: Slack's TURN servers proxied TCP/UDP to internal
  addresses and metadata by setting `XOR-PEER-ADDRESS` (333419, $3,500 Critical). Look at
  non-HTTP services (TURN, XMPP, LDAP, SMTP, gopher-like forwarders) with open proxy semantics.
- **Vendor CVEs whose whole content is SSRF**: the ProxyShell-class autodiscover chain
  (1719719, CVE-2022-41040) - 908 reports corpus-wide reference a CVE.

## Testing recipe
1. Inventory server-side fetchers: URL inputs, uploads that embed external references, webhook/
   callback configs, OAuth flows, "preview" endpoints, importers, renderers, and anything that
   accepts `--url`/`link`/`image` parameters.
2. Baseline with a URL you control and log the hit (collaborator-style), then flag which values
are honoured: scheme, port, redirects (`302` to internal), `Host`, DNS rebinding (short TTL).
3. Test the classic targets next: `127.0.0.1`, `169.254.169.254` (+ `/latest/meta-data/iam/
security-credentials/`), `metadata.google.internal`, IPv6 `[::1]`, decimal/octal encodings,
DNS names resolving to private space, and any cloud-internal hostname in the app's own config.
4. Use redirects to bypass allowlists (host check on the first hop only) and try non-HTTP schemes
   only where the client supports them (`file://` for local read, `gopher://` for request crafting).
5. Prove the pivot: show the response content, the metadata credential, the internal service
   banner, or the fact that you reached a port that is not externally routable.

## Severity guide
Blind SSRF, no data returned: Medium. SSRF reading internal responses, or fetching cloud
credentials: High. Credentials obtained, internal admin plane reachable, or the response
returned to the attacker: Critical.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Server-Side Request Forgery" --min-votes 20
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "169\\.254\\.169\\.254|metadata" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "host header" --limit 15

## Pitfalls
- A redirect to your own server is not SSRF; the fetch must be server-side and the response (or a
  timing/differential signal) must be observable.
- Blind SSRF on a program that does not accept "blind" reports is usually closed as
  informational - check the policy first.
- Do not dump metadata credentials. Read the minimum to prove access, and never use them.
- Cloud providers now require IMDSv2 tokens on many hosts; a 401 from `169.254.169.254` is not a
  failed finding, it is the wrong endpoint shape.

