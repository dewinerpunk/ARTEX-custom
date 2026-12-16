---
phase: "all"
name: skill-router
description: "MANDATORY FIRST SKILL: invoke at the start of every hunt intent and before testing any class. Routes the surface/technology/class to the exact class skill, defines the recon -> auth -> class test -> chain -> proof workflow, enforces authenticated coverage and skill citation, and keeps token spend on high-impact leads."
---

# Skill router — one rail from surface to proven high-impact bug

Invoke this skill before any probe. Then invoke the exact class skill named below (`Skill {"name": "..."}`).
Where this router and a loose plan disagree, this router wins. A class tested without its skill cited is
unfinished work.

## 1. Workflow (never skip a rung)

1. **Read the graph first** — task brief, assets, confirmed facts, open coverage rows, existing intents and
   findings. Never re-discover what a fact already holds. No duplicate recon intent.
2. **Recon and surface map** — one pass, breadth first, every in-scope host: `recon-exploit-flow` first on the
   anonymous phase (robots/sitemap/source-map/OpenAPI checks → recursive click/flow/network tree including
   POST/GraphQL requests without URL changes → JS bundle/lazy-chunk harvest for hidden endpoints, params and
   secrets → source→sink taint inventory into `/workspace/map/<host>/<phase>/`), then extend with
   `api-recon`, `route-discovery`, `bbot-recon`, `recon-diff`, `pt-recon-network`, `pt-network-services`,
   `pt-web` for served static/backup files, DNS/CNAME, exposed panels, headers/cache and non-HTTP ports.
3. **Authentication rung comes before class tests** — if the host has a login/signup/OTP/OAuth, obtain our own
   session first (`auth-flows`, `auth-account-takeover`). A CAPTCHA or bot check is solved in-run by the worker
   (`captcha-solving` skill + `captcha-tool`/`playwright-cli` headless browser); `ask_operator` is only for an
   SMS/e-mail OTP or a blocker after self-solve routes fail. Authenticated coverage is mandatory: anonymous-only
   is NOT a complete pass when a login exists. After login, repeat the `recon-exploit-flow` pass with A (and
   B) in a separate auth directory, diff anon vs auth routes/endpoints/hidden params, then run the class matrix
   with identity A and identity B (cross-account/cross-tenant/role swap).
4. **Class matrix per surface** — for every request that returns sensitive data or performs an action, test every
   parameter recursively: owner/id swap (anon, own, peer, admin), value mutations (empty/missing/null/dup-key/
   array/type-swap/negative/huge/unicode/mass-assign), method swap, replay/race, injection, SSRF, XSS, cache,
   access-control/BFLA. Close a class only with an exact request and verdict; never retire after one failed
   payload on one endpoint.
5. **Escalate every lead to the highest reachable outcome** — name the gate, then run the seven bypass routes
   (`gate-bypass-ladder`), chase the strongest identity/object, prove impact with real data
   (`impact-chain`, `exploit-completion`, `high-impact-only`).
6. **Verify and report** — reproduced artefact, control request, exact request/response, severity from the proven
   chain (`finding-validator`, `finding-evidence`, `report-standard`, `report-writing`, `triage-validation`).
   Report Medium/Low too when confirmed, but spend most tokens on High/Critical chains.

## 2. Surface / class -> skill map

**Discipline and workflow:** `operator-protocol` (every round), `skill-router` (this), `recon-exploit-flow` (every new host/phase), `high-impact-only`, `captcha-solving`, `playwright-cli`,
`impact-chain`, `gate-bypass-ladder`, `exploit-completion`, `finding-evidence`, `finding-validator`,
`finding-skeleton`, `evidence-hygiene`, `report-standard`, `report-writing`, `triage-validation`, `recon-diff`.

**Recon, surface, API:** `api-recon`, `route-discovery`, `bbot-recon`, `api-security`, `hunt-shadow-api`,
`pt-recon-network`, `pt-network-services`, `pt-tooling`, `pt-web`, `asset-programme`.

**Web access control / auth:** `web-access-control`, `access-control`, `auth-flows`, `auth-account-takeover`, `captcha-solving`, `playwright-cli`,
`hunt-session`, `hunt-mfa-bypass`, `framework-auth-bypass`, `hunt-host-header`, `power-pages-object-auth`,
`h1-access-control`, `h1-auth-session`, `h1-framework-auth-bypass`.

**Injection / RCE / SSRF / files:** `web-injection`, `hunt-sqli`, `hunt-ssrf`, `hunt-file-upload`, `php2shell`,
`pt-injection-rce`, `pt-ssrf-idor`, `pt-waf-smuggling`, `h1-injection`, `h1-ssrf`, `h1-rce-chains`,
`h1-memory-corruption`, `h1-protocol-and-parsing`.

**Cache, CDN, headers, desync:** `web-cache-desync`, `hunt-cache-poison`, `hunt-http-smuggling`, `hunt-cors`,
`web-origin`, `hunt-host-header`, `pt-waf-smuggling`, `h1-protocol-and-parsing`.

**Client-side:** `web-client-side`, `client-side`, `hunt-cors`, `h1-xss`, `h1-client-side`.

**Business logic, payments, races, tokens:** `business-logic-payments`, `hunt-business-logic`,
`hunt-race-condition`, `token-economy-and-payment-flows`, `h1-business-logic`, `h1-token-economy-and-payment-flows`.

**Info disclosure, secrets, source/code:** `info-disclosure-secrets`, `web-client-side`, `codeaudit`, `gsc-sast`,
`patch-diff`, `h1-info-disclosure`, `h1-crypto-transport`.

**Frameworks and stacks:** `hunt-aspnet`, `power-pages-object-auth`, `framework-auth-bypass`, `api-security`,
`h1-framework-auth-bypass`.

**Infrastructure, services, hosts:** `network-services`, `pt-network-services`, `pt-linux-containers`,
`pt-windows-ad`, `cloud-attack`, `ad-and-lateral`, `nuclei-scan`, `scopesentry`.

**Mobile, reverse engineering, AI, crypto, hardware, checklists:** `mobile-android`, `pt-mobile`, `ghidra`, `rea`,
`edr-bypass-re`, `third-party-code-review`, `pt-ai-reversing-crypto`, `pt-checklist`, `pt-web`.

**HackerOne disclosed technique libraries (self-contained):** `h1-xss`, `h1-access-control`, `h1-info-disclosure`,
`h1-auth-session`, `h1-injection`, `h1-ssrf`, `h1-rce-chains`, `h1-business-logic`, `h1-client-side`,
`h1-framework-auth-bypass`, `h1-token-economy-and-payment-flows`, `h1-crypto-transport`, `h1-memory-corruption`,
`h1-protocol-and-parsing`.

## 3. High-impact first rules (token efficiency)

- **Lead beats rail.** If a confirmed or strong fact names a concrete chain (forged JWT, exposed admin surface,
  cache mixup, object id), spend the next intent on proving and escalating that chain before generic mapping.
- **One hypothesis, one request; batch reads.** No curl loops for enumeration: use a fuzzer/parser writing to a
  file and read the parsed result. Never read a 500 KB JS bundle into context — harvest and grep it.
- **Query before acting; write the delta.** Every fact/verdict carries `[CONFIRMED]`/`[LIKELY]`/`[UNVERIFIED]`
  and the technique/skill applied (`skill:<name>`).
- **Stop a class with an exact negative request** once its gate is named and the bypass routes are recorded.
- **Lead debt beats new breadth.** A `needs_follow_up` row with a named blocker (a static
  `dangerouslySetInnerHTML` sink + stored markup, a WAF-blocked parameter with untried families, a
  B-identity-gated access-control row) is the next intent's first target with one concrete request;
  do not open a fresh breadth intent while a strong lead is unresolved. An edge 403, 422, 500 SPA
  shell or own-object 401 is not a negative — record the next request, not `ruled_out`.
- **Parallelism is a budget choice.** At most two worker intents on one host at a time; each names
  its hypothesis and done-when, and does not duplicate an already-closed anonymous surface.
- **Authenticated outcome is the goal:** prove the strongest role/tenant/object the bug reaches, not just a 200.

## 4. Output every intent must leave behind

- New assets/routes/parameters in the graph.
- Coverage rows for each tested (surface, risk/class, actor) with the exact request, verdict and `skill:<name>`.
- Confirmed facts with evidence copied verbatim, and findings only when the attacker outcome is demonstrated.
- Open leads named for the planner when out of this intent's scope.
