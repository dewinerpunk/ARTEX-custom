# ARTEX skill map

Which skill to load, when. Twenty-eight skills shipped, all bound to the five hunt roles, five groups.
A skill is loaded by the agent that needs it at the moment the surface matches — not at startup, and
not "just in case". The worker's index shows name + description only; the body costs context, so the
rule is one skill per class.

Sources: the platform's own skills (api-recon, api-security, bbot-recon, scopesentry, playwright-cli,
codeaudit, patch-diff, ghidra, rea, gsc-sast, edr-bypass-re, php2shell, third-party-code-review,
finding-evidence, nuclei-scan, hackerone-disclosed-techniques, pentest) plus what was imported from
upstream `s0ld13rr/pentestcode` on 2026-12-14. The merge rationale per upstream file is in
`~/code/legacy/mousepad/docs/pentestcode-upstream/04-artex-merge-matrix.md`.

## Doctrine — load first, load always

| skill | load when | phase |
|---|---|---|
| `operator-protocol` | start of every round; before writing a fact, closing a class or claiming proof | all |
| `finding-validator` | a finding is about to be written as confirmed, or a severity is being set | assess → report |
| `hackerone-disclosed-techniques` | a class is open and "how do people actually find and demonstrate this" is the question | assess |
| `pentest` | the whole engagement needs a lifecycle rail, a command reference, or the hunt doctrine (exhaustion, completion, signal) | all |

## Surface — find it before attacking it

| skill | load when | phase |
|---|---|---|
| `api-recon` | a SPA or API-heavy product: endpoints, parameters, UI trigger points, one mode anon / one auth | recon |
| `bbot-recon` | breadth discovery under a programme's policy: subdomains, hosts, technologies, chain of discovery | recon |
| `scopesentry` | the platform's own asset/scan manager holds the inventory | recon |
| `nuclei-scan` | template scanning a known host or technology set | recon / assess |
| `playwright-cli` | a rendered DOM, a logged-in flow, or a UI-only surface must be driven | recon |

## Web classes — the attack itself

| skill | load when | phase |
|---|---|---|
| `web-injection` | caller input reaches SQL/NoSQL, a shell, a template engine, an XML parser, a filesystem path, an upload handler or a serializer | assess → exploit |
| `web-access-control` | authorization or identity is the question: IDOR/BOLA/BFLA, JWT/OAuth, sessions, mass assignment, CSRF, race, tenant isolation | assess → exploit |
| `api-security` | REST/GraphQL/WebSocket/SOAP beyond recon: authn/authz flaws, GraphQL abuse, business logic, data exposure | assess → exploit |
| `web-client-side` | input or stored content renders in a browser: reflected/stored/DOM XSS, prototype pollution, postMessage and DOM sinks, CSP | assess → exploit |
| `web-origin` | the origin model is the weakness: CORS misconfig, CSRF, open redirect (incl. OAuth code leak), clickjacking | assess → exploit |
| `web-cache-desync` | a CDN/reverse proxy/shared cache fronts the app, or two HTTP parsers meet: cache poisoning, cache deception, request smuggling/desync | assess → exploit |
| `php2shell` | an LFI/file-inclusion foothold on a PHP stack, or `session.upload_progress` is available | exploit |

## Infrastructure and cloud — when the surface is not (only) a web app

| skill | load when | phase |
|---|---|---|
| `network-services` | non-HTTP surface: ports and services, SNMP/IPMI, databases, SMB/NFS/FTP, SSH/RDP, mail, queues, the web-server/CVE layer | recon → exploit |
| `cloud-attack` | cloud-hosted or container-run: SSRF into metadata, IAM escalation shapes, buckets, Kubernetes/kubelet, CI/CD, serverless | exploit |
| `ad-and-lateral` | any foothold exists, or AD/Kerberos/LDAP is reachable: exhaustion cycle, credential harvesting and spraying, adjacency, privilege escalation, pivoting | exploit → post |

## Mobile

| skill | load when | phase |
|---|---|---|
| `mobile-android` | the target ships an Android app or a decompiled APK/IPA is available | recon → exploit |

## Code, binary and supply chain — when source or a binary is in hand

| skill | load when | phase |
|---|---|---|
| `codeaudit` | white-box review of the product's own source | assess |
| `gsc-sast` | a SAST/SCA platform result set must be triaged rather than trusted | assess |
| `patch-diff` | an N-day: a vendor fix exists and the pre-patch build is reachable | assess |
| `rea` | a native binary or application package must be reverse-engineered | assess |
| `ghidra` | static analysis of a native binary through the sidecar | assess |
| `edr-bypass-re` | authorised adversary simulation, telemetry analysis | post |
| `third-party-code-review` | mandatory gate before any downloaded third-party code is executed | any |

## Maintenance

- Add a skill: a directory under `skills/<kebab-name>/` with `SKILL.md` whose frontmatter carries
  `name` and `description` (the description is the only text the agent sees before loading).
- The repo is the source of truth. Two movers, different directions: `./scripts/sync-skills.sh
  diff|push|pull` (repo ⇄ live volume, works from macOS) and `artexctl.py skills sync|grant` in the
  mousepad repo (host dir → container volume, and visibility binding). Nothing else touches the set.
- Visibility: the panel's `agent_skill_visibility` table decides which skills a role may load. A
  skill that exists but has no row for a role is invisible to that role, which is silent and looks
  like a model failure — check it whenever a new skill seems unused.

### Bound set (2026-12-14, revised)

All twenty-eight are bound to planner (2), main agent (3), worker (4), pentest (6) and retester (8):

`ad-and-lateral, api-recon, api-security, bbot-recon, cloud-attack, codeaudit, edr-bypass-re,
finding-evidence, finding-validator, ghidra, gsc-sast, hackerone-disclosed-techniques, mobile-android,
network-services, nuclei-scan, operator-protocol, patch-diff, pentest, php2shell, playwright-cli, rea,
scopesentry, third-party-code-review, web-access-control, web-cache-desync, web-client-side,
web-injection, web-origin`

Why all of them: an unbound skill is invisible and looks like a model failure (the measured cause of
"we have all these skills but nothing fires"), and the index is names-only, so a wider set costs a few
hundred bytes. The rule that keeps the prompt honest is not fewer visible skills — it is **one skill
loaded per class**, stated in `operator-protocol`.
