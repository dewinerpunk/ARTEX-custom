---
phase: "recon"
name: route-discovery
description: 'Invoke this skill when a host''s route space is not yet exhausted and no wordlist exists in the sandbox: building the path corpus, sweeping it paced, fingerprinting the catch-all, and testing parameters, verbs and content types so a surface can honestly be marked exhausted. Not for auth mechanics (api-security) and not for object-level replay (access-control) — this is how the surface those skills test gets found.'
---
# Route and Parameter Discovery

The sandbox has no `/app/skills` and no shared wordlist directory, so the corpus must be materialised in the
task workspace first. This skill carries the list as text; writing it is step one. Until the sweep has run,
any "route space exhausted" claim is false — the platform's discovery gate rejects it without the five-part
artifact this skill produces.

Distilled from `kb/cards/classes/hidden-parameters.md` and `kb/sources/hackerone/references/recon-and-workflow.md`.
Use it after `api-recon` (static map) and before any class skill: those need endpoints that accept requests.

## Boundaries (hard)

- In-scope hosts only, from the task scope. Never sweep a host that is not in `task_scope`.
- Read-only enumeration. No login attempts, no credential stuffing, no state-changing verb against an
  endpoint discovered by guessing; a guessed path that mutates is not a test, it is damage.
- Paced: single-digit requests per second per host, one connection at a time, no parallel floods. A 429/403
  burst means stop that host for the wave, not retry harder. Never a denial-of-service pattern.
- A guessed path returning 200 is not an endpoint until the catch-all is fingerprinted (Phase 1). A SPA
  returning the shell for every path is the default false positive.

## Phase 0 — land the corpus in the workspace (mandatory)

Write the list once per intent, then use the file. Do not reference `/app/skills` from Bash.

```sh
mkdir -p /workspace/w && cat > /workspace/w/paths.txt <<'EOF'
api
api/v1
api/v2
api/v3
api/v4
api/internal
api/private
api/admin
api/partner
api/merchant
api/merchant/v1
api/merchant/v2
api/health
api/healthz
api/readyz
api/livez
api/status
api/metrics
api/version
api/debug
api/test
api/legacy
api/docs
api/swagger
api/swagger-ui
api/swagger-ui.html
api/openapi.json
api/api-docs
api/graphql
api/graphiql
api/auth
api/auth/login
api/auth/token
api/auth/refresh
api/auth/logout
api/login
api/logout
api/token
api/oauth
api/oauth/token
api/oauth/authorize
api/uaa
api/uaa/login
api/users
api/user
api/me
api/account
api/accounts
api/profile
api/settings
api/config
api/payment
api/payments
api/payment/v1
api/payments/v1
api/wallet
api/wallets
api/card
api/cards
api/transaction
api/transactions
api/order
api/orders
api/invoice
api/invoices
api/merchants
api/store
api/stores
api/product
api/products
api/catalog
api/report
api/reports
api/export
api/export/csv
api/import
api/upload
api/download
api/file
api/files
api/notification
api/notifications
api/webhook
api/webhooks
api/callback
api/verify
api/refund
api/settle
api/settlement
api/gateway
api/gw
api/tenants
api/hooks
api/vendor
api/partner
api/enum
api/stats
api/balance
api/balance/details
api/loan
api/loans
api/penny
api/penny/api/web/v1
api/codegen
api/codegen/api/v1
api/online/payment/v1
api/handoff
api/handoff-code
admin
administrator
manage
management
console
dashboard
panel
portal
merchant
merchant/panel
partner
vendor
agent
support
help
crm
report
reports
analytics
billing
invoice
checkout
pay
payment
payments
gateway
ipg
callback
verify
refund
settle
settlement
batch
cron
job
jobs
queue
worker
internal
private
secure
auth
sso
login
logout
register
signup
reset
forgot
otp
mfa
invite
invite/accept
share
download
export
import
backup
restore
migrate
install
setup
updater
update
version
status
health
healthz
metrics
debug
actuator
actuator/health
actuator/info
actuator/env
actuator/mappings
actuator/configprops
actuator/beans
actuator/heapdump
actuator/threaddump
actuator/loggers
actuator/gateway/routes
.git/config
.git/HEAD
.git/refs/heads/master
.git/refs/heads/main
.env
.env.local
.env.dev
.env.production
.env.backup
config.json
config.yml
config.yaml
application.yml
application.properties
bootstrap.yml
web.config
package.json
package-lock.json
composer.json
Dockerfile
docker-compose.yml
Makefile
.htaccess
backup.zip
backup.tar.gz
backup.sql
db.sql
dump.sql
site.zip
www.zip
dist.zip
app.js
app.js.map
main.js
main.js.map
bundle.js
vendor.js
runtime.js
manifest.json
asset-manifest.json
robots.txt
sitemap.xml
sitemap_index.xml
security.txt
.well-known/security.txt
.well-known/openid-configuration
.well-known/jwks.json
swagger.json
swagger.yaml
openapi.json
openapi.yaml
api-docs
v2/api-docs
v3/api-docs
docs
redoc
graphiql
graphql
playground
phpinfo.php
info.php
EOF
wc -l /workspace/w/paths.txt
```

If the static map already names a prefix (`/api/penny`), prepend it as well: `sed 's|^|/api/penny/|' /workspace/w/paths.txt > /workspace/w/paths2.txt`.

## Phase 1 — fingerprint the catch-all before trusting any 200

1. Request two guaranteed-absent paths (`/zz-nonexistent-<random>`, `/zz-nonexistent-<random>/x`).
2. Record status, `Content-Length`, body hash and title for both. Identical 200s mean the server answers
everything: a guessed 200 is **inert** until the body differs from that baseline.
3. Send `OPTIONS /` and read `Allow`. Send one `TRACE`; 405/501 is normal, an echoed request is a finding in
   itself (record it, do not retry).
4. Unknown-path statuses: uniform 404 = the app owns the route; 406/400 for everything = a gateway is
   filtering before the app and the sweep measures the gateway, not the app.

## Phase 2 — the sweep (paced, recorded)

For each path: `curl -sS -o body -D hdr -w '%{http_code} %{size_download}\n' --max-time 20 "https://HOST/PATH"`.
Keep three classes of result and nothing else:

- **200** with a body that differs from the catch-all baseline → candidate endpoint; save headers and a
  1,000-byte body excerpt.
- **401/403** → real route, auth boundary. Record it as an asset: it becomes an object for `access-control`
  and an auth test for `api-security`.
- **405** → route exists with another verb; read `Allow` and schedule that verb (Phase 3) instead of
  declaring it dead.
- **429/503 burst** → stop this host for the wave, record the rate limit as a fact, never retry in a loop.

Pace at 5 req/s: `sleep 0.2` between requests, or `xargs -P1 -n1` with a delay. Write one TSV
(`path<TAB>status<TAB>bytes<TAB>note`) into the workspace and `insert_assets` for every 200/401/403/405 with
its endpoint.

## Phase 3 — parameters, verbs, content types

- **Hidden parameters**: for every 200/401 endpoint, take the parameter names already seen in the static map
  and test the classic additions one at a time (`debug`, `admin`, `test`, `internal`, `preview`, `token`,
  `key`, `api_key`, `callback`, `redirect`, `url`, `next`, `format`, `version`, `expand`, `include`,
  `fields`, `sort`, `limit`, `offset`, `page`). A parameter that changes the response body, length or status
  is a finding of the recon layer: record it as an asset with the parameter name.
- **Method matrix**: for each discovered route run `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` with an
  empty JSON body and no auth. A method returning anything other than 405/501 is a reachable code path; hand
  it to the class skill that owns it. Never send a mutating method with real-looking values.
- **Content-type swap**: same request as `application/json`, `application/x-www-form-urlencoded`,
  `text/plain`, `multipart/form-data`. A parser difference is a real lead (mass assignment, type confusion);
  a byte-identical response means the body is ignored.

## Phase 4 — artifacts that name routes without guessing

Fetch and parse, in this order, because each is cheaper than the sweep: `robots.txt`, `sitemap.xml`,
`.well-known/*`, every JS bundle and `*.map` in `/assets`, `swagger.json`/`openapi.json`/`v2|v3/api-docs`,
GraphQL introspection (`query{__schema{types{name}}}`), and the mobile/desktop client if the task has one.
Extract `"/api/..."`-shaped strings with `grep -oE '"/[a-zA-Z0-9_./-]{2,80}"' | sort -u`.

## Phase 5 — the verdict this skill exists to produce

Write `record_coverage` per route family with the five-part artifact, all five present: wordlist run (path
count and status histogram), nested paths, parameters tested, method matrix, static docs/JS review. Outcome
is `no_issue_found` only when a family has all five; `needs_follow_up` when the reason names exactly what is
missing ("no valid merchant token for the authenticated half", "WAF blocks the sweep at 40 requests").

## Pitfalls that produced false results

- **Soft 404**: a 200 with the shell page, a 200 with "not found" text, or a 302 to the login page for every
  path. Compare against the Phase 1 baseline, never against the status code alone.
- **A gateway's 404 is not the app's 404.** Envoy/nginx answer before the app; probe a path the app surely
  owns to learn which layer answers.
- **`/actuator/*` and `/.git/*` are only findings when served**, and only when the body carries real data —
  a 200 with an empty or HTML body is CDN noise.
- **Never conclude from one verb.** A 405 to GET may accept POST; read `Allow`.
- **Do not re-run a completed sweep**; read the recorded TSV and extend it. The route space is exhausted when
the histogram and the artifact are in the ledger, not when the worker is bored.

## Recording (mandatory)

- `insert_assets` for every discovered route (path, method, status, auth-required flag).
- `record_fact` once per phase with the count: paths tested, candidates, auth boundaries, parameter deltas.
- `record_coverage` per family with the five-part artifact and the outcome above.
- Name the skill and phase in the fact detail: "skill route-discovery, phase 2 sweep, 231 paths, 12 candidates".

## Definition of done

The wordlist ran to completion against every in-scope host of this intent, the catch-all baseline is
recorded, every 200/401/403/405 is an asset, the parameter and method matrix ran on each candidate, and each
family has a coverage row whose reason either names the gap or is empty because nothing is missing.
