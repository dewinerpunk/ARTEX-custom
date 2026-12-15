---
phase: "assess→exploit"
name: h1-crypto-transport
description: Crypto and transport weakness techniques from disclosed reports.
---

# h1-crypto-transport — HackerOne disclosed-report techniques (self-contained)

# Crypto and Transport Security

Corpus: 326 reports (cryptographic issues 159, cert validation 51, cleartext storage/transmission
72) - 13.2% paid, median $500, mean $843, max $4,000. Top programs: curl 64, ibb 30, nextcloud 21,
x 13. Lowest-paying class per report, but the findings are usually quick to confirm and often
upgrade a weaker report into a chain.

## What the paid reports look like
- **Trust anchors that are not secret.** Slack's Janus DTLS used a certificate/private key
  shipped publicly by default, so SRTP call confidentiality could not be guaranteed
  (531032, $2,000 High). Grep builds, Docker images, firmware and repositories for default keys.
- **Clients that do not validate certificates.** The Twitter iOS app did not check the TLS
  certificate of `api.twitter.com` and sent the OAuth token to a transparent proxy
  (168538, $2,100). Same class on desktop: Nextcloud's client skipped validation on a provider
  registration page (903424, $300). Test mobile/desktop/electron clients with a proxy and a
  proxy CA, not just browsers.
- **Predictable or static secrets behind sessions.** `elections.k8s.io` signed auth cookies with
  a Flask `SECRET_KEY` of literally `N/A` (1387366, $250, found with a purpose-built scanner -
  detecting misconfigured session signing). Weak signing keys turn into forged sessions.
- **Cleartext transmission / storage.** Passwords emailed in cleartext or readable in the client
  payload (2337938, $200) - 72 reports corpus-wide carry a cleartext label.
- **Weak primitives in product code**: insufficient entropy, ECB-ish schemes, hand-rolled
  comparisons and padding oracles are recurring in the `Cryptographic Issues` bucket.

## Testing recipe
1. Proxy every client (browser, mobile app, desktop app, CLI, IoT) and verify certificate
  validation by presenting a CA the client should not trust. Note which requests still succeed
  and what credential they carry.
2. Harvest secrets from artifacts: source, Docker layers, JS bundles, firmware, APKs, CI logs and
  default configs. Compare against published default keys.
3. Attack the session/token construction: collect many tokens, check for predictable or static
  signing material, missing rotation, `alg: none`, hash-vs-encrypt confusion, and expiry that is
  not enforced server-side.
4. Enumerate transport gaps: HTTP for login/API, mixed content, download links, mail paths and
  webhooks to third parties.
5. Quantify impact in one line: whose secrets, what can be forged, what traffic can be read.

## Severity guide
Interesting-but-theoretical crypto design commentary: `none`/Low. Missing cert validation on a
client that sends credentials; cleartext secrets: Medium/High. Forgeable sessions or
attacker-recoverable private keys protecting real data: High/Critical.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Cryptographic" --min-votes 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "secret key|secret_key|hardcoded" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "certificate" --weakness "Improper Certificate Validation" --limit 15

## Pitfalls
- "Uses MD5/SHA1 somewhere" or "TLS 1.0 supported" without a demonstrable impact is closed as
  informational; show what an attacker does with it.
- Certificate-validation findings need the actual interception proof (proxy log, token captured),
  not just a theory about pinning.
- Never publish or reuse a discovered key/token; report the location and the capability.
- Some programs explicitly exclude crypto-suite opinions in their policy - read the scope first.

