---
phase: "assess→report"
name: finding-validator
description: "Invoke before a finding is written as confirmed, when a scanner or a subagent reports a bug, and when a severity is being set. It is the adversarial reviewer: it demands the reproduced artefact for the class, names the false-positive patterns that closest resemble the claim, checks that the severity sits on a proven chain and not on an inference, and refuses the findings that destroy credibility."
---

# Finding validation (the skeptic's rail)

Two questions decide everything here: **was the impact reproduced**, and **is the severity on the
chain that was proven**. Everything else is bookkeeping.

Adapted from upstream `s0ld13rr/pentestcode` `prompt/critic.txt` and the severity vocabulary of its
`pentest` coordinator, tightened against this workspace's rules: an unproven rung is a Limit, never
an Impact.

## 1. The artifact table — confirm only on the class's own proof

| claim | artifact that confirms it | what does NOT |
|---|---|---|
| SQL injection | rows a benign query cannot return; canary row read back | "sqlmap says injectable", a `500`, an error string |
| command injection / SSTI | command output (`id`, `uname -a`), file written then read | a delay without a scale, a reflected `${7*7}` |
| SSRF | internal body, metadata credential, OOB hit from the target's own address | an error message "[object Object]", a blocked request |
| LFI / traversal / XXE | bytes of a file we could not read | a 200 with an empty body |
| upload → RCE | `id` from the uploaded handler | upload accepted, file listed |
| deserialisation | `id`, or a benign gadget callback proving deser | "the cookie looks like Java serialisation" |
| IDOR / BOLA | the same object returned to a second identity that must not see it | a 200 on our own object |
| BFLA | an action a lower role performs successfully | an admin route that renders a page |
| authentication bypass | a session as another identity | a redirect to the dashboard |
| open redirect | the product following it (or a client-side effect proven) | a `Location` header alone |
| cache poisoning | a second clean client receiving the poisoned response | a response with our header in it |
| JWT weakness | a forged token accepted by the API | a decoded token, a `none` header echoed |
| exposed secret | the secret used against the service it names | the key existing in a bundle |
| version/CVE match | the exploit triggered | version string equality |

If the artifact is missing, the finding is `suspected`, and the reviewer writes the **exact artifact
needed** — not "more evidence".

## 2. Severity sits on the chain

Write the chain first, then rate from its weakest proven link:

| link | state | evidence |
|---|---|---|
| e.g. "anonymous cache key miss returns another user's session" | proven | the request pair |
| "that session is an administrator" | proven | `accessRoles` in the account response |
| "the account can move money" | unproven | endpoint named, never executed |

- **Unproven rung → Limit.** A finding may not claim what its chain does not demonstrate. A 200 on a
  profile is a step; the finding is what the account holds.
- **A human in the path is a precondition owned by the defender.** "No prerequisites" may only be
  written when the chain to the outcome is complete without an approval, a review, or an operator.
  An unobserved approval is `unproven`, never `none`.
- **Record the precondition's owner.** Every id, token, session and record carries whose it is and
  how the attacker obtains it. A victim-owned id that cannot be obtained caps the severity; say so
  and say what would change it.

## 3. Severity inflation — the patterns that look bigger than they are

- **An exposed admin login page is not a finding.** Its severity becomes real only when default/weak
  credentials work, an authentication bypass exists, or a matching RCE applies.
- **Directory listing without sensitive content** → low/info. **Version disclosure** → info unless the
  exact version is in an affected range. **Missing headers** on a JSON API → not a finding.
  **Self-signed certificate** on internal tooling → not a finding. **Open port** → not a finding.
- **CORS with no credentials and no sensitive reader** → not a standalone finding; it is a link, and
  only if it composes with a data endpoint.
- **User/account enumeration and timing oracles** → chains into account takeover or mass data, or it
  is not reported.
- **"Outdated software"** without the specific CVE and a triggered proof → info.
- **A scanner hit on a canary record with empty fields** is a mechanism proof, not data exposure:
  check creation time, naming and row counts before claiming a dump.

## 4. False-positive catalogue — be skeptical in this order

1. **Version match is not exploitation.** Exact range match, then the proof.
2. **`nmap -sV` / nuclei info template** confirming a technology is not a vulnerability.
3. **A reflected payload is not execution.** XSS needs the script to run (browser, our own account,
   our own payload); SSTI needs the arithmetic computed.
4. **Signed/encrypted blobs** (HMAC cookies, encrypted `__VIEWSTATE`) are not deserialisation sinks
   until the key is known.
5. **"Anonymous FTP allowed"** on a deliberate drop box; **internal self-signed TLS**; **CDN
   differences** mistaken for app behaviour.
6. **Our own data is not impact.** A record created during the test is a canary — say so.
7. **A write the server accepted** proves the server works. The outcome needs the downstream step.

Mobile-specific non-findings, because they are the most common inflation in this market:
Firebase/Google API keys and Maps keys shipped in an APK, reCAPTCHA site keys, FCM sender ids,
OneSignal app ids, public RSA/EC keys used for pinning or licence checks, package metadata, and
obfuscated class names. Each becomes a finding only when the key grants server-side write/admin
(demonstrated), a private key is exposed, or an identifier enables account takeover.

## 5. Chain validation

- Does step N's output actually feed step N+1? Paste both.
- Does the chain survive timing (token expiry, nonce, one-time code)?
- Where is the single point of failure, and can an attacker be expected to have it?
- Is a step conditional on a state we created ourselves (a fresh account, a test object)? If yes, the
  chain's severity is conditioned on that state being reachable by a real attacker — check how.

## 6. The verdict vocabulary, and what it writes

- `confirmed` — artifact present, chain rated from proof. Writes the finding.
- `downgrade` — real but smaller; state the factor that reduced it.
- `upgrade` — real and the chain goes further than claimed; state the proven rung.
- `needs_more_evidence` — name the single artifact and the one request that would produce it.
- `false_positive` — name the benign explanation and the control that showed it.
- `blocked` — a named gate with an owner; the bypass routes tried are listed.

Every verdict carries: the exact request, the exact response, the identity that produced it, and one
sentence of reasoning. A verdict without a request is an opinion.

## 7. Deduplication

Same root cause on several endpoints is one finding with an affected-endpoint list. Same defect at a
different privilege level, or a genuinely different entry point, is its own finding. A duplicate
finding burns reviewer trust faster than a missing finding costs.

## Self-check before a finding leaves the round

1. Would a triager who dislikes us accept every sentence without asking a question?
2. Is every "obvious", "public", "guessable" and "not secret" backed by a request pair?
3. Does the title name the class and the impact, not the mechanism?
4. Is anything in the impact section unproven? If so, is it labelled a limit?
5. Does the coverage ledger say which identity and which technique produced this?
