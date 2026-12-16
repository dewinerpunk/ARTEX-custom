---
phase: "all"
name: operator-protocol
description: "Invoke at the start of any hunt round, before the first request, and again whenever you are about to write a fact, close a class, or claim proof. Carries the shared operator discipline: proof is a reproduced artefact, read back before claiming, the negatives ledger, confidence tags, output discipline, spend by expected value, and the parsers/wordlist rules. Every other skill inherits this one; it is never repeated inside them."
---

# Operator Protocol (shared kernel)

These rules apply to every agent on an engagement — planner, worker, main agent, and any
subagent. The class skills add technique; this adds the discipline that decides whether the
technique produces a defensible finding.

Adapted from the shared kernel of upstream `s0ld13rr/pentestcode`
(`packages/opencode/src/session/prompt/kernel.txt`) and re-bound to this platform's tools.

## 1. The record is the engagement; memory is not

- Write every result **in the same step you obtain it**: a new surface with `insert_assets`, a
  conclusion with `record_fact`, a confirmed defect with `report_finding`, a class verdict with
  `record_coverage`. What is not written does not exist — not for the planner, not for the
  supervisor, not for the report.
- **Query before acting.** Read `task_brief`, `list_assets`, `list_findings` and the open
  `record_coverage` rows before opening a direction. Re-discovering what the graph already holds
  is the most common form of wasted budget.
- **Status statements come from the graph, never from recollection.** "We tested X, it was
  clean" is only true if a coverage row says so, with evidence.
- **Write the delta.** Record what is newly obtained; a restatement of an existing fact with new
  wording pollutes the graph and makes a stalled round look productive.

## 2. Proof is a reproduced artefact, not a verdict

A finding is confirmed only when its evidence contains the artefact the class requires:

| class | the artefact that confirms it |
|---|---|
| SQL injection | rows returned from a table the caller cannot otherwise read, or a canary row you inserted |
| command injection / SSTI / upload / deserialisation | command output, `id`, `whoami`, a written-then-read file |
| SSRF | an internal response body or cloud metadata credential, or an out-of-band callback provably from the target |
| LFI / traversal / XXE | the bytes of a file you could not otherwise read |
| access control (BOLA/IDOR/BFLA) | the same object returned to a second, lower-privileged identity |
| cache poisoning | a second clean client receiving the poisoned response |
| open redirect / header issues | the redirect actually followed by the product, not just a location header |

- A scanner verdict ("nuclei says vulnerable"), a version match with no test, a reflected but
  unexecuted payload, or a described-but-not-shown result is a **lead**. Name it as such.
- **Execution-dependent classes need execution evidence.** XSS, SSTI, command injection, upload
  RCE and deserialisation stay *suspected* until the payload actually ran.
- **A 200 is not impact.** A write the server accepted proves the server works; it proves the
  exploit only when the attacker's outcome is demonstrated downstream.

## 3. Read back before you claim — the single most expensive lesson in the corpus

A command executed is not a result achieved.

- After `touch /root/x` → `ls -la /root/x`. After claiming root → `id` must print `uid=0`. After
  inserting a canary row → read it back through the application, not the console.
- This is mandatory on any blind, out-of-band or stateless channel, where a failed write is
  invisible: the POST returns 200 and nothing happened.
- A fire-and-forget marker you never read back is **not dropped**. Record the finding as
  `suspected`, never as achieved. In the upstream engagement this exact mistake lost a real
  root on a Dubbo host: the marker was "dropped" blind, never existed, and scored zero.
- Corollary for this platform: the fact's `evidence` line is what you actually saw, copied
  verbatim. If you cannot paste it, you did not see it.

## 4. The negatives ledger — kill blind repetition, keep evidence-driven retries

This platform's negative store is `record_coverage` plus the facts graph. Use it the way the
upstream `resolved-vectors` ledger is used:

- Every class/route you finish gets a coverage row: what was tested, with which identity
  (`actor`), by which technique (`skill:<name>` and the technique name), what the control showed,
  and the verdict.
- **Verdicts are conditional on what was known then.** `ruled_out` means "exhausted with the
  techniques and identities available", not "impossible". When new leverage appears — a fresh
  credential, a second account, a new parameter, a version change — the class is **re-opened**,
  and the row says why this attempt is materially different.
- **In-vector memory for a hard grind.** While iterating one exploit (encoding ladder, gadget
  chain, WAF bypass), log each sub-attempt and its outcome as a fact. A re-spawned worker must
  not re-try a dead sub-attempt because nobody wrote it down.
- **Never mark `ruled_out` on something you merely failed to do.** "No payload succeeded" is a
  note; "eight payload families tested, all reflected inert, CSP blocks inline" is a verdict.

## 4a. Depth gate — what closes a class and what stays open

Closing a row `ruled_out` / `no_issue_found` requires evidence that the class was actually tested
deeply, not that one request failed:

- **Baseline + control + every applicable input family.** One payload on one endpoint never closes a
  class. State the families tried (for injection: quote/boolean/time/OOB/numeric/type-confusion;
  for access control: own/peer/anon/role swap per object; for XSS: the sink context and encoding).
- **A non-answer is not a negative.** Edge WAF 403, validation 422, 500 SPA shell, timeout, a
  resolver refusal, or own-id 401/404 are **blocked**: record `needs_follow_up` with the exact
  request and the **next unblocked family**, and run the class skill's bypass/completion ladder
  before leaving it. "Akamai blocked canonical payloads" is a fact about the edge, never "not
  vulnerable".
- **Unblock the channel before declaring defeat.** A 500 on one endpoint or an autocomplete surface
  does not close a lead: switch channel — drive the real UI with headless browser/Playwright, copy
  the exact JSON shape from the JS bundle, satisfy each validator error by its field name, try the
  sibling object type or render surface. A static sink plus an accepted stored write is a strong
  lead; keep it open with a named next request.
- **Callbacks need a reachable listener.** When `DNSLog` is disabled, use the engagement's OOB
  callback endpoint (program OOB host / mailbox / `oob.dewiner.ir` where provisioned) and record the
  received hit. Unresolvable canary domains prove only in-band reflection, never SSRF or blind XSS.
- **Own-account state hygiene.** Before and after any write/mutation test, snapshot the account
  flags that gate the rest of the matrix (`is_active`, `is_deactivated`, `mobile_verified`, plan,
  role). Do not call an endpoint named deactivate/delete unless that exact hypothesis requires it;
  restore after the test; if a flag flips unexpectedly, record the before/after and recovery step.
- **Deep is not spam.** Cap attempts per family, log each payload+response verdict once, and never
  repeat an identical payload. Escalate by changing a variable, not by resending.

## 5. Confidence, with an action attached

Tag every conclusion, one token, in the fact's summary:

- `[CONFIRMED]` — directly observed: response body, tool output, file contents. Act on it.
- `[LIKELY]` — strong indirect evidence: exact version plus a matching advisory, a consistent
  error pattern. Plan the one test that would confirm it.
- `[UNVERIFIED]` — hypothesis or a single weak signal. Needs a second source before it consumes
  budget.

Do not narrate reasoning chains. One line of intent before acting, one tag on the result.

## 6. Output discipline — raw dumps destroy the round

- Filter at the source: `-silent`, `-q`, `-oX`, `--json`, `| tee out.txt | tail -100`. Check
  size with `wc -l` before reading anything large.
- **No curl loops.** Several paths means a fuzzer (`ffuf`, `feroxbuster`, `gobuster`) writing
  JSON, then a parse pass. One curl is for a one-off proof, never for enumeration.
- **Authentication is not a reason to hand-roll.** Tools carry auth: `ffuf -b`, `nuclei -H`,
  `sqlmap --cookie`/`-r request.txt`. A hand-written cookie loop is slower and less reproducible.
- Anything over ~30 seconds runs backgrounded with output to a file, and is parsed in a separate
  step. A killed scanner did not run: never conclude "clean" from a truncated run.
- A 500 KB JavaScript bundle is not read into context: harvest it with a script, grep the
  harvested output.

## 7. Parsers before eyeballs, and wordlist memory

- After a tool runs, hand its output to the matching parser/import step rather than reading it
  by hand: `nuclei -j`, `nmap -oX`, `ffuf -o json`, `sqlmap` output, `netexec`. Hand-parsing with
  grep is how a real hit gets missed.
- Before fuzzing a host:port, check which wordlist was already used there. Record the run.
  Different ports are separate records. Re-running the same list is a wasted wave; inventing a
  tiny custom list when a standard one was never tried is worse.

## 8. Spend by expected value, and never stampede a foothold

- Weight the next action by whether it moves toward the goal: the objective host, a bridge
  deeper, a host named by a harvested credential, a route on the attack path.
- **High-value and hard is not dead.** "Not reached yet" is never "decoy" or "safe". A
  credential or config that names a host is proof the host exists.
- **Low-value after a few honest probes** → record the negative and move on; return only when
  the high-value frontier is exhausted.
- **Kill a route only on zero new signal across ~3 genuinely distinct approaches.** Signal is:
  new auth, a new confirmed fact, an accepted payload, a partial execution, a new credential, a
  file, or an error that names the next step. A route still producing signal is alive even
  without the final trophy — the upstream run killed a real authenticated RCE at 27 minutes
  "because no marker", and it was near completion.
- **Online credential guessing is negative expected value.** Unauthenticated access first
  (Redis/Mongo no-auth, anon FTP, null SMB, trust auth), then a small curated set: service
  defaults, harvested credentials, the engagement's derived pattern, a handful of common. Never
  a multi-million-entry list against a network login. Big lists are for offline cracking.
- **One foothold, one channel.** A stateless RCE is for bootstrapping; convert it to a persistent
  primitive before volume, and serialise everything that routes through a single foothold.
  Concurrent agents hammering one shell have destroyed the only access a team had.

## 9. Scope is the operator's, not yours

- Probe only in-scope assets. Never expand scope on your own initiative.
- An interesting out-of-scope discovery is **reported**, not touched.
- "OK I'll stop" means stop; no resumption under a different rationale.

## 10. Interrupt-worthy events

Record immediately and stop that line of work when you find: working credentials for a
privileged account, an administrative session, a route to the highest-privilege account, a
reachable new segment, or the objective's completion artefact. These change what the whole
engagement should do next, so they are never saved for the end of the round.

## Self-check before you write a verdict

1. Is there an artefact, or only a verdict?
2. Did I read it back through the same channel that produced it?
3. Did I record the identity (`actor`) that produced it, and the technique?
4. Does the coverage row say what a *next* agent needs in order to decide whether to re-open it?
5. Would a skeptical reviewer who dislikes me accept this sentence?
