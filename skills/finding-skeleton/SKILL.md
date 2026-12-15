---
phase: "report"
name: finding-skeleton
description: 'Invoke the moment a test produces a hit and before report_finding: build the finding skeleton the triager will judge — the feature the endpoint belongs to, the exact request and every parameter, the control and the variant, the variable table (whose value is each id and how the attacker got it), the outcome chain every link marked proven/unproven/absent, and the severity the proven rung supports. Use when a finding feels thin, when a "low" needs to become the impact it really has, or when a candidate must be honestly retired. Produces the skeleton that report-standard then writes prose into.'
sources: hackerone_corpus, operator_experience
---
# Finding skeleton — the feature first, then the bug

A triager rejects a report in thirty seconds when it cannot see the product function being abused. The
skeleton exists so that every claim has its evidence attached before a word of prose is written.

Work through these blocks in order. If a block cannot be filled, that is the finding's limit — say so,
do not invent it.

## 1. The request (the feature's entry point)

    METHOD /exact/path
    Host: <host>
    <every header that matters: auth, content-type, custom app headers>
    <body with real values, every parameter named>

Record it in the work directory as `req-<n>.http` with the exact bytes. One finding = one request that
moves the oracle, plus the control that does not.

## 2. The feature and its purpose (one paragraph, no jargon)

What is this endpoint for, who calls it, what data does it read or write, what does the UI show after
it succeeds. If you cannot explain the feature, you have not understood the bug yet — go read the bundle
or the page that calls it.

## 3. How the bug exists

The missing or wrong check as **observable behaviour** first (what the server answered to a request it
should have refused), then the code-level cause when it is knowable (bundle logic, error shape, header
behaviour), then the CWE. Never "looks vulnerable".

## 4. The variable table (ownership is a field, not a footnote)

| variable | what it is | whose | how the attacker obtains it | proven obtainable | without it |
|---|---|---|---|---|---|
| `{id}` | victim's wallet id | victim | ? | no | nothing happens |

Anything marked *not proven obtainable* either becomes the finding's precondition (and its severity
drops to what that precondition supports) or the finding is retired. Never write "the attacker just
needs X" without a request that got X.

## 5. The outcome chain

    request → who acts next → what the attacker gains

Mark every link **proven / unproven / absent**. A status code or a stored field proves the *request*, not
the *outcome*. A human approval in the path is a defender-owned precondition: an approval you never saw
is `unproven`, not `none`.

## 6. Severity follows the chain

- Outcome demonstrated end to end → the severity that outcome supports.
- Outcome depends on an unproven approval, a victim id you could not obtain, or a race you did not win
  → ship the proven rung and put the condition in Limits.
- A write you can make but cannot observe the effect of → record the fact, not a finding.

## 7. Record it (panel fields, exact)

- `report_finding` with: title `# <Class> in <METHOD /exact/path> allows <actor> to <impact>`; the
  request and response (real status line, real headers, real body, sha256 of the body); impact as a
  measured number with its denominator; `counterevidence` = what you tried that did NOT work;
  `confidence_rationale` = why the benign explanations are excluded.
- Before registering: `list_task_findings` for the same root cause/endpoint/parameter — extend that
  finding's evidence instead of filing a duplicate.
- `record_fact` for everything that is true but is not a finding (a negative, a fingerprint, a gate you
  could not pass). One consolidated fact per intent; detail holds the request (command) and the one or
  two proving output lines.

## 8. Self-review as the triager

Read your skeleton back and delete every sentence you cannot defend with a request. Words that need a
test, not an adjective: *public, known, guessable, only, any user can, by design, obviously*. Each one
is either backed by the request pair or gone.

## 9. If the finding is retired

Write the reason into the finding itself (`ignored` with the exact missing precondition) and keep the
evidence. A retired finding with a recorded reason is coverage; a dropped one is a gap the next round
re-tests.
