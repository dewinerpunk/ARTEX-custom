---
phase: "recon"
name: recon-diff
description: 'Invoke at the start of every round on a host that has been tested before, and before any new mapping: work from what is NEW or CHANGED (recently added endpoints, newly served bundles, features the developer just shipped) instead of re-walking the map, and retire a region only after exact recorded negatives. Uses the task asset store (last_seen, params, method), the coverage ledger (what was closed and with which evidence), and the panel route space; produces a ranked work list and the retirement table. Use when coverage is flat, when a round produced only re-confirmation, or when choosing between an old endpoint and a just-discovered one.'
sources: hackerone_corpus, operator_experience
---
# Recon diff — new surface outranks old surface, every time

Every surface a product has exposed for a while has been picked over by other hunters; the endpoint
added last week has not. A round that re-tests the same 40 endpoints is a round that learns nothing.

## 1. Read the two records before you crawl

- **Asset store** (`/api/assets?task_id=<id>`): every endpoint with `last_seen`, `method`, `params`,
  `domain`. Sort by `last_seen` and by how many task ids have already touched it.
- **Coverage ledger** (`/api/tasks/<id>/coverage`): the class × surface rows already closed, their
  outcome and evidence id. This is what "tested" means — not your memory.

The work list is the difference: assets whose `last_seen` is recent, assets with no ledger row, and
ledger rows whose outcome is `needs_follow_up`.

## 2. Rank the work list

1. **Feature added/changed** — a new bundle, a new route in the SPA, a new form, a version bump in the
   asset-manifest. The developer just shipped something; ship-day code is the least reviewed.
2. **New endpoint** — present in the asset store, absent from every ledger surface.
3. **Endpoint touched by fewer task ids** — an asset bound to one task has been tested by one worker.
4. **`needs_follow_up` ledger rows** — a class that was started and not finished. Finishing one beats
   starting a new one.
5. Only then: an old endpoint under a *different* class, with a genuinely new method (the first round
   tested GET; nobody tested PUT).

## 3. Proving "new" without guessing

- Diff the served bundles between rounds: `/asset-manifest.json`, the hashed JS chunks, the routes the
  bundle names. A route named in a chunk that no asset row carries is new surface.
- Diff the OpenAPI/source-map surface if the product ships one.
- `last_seen` moving on an endpoint that nobody on this task called means someone else found it, or the
  product started serving it — both are reasons to look.

## 4. Retirement has a format

A region is retired only with the exact request recorded, never with "tested enough":

    surface: <METHOD /path or path prefix>
    classes: <class>/<mode> for each closed one
    request: <the exact control request>
    result: <status + the one line that proves the negative>
    retired_at: <date>

Write it with `record_coverage` (outcome `no_issue_found` or `ruled_out` + evidence) and one
consolidated fact. A retired region with a recorded reason is coverage the next round trusts; an
unrecorded one is a hole somebody else re-tests.

## 5. When the diff is empty

If nothing is new, nothing changed, and every open cell is closed with evidence: say so in one fact and
stop buying rounds on this host — move the task to the next host, or the next class on a *different*
asset. An empty diff is an answer, not a failure.
