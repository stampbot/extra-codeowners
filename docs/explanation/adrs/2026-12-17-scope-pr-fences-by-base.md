# ADR: Wait for discovery on the PR's target branch

## Record

| Field | Value |
| --- | --- |
| Date | 2026-12-17 |
| Status | Accepted |
| Owner | Maintainers |
| Author | Extra CODEOWNERS contributors |
| Scope | Which authority jobs delay ordinary PR evaluations. Merge groups keep their existing checks. |
| Related | [Base refreshes](2026-12-09-keep-failing-results-on-base-refresh.md), [branch listings](2026-12-12-trust-branch-listings-in-one-response.md) |
| Implementation | [Issue #414](https://github.com/stampbot/extra-codeowners/issues/414) |

## Business driver

Rebasing ten PRs onto `main` pushes ten branches. Each push might affect
another PR that targets that branch. It doesn't change the policy on
`main`, but waiting for every scan delayed reviews on `main` for minutes.

## Decision

**Y statement:** We will check both batches of target branches because a
push can arrive during discovery, so a PR can proceed only if neither
batch affects its base.

The queue can use a hint to schedule work. Before publishing, the worker
must use the base it read from GitHub. A PR that moved to a covered branch
waits even if the hint said otherwise. This preserves [XCO-009](../threat-model.md#invariants).

An unknown base, installation-wide work or a full scan blocks every PR
in scope. An empty current batch means a full scan. An empty next batch
means no follow-up unless a full rescan is pending. Overflow broadens
either batch to a full scan.

## Consequences

The queue still stores one discovery job per repository. Each eligibility
check now compares branch names in two bounded sets. A matching branch
stays blocked even when its scan has to retry.

## Alternatives considered

Keeping one fence for the whole repository avoids those comparisons, but a
steady stream of pushes can hold every review indefinitely. A job per branch
would let contributors grow the queue without limit.
