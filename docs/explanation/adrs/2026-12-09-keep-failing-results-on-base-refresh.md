# ADR: Keep a failing result while reassessing a base update

## Record

| Field | Value |
| --- | --- |
| Date | 2026-12-09 |
| Status | Accepted |
| Owner | Maintainers |
| Author | Extra CODEOWNERS contributors |
| Scope | Repository base-push rechecks of a confirmed PR head whose published result is a failure. How a success is retained, other authority events, direct PR events and the publication fences don't change. |
| Revises | The success-only limit in [the base-refresh decision](2026-11-12-keep-valid-results-on-base-refresh.md). Its fingerprint proof for a success, its retry limits and its handling of failed attempts still apply. |
| Implementation | [Issue #418](https://github.com/stampbot/extra-codeowners/issues/418) |
| Revisit when | GitHub offers PR-scoped checks, or a base recheck needs to keep a result that is neither a success nor a failure. |

## Business driver

The base-refresh decision kept a confirmed success in place and nothing else.
A PR still waiting for approval took the revoke-first path, so every merge to
its target branch reset its check and published a failure again a few minutes
later, usually the same one.

The check blocked the whole time, so the reset revoked nothing. It did write
the check twice and send check webhooks to every subscriber both times. For
the minutes in between, an interim failure replaced the list of owners the PR
still needed. [Issue #418](https://github.com/stampbot/extra-codeowners/issues/418)
records a day of this in a repository with 78 open PRs and about 15 merges.

## Constraints

- The reset exists so a stale success can't stay visible. Whatever a base
  push retains must not be a success that lacks the fingerprint proof.
- GitHub's Check Run is what branch protection reads. The worker writes the
  audit row after the check and outside the writer guard, so the two can
  disagree.
- A base update still needs a fresh assessment. It can satisfy a failing PR or
  change which owners it needs.
- Relevant authority discovery must finish before a completed result can be
  published (XCO-009). The shared-head and publication guards stay in place.

## Decision

**Y statement:** We will keep a confirmed failure in place after a base push
when the head's audit records a failure and GitHub still shows that failure,
because a failure is already the most restrictive result the check can show,
so PRs waiting for approval stop flapping on every merge.

A failure needs no fingerprint. The fingerprint proves that base-side inputs
didn't change, which is what lets a success stay up. Keeping a failure can't
let anything merge, whatever the base update changed.

Fan-out asks GitHub only when the head's audit records a failure. It reads
the PR again first. A PR that closed or moved to another head takes the
revoke-first path, because only that path fences the head GitHub now reports.

Then it reads the check. The result counts when this App's latest check on
the head is `completed` with conclusion `failure` and isn't an
[interim failure](../../reference/checks.md#check-results). A success, an
interim failure, an unfinished check, any other conclusion, a missing check or
a failed lookup takes the revoke-first path.

The queue transaction then checks the database side under lock: the head has a
confirmed completion, and its audit still records a failure. The evaluator
records only `success` and `failure`; any other stored value retains nothing.

The check read is a snapshot, not a lock. It holds because the pending
authority job already stops evaluations in the repository from publishing
(XCO-009), so an ordinary evaluation can't put up a success between the read
and the transaction.

A retained failure gets the same `base_branch_recheck` work as a retained
success. It binds to the current shared-head generation, waits for authority
discovery, fetches fresh evidence and writes only a changed result or output.
If the base update satisfied the rules, the recheck publishes that success
through the ordinary publication path.

The earlier limits apply unchanged. A later base push supersedes the queued
observation without extending its deadline, and stronger queued work wins. An
old, failed or reclaimed recheck becomes revoke-first work. A head, base-ref
or label change and every other authority event still block first.

## Consequences

A failure can stay visible while its text is out of date. It might list an
owner whose rule the merge removed, or stay red on a PR the merge satisfied.
The PR was blocked either way, and the recheck corrects the text. A quiet PR
already carries the same staleness between timer rechecks.

Each failing PR costs two reads per base push, the PR and its check. They
replace the reset, the exact-head invalidation and the second publication.

A write that GitHub applies after the read isn't covered. A worker killed just
after sending a success could leave it up until the recheck publishes. The
base-refresh decision's success path has the same exposure: the shielded reset
that XCO-008 requires can't run in a process that no longer exists.

There is no schema migration and no setting. During a rolling deployment, an
older worker that claims the authority job still resets these checks. Rolling
back restores the flapping, not a different approval policy.

## Alternatives considered

### Keep resetting every result that isn't a success

This is the behavior the decision replaces. It is simple and conservative, but
a reset can't make a failing check more restrictive. It only adds writes,
webhooks and an interim failure where the required owners were.

### Trust the audit without reading the check

This saves the read. But a worker that stalls between publishing and recording
can write its failure audit after a newer success went up. Trusting the row
alone would then leave that success visible without the fingerprint proof.

### Require a matching fingerprint for a failure too

One rule for both results is easier to describe. The preflight behind it costs
several GitHub reads per PR, though, and its only job is to prove a success
still stands. A mismatch would reset a check that already blocks.

### Skip the recheck when the result is a failure

This avoids the evaluation entirely. A base update can satisfy a failing PR or
change the owners it needs, so the PR still needs a fresh assessment.
