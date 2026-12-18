# ADR: Skip repeat probes for unchanged, unenrolled PRs

## Record

| Field | Value |
| --- | --- |
| Date | 2026-12-17 |
| Status | Accepted |
| Owner | Maintainers |
| Author | Extra CODEOWNERS contributors |
| Scope | Discovery reads and retries, including the recovery scheduler. |
| Supersedes | [Bound discovery optimizations without weakening evidence](2026-11-02-bounded-discovery-optimizations.md) |
| Implementation | [Issue #416](https://github.com/stampbot/extra-codeowners/issues/416) |

## Business driver

A repository with 100 open PRs and no policy can cost 100 check lookups
on every sweep. Those requests compete with reviews for GitHub quota even
when nobody has pushed a commit.

## Decision

**Y statement:** We will let the reconciler skip repeat probes because it
can identify an unchanged PR from the listing and the current branch ref,
so repositories without a policy use less of the installation's quota.

We retain the [previous decision's rules](2026-11-02-bounded-discovery-optimizations.md#decision)
for storage, authenticated revalidation of response bodies and pagination,
quota admission and bounded retries. One exception applies to scheduling:
after finding both an absent policy and no managed check, the leader may
skip those two reads without revalidating absence. It must still verify
membership, open PRs and the target ref. The repository identity, route,
installation, PR number, branch and both commits must match. A shared head
in the listing requires fresh probes.

Keep at most 16,384 observations. Discard them on leadership loss. Each
expires after one recheck interval or 15 minutes, whichever comes first.
A hit never renews the deadline. This exception can't authorize a result
or skip a webhook or authority check (XCO-001 and XCO-014).

## Consequences

A check can appear on the same commit between listings. For example,
another PR might use that commit and close before the next sweep.
Recovery can miss the new check until the first full read after expiry.
Quota backoff and scan duration can delay that read further.

## Alternatives considered

Revalidating every absence detects that check sooner, but still sends one
request per head. Caching by head alone would also hide policy changes
on the target branch.
