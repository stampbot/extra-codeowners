# ADR: Trust a branch's PR listing only when it fits in one response

## Record

| Field | Value |
| --- | --- |
| Date | 2026-12-12 |
| Status | Accepted |
| Owner | Maintainers |
| Author | Extra CODEOWNERS contributors |
| Scope | Which PR listing a repository authority pass reads when it targets specific branches. What a pass does with each PR, which evaluations the repository fence holds back, and passes that cover every branch don't change. |
| Related | [Architecture](../architecture.md#authority-discovery-listings), [threat-model invariants](../threat-model.md#invariants), [December 12 probe](../../maintainers/evidence/2026-12-12-pull-listing-base-filter.md), [bounded discovery optimizations](2026-11-02-bounded-discovery-optimizations.md) |
| Implementation | [Issue #415](https://github.com/stampbot/extra-codeowners/issues/415) |
| Revisit when | GitHub offers a snapshot or a stable cursor for a filtered PR listing, or a deployment needs branch listings for branches that 100 or more open PRs target. |

## Business driver

A push to a branch queues an authority pass for the PRs that target it. The
pass read the repository's whole PR listing, open and closed, to find them. In
a repository with about 3,600 PRs that was about 37 requests and 14 seconds,
and the repository fence held back every evaluation in the repository for that
time.

Most pushes go to a PR's own head branch, which no PR targets. The pass read
every page to learn that. [Issue #414](https://github.com/stampbot/extra-codeowners/issues/414)
records a burst of rebased branches whose passes ran one after another and
kept one evaluation waiting 143 seconds.

## Constraints

- A pass must reach every open PR that targets a pushed branch. Incomplete
  evidence can't stand in for "no PRs" (XCO-001), and the repository fence
  stays until discovery finishes (XCO-009).
- REST offers no snapshot of a listing. The repository listing is safe to page
  because ordinary updates never remove an entry from it.
- A contributor with push access chooses branch names.
- Rate limits and quota pauses defer discovery. They don't start more requests.

## Decision

**Y statement:** We will let a pass for specific branches read GitHub's
listing of the open PRs that target each branch, and use it only when the
whole listing arrives in one response, because one response has no page
boundary for a concurrent change to move an entry across. A push to a branch
with few PRs then costs one request instead of the repository's history.

The decision has these boundaries:

- A branch listing with 100 entries or with pagination links may continue, so
  it proves nothing. The pass reads the repository listing instead. It never
  pages a branch listing.
- A response must hold only open PRs that target the requested branch. Any
  other entry means GitHub didn't apply the filter that was sent, and the pass
  reads the repository listing.
- The pass sends branch requests only when every name in its batch is made
  of ASCII letters, digits, `.`, `_`, `/` and `-` and doesn't start with
  `refs/`. GitHub reads `refs/heads/x` as the branch `x`, and an empty answer
  can't show which branch it describes.
- A failed request is never an empty answer. When GitHub answers with a
  `4xx` error, or with a response the service can't validate, the pass reads
  the repository listing in the same attempt. A rate limit, a quota pause, a
  `401`, `403`, `429` or `5xx`, a connection error and a read timeout end the
  attempt, as they do for the repository listing.
- The branch listings of one pass together hold at most 100 PRs, as one page
  of the repository listing does. A larger set sends the pass to the
  repository listing.
- An attempt that follows a failed one reads the repository listing.
- The service doesn't keep branch listings in the discovery cache.

The [architecture page](../architecture.md#authority-discovery-listings) lists
the conditions as implemented.

## Consequences

- A push to a branch that fewer than 100 open PRs target costs one listing
  request. In most repositories that includes the default branch.
- Each branch request spends quota, where an unchanged repository page costs
  none. A pass lists at most
  `EXTRA_CODEOWNERS_AUTHORITY_BRANCH_LISTING_MAX_BRANCHES` branches this way.
- Discovery now relies on GitHub's `base` and `state` filters returning every
  matching PR. The response checks catch a filter that GitHub ignored. They
  can't catch one that silently omits a PR.
- The branch requests of one pass aren't a snapshot. A PR retargeted from one
  listed branch to another between two requests can be missing from both. The
  repository listing would show it under one of them. It relies on its own
  `pull_request.edited` event and, if that event is lost, on reconciliation's
  timed recheck. A change to an already completed page of the repository
  listing relies on the same two.
- A pass keeps no branch listing between attempts. An attempt deferred by a
  rate limit or a quota pause requests every branch again.
- A branch that 100 or more open PRs target costs one wasted request before
  the repository listing.

## Alternatives considered

### Keep reading the repository listing

It needs no trust in a filter. It also costs one request per 100 PRs in the
repository's history for every push, however few PRs the push can affect, and
the fence stays up for all of them.

### Page the branch listing

[Issue #415](https://github.com/stampbot/extra-codeowners/issues/415) proposed
paging a branch's open and closed PRs in creation order, with the same
checkpoints as the repository listing. Retargeting a PR removes it from its
old branch's listing. If that happens between two page requests, the first
entry of the next page moves back onto a page already read, and no request
returns it. The PR that is skipped isn't the one that was retargeted, so no
event queues work for it.

### List open and closed PRs in one response

This follows the issue's request more closely. Closed history exists in the
repository listing to keep its pages stable, and one response has no pages.
Including it would limit the branch listing to branches that fewer than 100
PRs have ever targeted, which excludes the default branch of any established
repository.

### Keep branch listings in the discovery cache

A repeated push to the same branch would then cost a conditional request.
The cache key would hold a contributor-chosen branch name, and every pushed
branch would add an entry that can evict a page of the repository listing.
Those pages are what the cache exists to keep.
