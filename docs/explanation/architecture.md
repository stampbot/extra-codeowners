# Architecture

Extra CODEOWNERS has to react quickly when approval evidence changes, yet it
must not turn a partial view of GitHub into permission to merge. The service
handles those goals on separate paths: a bounded fast path tries to revoke an
old success immediately, while a durable worker performs the authoritative
evaluation.

This page describes the self-hosted GitHub App that exists today. The planned
Marketplace Action and hosted service are separate distributions. The
[decision records](adrs/index.md) explain why the main pieces work the way they
do.

## Design rules

The implementation follows five rules. Four have their own IDs; the fourth
is covered by threat-model invariants XCO-001 and XCO-002.

1. **XCO-013.** Store relevant work before acknowledging the webhook.
2. **XCO-014.** Fetch authorization evidence from GitHub; never trust a webhook
   payload as proof that a review or policy is valid.
3. **XCO-015.** Keep the policy evaluator deterministic and independent of the
   network and database adapters.
4. Let missing, stale, truncated, or contradictory evidence block success
   ([XCO-001 and XCO-002](threat-model.md#invariants)).
5. **XCO-017.** Keep a confirmed head's published result during a timer recheck
   or an eligible base-branch recheck, and write only a changed assessment. A
   base-branch recheck is eligible when fresh inputs match the head's
   successful audit, or when GitHub still shows the failure its audit records.
   Other triggers, new heads and uncertain evaluations block first (the
   [base-refresh decision](adrs/2026-11-12-keep-valid-results-on-base-refresh.md)
   and its [extension to failures](adrs/2026-12-09-keep-failing-results-on-base-refresh.md)).

## From event to decision

```text
GitHub webhook
      |
      v
authenticated ingress ------> bounded check invalidation
      |
      v
durable work and audit store <------ periodic reconciler
      |
      +--> exact-head invalidation worker
      +--> authority fan-out worker
      `--> pull-request worker --> fresh GitHub evidence
                                      |
                                      v
                              network-free evaluator
                                      |
                                      v
                              Check Run on exact head
```

In words, ingress authenticates and stores a trigger. A direct pull-request
trigger also gets a short opportunity to make the managed check blocking.
Existing checks receive an explicit `failure`. Changes with wider authority impact—such as team membership,
policy, repository identity, or installation scope—enter a fan-out queue.

The worker has separate lanes for direct evaluations, recovery evaluations,
authority fan-out, and exact-head invalidation. Two invalidation lanes start
with different work: one takes direct work first and one takes recovery work
first. Either lane helps with the other class when its own lane is empty. That
keeps a busy webhook stream from starving missed-event repair, without putting
new webhooks behind an old recovery backlog.

When a managed check exists, invalidation resets it on the affected commit and queues
every returned candidate that is still open on that commit. An evaluation with
a relevant authority fence still waits to publish. Ordinary evaluation fetches
the current base, head, changed files, reviews, team state, CODEOWNERS, and
both policy scopes. The pure evaluator returns a decision and explanation. The
worker publishes only after proving that the revisions, queue generation,
completed invalidation, and authority state are still current.

The scheduled reconciler supplies work for accessible open pull requests that
have gone idle. It is recovery for a missed event, not a source of stronger
consistency.

## Webhook ingress

`/webhooks/github` verifies the HMAC-SHA256 signature over the raw request body
before parsing any field that can affect authorization. For mapped events,
`X-GitHub-Delivery` is the deduplication key.

The receiver rejects malformed signature, delivery, and event headers before
reading the body. Each process admits up to eight concurrent body reads and
gives each read four seconds. These limits apply before signature verification.

Ingress records a direct delivery, its pull-request work, and a pending
revocation for the payload's exact head in one database transaction. The
delivery also remembers the exact shared-head generation it created. A
redelivery gets that same token; it cannot borrow a newer generation.

Repeated triggers for one installation, repository, and pull request coalesce
behind a generation counter. The shared-head generation is separate because a
Check Run belongs to a commit, not to one pull request. An older worker cannot
delete new work or replace another pull request's revocation with stale
evidence.

Direct pull-request, review, and check-rerequest events use a bounded fast path.
After the durable transaction commits, ingress fetches the current pull request
and tries to reset the App's check on the accepted head to a blocking result. The
generation token prevents a delayed handler from resetting a newer completed
result. If the pull request already moved to another head, ingress records
separate work for the live head and keeps the accepted head's revocation.

The fast path updates an existing managed check even when policy has
disappeared. It creates a check only when the accepted head is still the
current head of an open pull request and policy exists. It leaves a closed pull
request alone: the durable worker resolves any existing blocking check. A
closed or historical head never causes a new check to be created.

The fast path is best effort. Its timeout is bounded by
`EXTRA_CODEOWNERS_WEBHOOK_INVALIDATION_TIMEOUT_SECONDS` and remains below
GitHub's delivery deadline. Once work is safely stored, an API error or timeout
is logged and counted, but ingress still returns `202`. The exact-head
invalidation worker remains authoritative.

Authority events need stricter ordering. Before an installation-wide authority
epoch can advance, ingress acquires a database-backed publication guard. If it
cannot obtain the guard within the same configured timeout, it returns `503`
without accepting the event. The operator must redeliver that event after the
database or lock recovers. GitHub
[does not automatically redeliver failed webhooks](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries).

An authentic event does not always imply work. Unmapped actions are
acknowledged without retention, and the App's own check updates do not feed
back into its queue. If the process has no evaluator, it stores a mapped direct
delivery but returns `503`; it cannot claim the work will converge without a
worker.

## Durable exact-head invalidation

Each shared-head row carries two generation values. `generation` is the newest
accepted work. `invalidated_generation` is the newest generation whose exact
Check Run invalidation finished, including fan-out when a check exists. A gap between them is
durable queue work.

```text
accept trigger
      |
      v
   pending <--------- retry, rate limit, or newer generation
      |                                  ^
      v                                  |
leased exact generation -----------------+
      |
      v
look up existing check
      |
      +-- absent: no reset or fan-out needed
      |
      +-- present: inspect associated PRs, reset if open, and fan out
      |
      v
generation invalidated; evaluations may publish
```

Workers claim this queue before authority fan-out or ordinary evaluation. The
claim has a renewable lease. Before the worker sends a mutating GitHub request,
it checks the lease owner, expiry, and generation while holding the
installation-and-head writer guard. A replacement owner or newer generation
therefore fences the old worker before its reset.

When GitHub can't issue a token for an installation (404) or reports no
commit for the exact SHA during check lookup (422), invalidation stays
pending. Repeated attempts back off up to the longer of the ordinary worker
and inaccessible authority limits. A new generation wakes the job immediately.
Other validation errors keep the ordinary retry limit.

The worker first looks up the existing Check Run by App, name, repository, and head. If none exists, it finishes invalidation without discovering associated pull requests or writing to GitHub. Queued PRs still receive their normal evaluation; this is not a decision to skip the repository.

A later PR can advance the shared-head generation before an earlier enrolled PR is evaluated. The earlier evaluation requeues itself at the current generation instead of completing without a result. This also works if the later PR has moved to another commit. Rebinding uses the existing generation-fenced queue operation: it preserves newer different-head work and retries if the epoch advances again. The next attempt still requires completed invalidation and fresh shared-head evidence before success.

Reconciliation also checks who recorded a completion. New workers confirm the completion timestamp; records from older workers lack a matching confirmation and are rechecked on the next scan. This prevents an old worker's discarded evaluation from suppressing a PR for the full recheck interval. The [database upgrade notes](../reference/upgrade-notes.md) cover the migration and required worker drain.

The lookup and the following lease check run under the same cross-replica writer guard used to publish results. A newer event or lost lease prevents the worker from completing its old generation. The evaluator still fetches current repository policy and, before publishing any success, checks whether another open PR shares the head. No policy or approval evidence is cached by this shortcut.

If a check exists, the worker asks GitHub which pull requests use the commit. It rejects
malformed or contradictory responses. It fetches every returned candidate and
confirms its current number, state, head, and base repository. The worker
queues only candidates that are now open on the exact commit, at the same
shared generation. When at least one is open, it resets the existing check by ID before queuing those evaluations. It never creates a check for a historical head. A pull request that has moved to another head keeps its
newer work. If every associated pull request is now closed, the worker preserves
any completed evaluation result as historical evidence. It ends an existing
queued or in-progress check, or a marked interim failure, as `cancelled` after
confirming that no other open pull request shares the commit.

The client paginates the commit-to-pulls endpoint and fails closed if GitHub
returns a 101st candidate. GitHub does not provide a completeness marker, so
the worker cannot detect an omitted pull request. Every returned candidate gets
an authoritative read; the candidate set itself remains a provider assumption
that issue #1 must test on live GitHub.

Failures remain pending with bounded backoff, and GitHub rate limits use their
own delay. An evaluation can publish only when its captured generation equals
both the current generation and `invalidated_generation`. This makes the
revocation a prerequisite, not a best-effort side effect.

## Durable authority ordering

Some changes can affect many pull requests at once. Authority work coalesces
by installation and repository. An installation job creates durable repository
fences before it finishes, so one repository's retry does not delay every other
repository. Workers claim installation work first, then repository work that
blocks a direct event. Among the remaining jobs, a scan covering every base
branch precedes a batch targeting selected branches.

Each repository has one discovery job. Up to 100 target branches share its PR
listing, rather than each repeating the same closed history. More branches
broaden the batch to cover every base. A contributor can make reevaluation
broader, but cannot grow that queue without limit or make the work disappear.
The [branch fence](adrs/2026-12-17-scope-pr-fences-by-base.md) covers the
current and pending batches. A push to `release` doesn't delay a PR against
`main` unless another push queued `main` too. Installation work, a full scan
in either batch or an unknown target keeps all PRs in scope waiting.

A base-branch push still creates this discovery fence. Fan-out compares fresh
base-side inputs with the confirmed head's successful audit: parsed policy,
effective owners, changed paths and statuses, labels, head, base ref, applicable
author identity and runtime policy options. It checks GitHub's CODEOWNERS
diagnostics and revalidates the PR and branch after collection. A match queues
`base_branch_recheck` bound to the current shared-head generation without
resetting the check.

Suppose four PRs target `main` and all four passed. The worker reads each
PR to confirm its target, then looks up the tip of `main` once for the
group. It compares each PR's files and policy with its own audit and reads
the PR again. Before keeping any matching successes, it checks the tip of
`main` a second time. If the branch moved, none of those successes qualify.

Each group starts with fresh branch reads. The worker can overlap up to
three groups, but they share the same
[`EXTRA_CODEOWNERS_AUTHORITY_FANOUT_CONCURRENCY` limit](../reference/runtime-settings.md#queue-and-reconciliation-settings).
A slow PR in one group can leave a slot free for another group. The worker
records progress in PR order, so a retry still picks up the first PR that
didn't finish.

A confirmed head whose audit records a failure skips that comparison, because
keeping a failure can't let anything merge. Fan-out reads the pull request
and its check instead. If the pull request is still open on that head, and
the App's latest check there is an evaluated failure and not an interim one,
the head gets the same `base_branch_recheck` work.

Changed or unprovable inputs, a failure GitHub no longer shows, a closed or
moved pull request, new or unconfirmed heads, and stronger queued work still
block first. The evaluation
waits for discovery to finish and fetches fresh approval evidence. An
unchanged assessment makes no Check Run write. Other authority events retain
revoke-first fan-out.

Both proofs also answer the enrollment question. A matching fingerprint
requires a current policy, and a published failure requires a managed check.
In either case the worker skips a second PR and check lookup. Without proof
it checks enrollment before it queues work.

When the worker needs to reset a check, it holds the write lock for that
commit while it looks up the check ID and updates the check. If there's no
check, it releases the lock to check enrollment. Another worker could create
the check in the meantime, so it looks again under the lock before creating one.

Repository routes are mutable names, so each job also records the
installation's authority epoch at enqueue time. A repository rename, transfer,
or installation-owner change advances the epoch before rediscovery. Work under
the previous epoch remains stale permanently, even after the fan-out job has
finished.

Late webhooks can still carry an old repository name. Before reading policy or
writing a check, the worker compares the queued route with the base repository
identity GitHub currently reports for the pull request. An installation-and-head
publication guard provides the last ordering layer across repository names.
None of these controls can revoke a success after a transfer or installation
change has already removed the App's access.

Organization team/member events can name repositories outside a selected
installation. An unambiguous `team.added_to_repository` for an ordinary
repository queues authority work only there. Missing or conflicting identity
fields, the configured organization-policy repository and all other team
actions keep installation-wide work. The [routing decision](adrs/2026-11-12-scope-repository-team-grants.md)
records the validation and fallback rules.

Before processing a repository authority job, the worker checks
current App membership—even if the repository is public and readable. If that
check excludes the repository, or a later read returns a redirect, `404`, or
`410`, the worker checks the complete installation listing and repeats the
App-authenticated lookup. It retires the job only when both exclude the
repository. A malformed or incomplete listing, provider backoff, or conflicting
membership evidence leaves the job pending.
Generation and lease checks protect a newer event from being
removed by the old worker.

Retiring an unreachable route does not publish a successful check or revoke
one already on GitHub. The native-enforcement handback is still necessary
before removing access.

The organization-policy repository receives special treatment. If it leaves
the installation—or if removal evidence is malformed—the service schedules
installation-wide reevaluation for every target it can still reach. A
well-formed removal of an ordinary target repository is acknowledged without
pretending the App can update a repository it can no longer access.

## Pull-request worker

For each job, the worker first fetches the current revisions and moves the
named check on that head to a blocking state: a new check starts `in_progress`,
while an existing check receives an explicit `failure`. An eligible first
`scheduled_recheck` or `base_branch_recheck` skips that
step and leaves the published result in place, as the
[reconciler](#reconciler) and [authority ordering](#durable-authority-ordering)
sections explain. It then confirms that it owns the
newest database generation before collecting mutable reviews, labels,
membership, and policy.

The worker reads the repository policy and CODEOWNERS at the same target
commit. When the two paths share a directory, it checks that Git tree once.

When a review triggers a refresh of an existing check, the worker starts
reading both policies in parallel. If the repository policy is invalid or
disabled, that decides the result and the worker cancels any outstanding
organization read. For a new check or a background recheck, it waits for
the repository policy before reading the organization policy alongside
CODEOWNERS.

After checking installation access, the worker asks GitHub for the organization
policy repository's default branch, commit and root tree in one GraphQL query.
It walks that tree separately and reads the file at the returned commit.
No tree evidence carries over to the next job.

The evaluator compares the target branch from the current pull request with
the organization's optional [list of allowed targets](../reference/configuration.md#limit-the-branches-eligible-for-a-passing-check).
This guard applies before accepting any owner evidence. A missing target
cannot satisfy a configured list.

The worker obtains a short-lived installation token and asks the GitHub adapter
for authoritative evidence. It passes an immutable snapshot to the evaluator,
then applies several publication fences:

- the base and head still match
- the pull-request generation is still current
- the shared generation for the head commit is still current
- the same shared generation has finished exact-head invalidation
- the enqueue-time authority epoch is still current
- no relevant authority fan-out remains pending or retrying
- the publication guard permits this write.

The worker checks the pull-request claim and shared generation while it holds
the same head-level guard used for Check Run writes. Shared-head discovery can
take many GitHub calls, so it checks the pull-request claim again immediately
before publishing.

A completed write can have an uncertain outcome when the client raises or is
cancelled: GitHub may have applied the result before the response was lost.
After a completed write returns, the worker rechecks both the claim and shared
generation. An uncertain write, lost claim, changed generation, database error,
or task cancellation triggers a shielded reset to a blocking result before the
guard is released. The original error remains retryable.

The queued head can be stale, and the final pull-request read can uncover a
missed head, base, or label change. In either case, the worker advances the
live head's shared generation and queues replacement work in one transaction.
That makes every older claim for the commit stale, including claims held by
workers evaluating another pull request.

That reset is still a GitHub API request. A hard process stop can interrupt it,
and GitHub can reject or time it out. In either case, a completed result may
remain visible until fast invalidation or durable retry reaches GitHub.

Pull-request and authority failures stay pending. They retry indefinitely with
exponential backoff capped by
`EXTRA_CODEOWNERS_WORKER_RETRY_MAX_SECONDS`. A provider rate limit instead uses
GitHub's separately bounded `Retry-After` value and does not advance ordinary
backoff. Abandoning a transient failure could strand an earlier success, so
there is no terminal “give up” state for authorization work.

## Reconciler

Webhooks are a change signal, not a complete recovery system. The endpoint may
be unavailable, GitHub may not redeliver, and access loss can make an old check
unreachable. The reconciler covers the recoverable middle ground.

One elected reconciler scans accessible open pull requests in due installations.
It retains its lease between attempts so a short continuation can reuse advisory
progress. After cooperative shutdown drains the scan and heartbeat, it deletes
the lease only if it still owns it. A standby still follows its polling interval;
release is not an instant takeover signal. Forced cancellation, process death or
a failed delete falls back to lease expiry.
It revalidates current membership on every attempt. During a short continuation,
it omits repositories already completed in that active sweep only when their
immutable IDs and current routes still match. Read-skip evidence expires after
the greater of the scan and recheck intervals. Separate cycle coverage survives
that expiry so a slow sweep can finish; it cannot authorize skipped reads or
Check Runs. Both disappear when the sweep finishes or election is lost.
A new periodic sweep still visits every current
repository. The [active-sweep decision](adrs/2026-11-12-bound-active-reconciliation-sweeps.md)
records the limits of this optimization.

At most four repository streams fetch discovery evidence concurrently, subject
to the configured GitHub request limit and shared quota. A single consumer
commits jobs and cursors in repository/PR order. It never commits a later
repository past an earlier reader's error. Unused reads are cancelled and
drained on interruption or early exit. Each stream retains its PR listing and
one buffered result, so concurrency also increases the possible memory use.
Provider-limit observations are not disposable results: readers persist them
immediately and drain those transactions even when their other work is
cancelled. The runtime client checks that shared backoff before every physical
request, including streams, GraphQL and App authentication. Denied requests
neither spend quota nor renew the stored pause. Already admitted requests may
finish; a running job cannot use its earlier admission to start further calls.

An installation yields after one scan interval at a repository boundary when
more work remains, then requests a one-second continuation. Other due
installations get a turn before that continuation. Membership discovery and
one large repository can exceed that interval; this is not a hard timeout or
a recovery-latency guarantee. A repository without an immutable ID cannot be
skipped; if any pending repository lacks one, cooperative yielding is disabled
for that attempt. Discovery still runs.

Most open PRs in an installation may belong to repositories that don't use
the App. Under the [recovery exception](adrs/2026-12-17-skip-unchanged-unenrolled-pulls.md),
when a scan finds no policy on the base commit and no managed
check on the head, the next scan can skip those two lookups. It still
checks installation membership, lists open PRs and resolves the target
branch. The installation, repository ID and name, PR number, target branch
and both commits must match. Two open PRs sharing a head need fresh reads.

The leader keeps at most 16,384 such observations in memory. They expire
after one PR recheck interval or 15 minutes, whichever comes first. Hits
don't extend that deadline. A check created through another PR between
scans might therefore go unnoticed until a fresh lookup. Webhooks and
authority discovery don't use these observations. They never grant approval.

On a slower sweep, expired entries only identify which probes to group.
After confirming the policy is still absent, the leader can ask GitHub for
this App's check suites on up to 20 unchanged heads on the same branch in
one GraphQL request. GitHub can create a suite even if the App never posts
a check. For the matching repository ID, name and commit, either no suite or
one suite with no runs replaces a REST lookup. Both listings must be complete.
Any run, extra suite or ambiguous response requires the usual check listing. Rate limits still
pause work. New heads and shared heads use individual lookups.
If the batch reports GraphQL capacity at or below the recovery reserve
percentage, or omits quota data, that leader switches to REST for the
installation for five minutes. This local precaution doesn't reserve
GraphQL points across replicas.

The reconciler compares GitHub's current head with the durable completion record for that
pull request. A head that changed since the last successful evaluation is
queued immediately, because that is the missed-`synchronize`-webhook case. An
unchanged head is also queued when its bounded recheck deadline arrives. This
still repairs a missed review, label, or policy event that did not change the
head, but it does not refill the whole queue every five minutes.

Those two cases get different treatment, because only one of them carries new
evidence. A head change, a head with no confirmed completion, or a pull request
the reconciler has no record of means something may have happened that we
didn't hear about. For those, one transaction advances that head's shared
generation, makes its exact-head invalidation pending, and inserts a
low-priority recovery evaluation, so the check goes blocking before anything is
re-read.

A recheck that's due only because time passed is a `scheduled_recheck`
(XCO-017). It
binds to the head's current generation instead of advancing it, so no
invalidation runs. The worker keeps the published result while it evaluates
and writes the check only if the new result differs. Every Check Run write
sends webhooks to anything watching the pull request. Blocking first would
flap a quiet pull request from success to failure and back on every recheck.
A missed review or label change that the recheck uncovers still flips the
check, just without the blocking step in between. The old result was already
visible for up to a recheck interval, and this adds the evaluation's own
duration to that window.

A worker confirms completion only if it reached a decision or a safe skip and
still owns the lease. If it loses the lease without finishing, the job stays
available for another worker once the lease expires.

That window has to stay short ([XCO-016](threat-model.md#invariants)). If a
scheduled recheck fails or loses its
worker, the job becomes ordinary recovery work: the same transaction advances
the shared generation, the invalidation worker blocks the check, and the retry
blocks first like any other evaluation. Otherwise a GitHub incident, which
tends to drop webhooks and fail API calls at the same time, could leave a
stale success up for hours.

Deferrals are treated differently, because recovery work is deferred
routinely for API budget and that isn't evidence of anything. A rate-limit or
budget deferral keeps the published result unless the retry would land more
than one recheck interval after the recheck was queued. An authority or
exact-head deferral never converts the job, because a reset is already on its
way.

An ordinary trigger that lands on a queued preserving recheck replaces its
reason and generation, so that evaluation goes back to blocking first. A base
refresh supersedes the older observation without advancing the shared-head
generation or extending the original recheck deadline. It never demotes a
stronger pending trigger. A direct webhook promotes an existing
recovery row and its head invalidation in the same transaction. A later scan
can never demote it again. If the internal job did not know its head when
queued, its first authoritative pull-request read advances the head and binds
the evaluation in one transaction. A lost claim rolls back that tentative
advancement.

The queue has separate foreground and recovery lanes. Foreground workers take
accepted pull-request, review, label, and re-evaluate events. A recovery worker
keeps periodic repair moving, but it may borrow foreground work when there is
nothing to recover. Every evaluation still waits for its own exact-head reset
and any relevant authority fence. Priority changes waiting time; it never lets
a result pass a security fence.

Workers can wake before the next poll. After a webhook commits work, a
local signal wakes the relevant workers. PostgreSQL also sends an empty
notification to peers. Finishing an interactive head reset or an authority
pass wakes evaluators. A signal carries no PR data and grants no lease.
Workers always run the same claim query, even if several replicas wake at
once. Polling covers missed signals and retries that become due over time.

Authority fan-out normally revokes affected checks in its own lane, then leaves the
follow-up evaluations and exact-head work in recovery. A real PR webhook
promotes that PR's pending work to foreground priority; a bulk refresh cannot
demote it. If fast revocation fails, its retry is promoted too, so preserving
the recovery reserve does not postpone an unsuccessful revocation. Failure to
store that promotion leaves the authority fence pending.

Base-push fan-out is the exception: a confirmed head's current result stays
visible while the queued recheck fetches the new evidence. If a new policy or
ownership requirement invalidates approval, that assessment publishes failure.
If the update satisfies a failing pull request, it publishes success once
discovery has finished.
Keeping the result adds queue, discovery and evaluation time to the old-result
window; it doesn't declare a base update harmless. A failed or reclaimed
attempt blocks first, and authority deferrals share the recheck retry limit because no
reset may be in flight. The limit is not a wall-clock convergence guarantee.
GitHub's rate-limit delay still applies if promotion fails. A head discovered
during fast revocation is queued in foreground priority, as is a new invalidation
needed by a direct evaluation that has not finished yet.

Background authority discovery honors the recovery reserve, while identified
revocations can spend it. PRs targeting the same branch share a branch and policy
read within one repository attempt, including a shared failure if that read
fails. A later attempt reads the branch again, and
every final evaluation still fetches fresh evidence.

### Authority discovery listings

Discovery reads open and closed PRs in creation order, one page at a time.
It checkpoints completed pages and handled observations within an unfinished
page. A retry can continue without replaying closed history, while changed or
reopened entries on the unfinished page are reconsidered. Closed history adds
listing requests. REST does not provide a snapshot, so changes to completed
pages still rely on direct events and reconciliation.

A pass for specific branches can read branch listings instead: one request
per branch for the open PRs that target it. It uses them only when each one is
complete in a single response. Ordinary updates never remove an entry from the
repository listing, which is why discovery can page it. A branch listing is
different. Closing or retargeting a PR removes it and can move a later entry
across a page boundary, where no request sees it. A branch listing longer than
one response isn't complete evidence.

The pass reads the repository listing without sending a branch request when
any of these is true:

- It covers every branch, or names more branches than
  `EXTRA_CODEOWNERS_AUTHORITY_BRANCH_LISTING_MAX_BRANCHES`.
- A branch name starts with `refs/` or has a character other than an ASCII
  letter, a digit, `.`, `_`, `/` or `-`. GitHub reads `refs/heads/x` as the
  branch `x`, and the service doesn't rely on the filter for other characters.
- An earlier attempt checkpointed a page of the repository listing.
- An earlier attempt of the pass failed, for any reason. A fault that only
  branch listings meet then can't hold the repository fence on every retry.

Otherwise it requests the branches in name order and reads the repository
listing as soon as one of these happens:

- A branch listing holds 100 entries or has pagination links, so it may
  continue.
- A response contains a closed PR or one that targets another branch.
- GitHub answers with a `4xx` error other than `401`, `403` or `429`, or with
  a response the service can't validate.
- The same PR appears in two branch listings, because it was retargeted
  between the requests.
- The branch listings together hold more than 100 PRs. They count as one final
  page, and a page holds no more than that.

A failed or incomplete branch listing is never read as "no PRs". These end the
attempt without reading the repository listing, and the repository fence
stays:

- a rate limit or a quota pause,
- a `401`, `403`, `429` or `5xx` response, and
- a connection error or a read timeout.

After a rate limit or a quota pause, the next attempt requests every branch
again, because the pass keeps no branch listing between attempts. After the
others it reads the repository listing. A retry that reads the branch listings
again skips handled observations, as it does on an unfinished page.

Branch listings are separate requests, not a snapshot. A PR retargeted from
one listed branch to another between two requests can be missing from both,
where the repository listing would show it under one of them. A PR opened or
retargeted into a listed branch after that branch's request is missed too, as
it is on a completed page. Each relies on its own `pull_request` event and,
if that event is lost, on reconciliation's timed recheck. The
[branch-listing decision](adrs/2026-12-12-trust-branch-listings-in-one-response.md)
gives the reasoning, and the
[December 12 probe](../maintainers/evidence/2026-12-12-pull-listing-base-filter.md)
records what a read-only check of one repository showed about GitHub's filter.

### Discovery batches and reconciliation scans

A branch push arriving during a scan records a later branch recheck instead of
restarting that scan. Completion resets the same job for one batch of those
branches, keeping those branches fenced between passes. Each of the
current and next batches holds up to 100 branches; overflow schedules one more
full scan after the current one finishes.
Repeated pushes cannot erase the current scan's progress. Repeated events for
the same scope, including label edits, retain one full follow-up pass with the
latest reason. They don't replace the active lease or its page checkpoint.

Installation discovery also commits one page at a time. Each transaction
creates the page's repository fences and advances the installation checkpoint
together. A quota pause or replica takeover resumes at the next page. A changed
repository count restarts enumeration because the population has changed;
existing child fences keep their progress. The repository endpoint doesn't
provide a snapshot or promise an ordering, so same-count membership changes
still rely on installation events and reconciliation.

A repository that appears to have lost installation access needs a complete
membership listing and a fresh repository-installation lookup before its fence
can retire. That corroborating listing has its own page checkpoint, separate
from PR discovery, so a quota pause doesn't replay its completed prefix.

A reserve pause retains the repository fence without promoting unenrolled PRs
to foreground work or imposing provider backpressure. A direct webhook or
promoted revocation retry wakes its installation-wide and shared repository
fences when they cover the target branch or the target is unknown.
A persisted base-branch hint controls scheduling, not authorization;
publication always checks the fresh base branch. Discovery for a waiting PR
can spend the upper half of the reserve. The wakeup and deferral check use the
shared database, so a webhook arriving during a pause cannot lose its wakeup
when another replica finishes deferring the fence.
New authority evidence wakes a delayed scan without resetting its progress or
stealing an active lease. A direct event or authority change arriving during a
failed attempt also preserves an immediate retry.
Without another arrival, persistent errors still back off.

Discovery stops when half the reserve remains (rounded down to whole
requests). The affected PR still waits for discovery, but unrelated reviews
and identified revocations can spend the remaining requests.
GitHub's limits apply to all work; direct events are not
guaranteed capacity after quota is exhausted.
An exhausted installation waits until its recorded quota reset even when a
direct waiter remains queued; the waiter cannot force an immediate retry with
no requests left.

The same singleton lease controls pruning of delivery IDs and old shared-head
rows. A shared-head row is eligible only after its latest generation was
invalidated, no evaluation references it, and no invalidation lease remains.
The elected process runs both retention tasks before it asks GitHub for the
installation list, so a discovery failure does not postpone cleanup. A
background heartbeat renews the lease while a scan runs.

GitHub's `Link` header controls pagination when it is present. The client
validates each `rel="next"` URL against the original request: its scheme, host,
port, and resource must match; it cannot add credentials or a fragment; and
every query parameter except `page` must stay unchanged. The page must advance
by exactly one. GitHub can rewrite a named `repos/{owner}/{repo}` path as
`repositories/{id}`. The client accepts that one alias only when the remaining
path is identical, then requests the next page through the named endpoint it
already trusts. For array responses without a count, a 100-record page triggers
a compatibility request only when GitHub omits the header. Repository discovery
instead requires a nonnegative `total_count` that stays unchanged across pages.
Without a next link, repository discovery requests another page only when the
current page has 100 records and that count remains unsatisfied. The client
rejects a terminal result that disagrees with the count. Duplicate installation
IDs, repository names, or pull-request numbers also fail validation.

If the heartbeat loses the lease, the service records a partial attempt. It
does the same when it cannot safely scan an installation or queue its pull
requests. Work already queued remains durable. Only a complete scan advances
the last-success timestamp. The organization-policy repository is never
included in reconciliation.

Shutdown before a scan begins records no attempt, including when election is
still in progress. If that election acquired the singleton lease, the process
releases it before returning. A release error is an election failure rather
than an idle shutdown. Shutdown during a scan records a partial result. Once a
scan begins, either shutdown or lease loss stops further discovery. The
reconciler checks both conditions between retention operations, after each
GitHub response and before the next page, and before each repository scan and
queue insertion. An insertion that already committed remains queued. After a
boundary observes either condition, no later reconciliation discovery or queue
operation starts; lease-heartbeat shutdown and final bookkeeping still run.
The reconciler does not cancel the GitHub or database operation already in
progress. A GitHub request has a 20-second wall-clock deadline. PostgreSQL
connect, pool, and statement waits use the fixed limits in
[Runtime configuration](../reference/configuration.md); a multi-statement
operation and local cleanup can add time after the current wait.

Because the installation list defines the scope of the whole scan, the
reconciler validates every record before processing any installation. One
malformed installation record fails the attempt; the reconciler does not
process the valid records around it. Repository and open pull request lists are
scoped to one installation. Malformed data in either list fails that
installation, but later installations still run. A suspended installation or
archived repository is skipped only after its record passes validation.

A successful installation scan waits `reconcile_interval_seconds` before its
next scan. A deferred installation instead uses its budget or provider retry
delay. The loop wakes for the earliest deadline, or after the configured
interval to discover App scope changes. It still validates the complete current
installation list before selecting due installations. An early retry for one
installation does not replay another installation's healthy scan. If a retry
deadline passes while another scan is running, the next attempt can start after
one second; it does not restart the deferred delay.

These deadlines are process-local hints, not authorization evidence. Losing
election, stopping, or an unhandled attempt failure discards them. A cold leader
starts fresh and can repeat an installation scan earlier than its predecessor would
have. The shared lease, provider backpressure, API budgets and repository/pull
cursors still coordinate replicas. No database migration is needed for this
cadence state. The [cadence decision](adrs/2026-11-11-installation-retry-cadence.md)
records that tradeoff.

A reconciliation cycle completes when every currently active installation has
completed a scan in that leader's cycle. A cycle can span several attempts;
one successful retry need not repeat installations already covered. A newly
visible installation joins the pending cycle, while a validated removal or
suspension removes it. Losing leadership discards partial cycle progress. An
attempt with no due installation is idle, not a new success. Cycle completion
does not mean all installations were read at once, all queued evaluations
finished, or a recovery deadline was met.

`reconcile_recheck_seconds` sets the minimum age of a confirmed unchanged-head
evaluation before a scan can queue another one. Neither setting bounds
missed-event recovery: a long scan still has to reach the PR, and a worker then
has to evaluate it. A shorter interval spends more GitHub API budget; it does
not interrupt an active scan or bound how long an old success remains visible.

Neither setting makes the system strongly consistent. This reconciler does
not discover merge queue candidates. A separate worker reads `merge_group`
deliveries for one explicitly configured repository per deployment.
Before a PR can enter that queue, GitHub looks for the required App check on
its test merge. The PR worker uses fresh policy evidence and verifies that
the test merge names the evaluated target and PR head as its two parents.
It publishes the admission result on that commit, not on the raw PR head.
The candidate worker uses the same check name on a different commit. The
two writers verify the role before updating an existing check.

The worker checks the effective branch rule and the full queue snapshot. It
requires one build slot, one PR per merge, and `ALLGREEN`. The repository
chooses how GitHub merges the PR.
Only the first entry can have a candidate; any later entry must still be
waiting without a base or candidate commit. Missing rules, a partial list,
or a second built candidate blocks publication.

When a waiting PR reaches the front, GitHub can still report its original base
SHA on the PR record. The candidate worker verifies the live branch and the
queue entry's base instead. The worker proves the candidate descends from that
base, either from its first parent or from a GitHub comparison that names both
commits. It reads policy at the base and checks that the reviewed paths cover
the changes in the candidate's tree relative to it.

That worker also schedules rechecks of passes it confirmed. The database
holds the Check Run ID and due time, so one replica claims a recheck and a
new delivery can supersede it. An unchanged decision leaves the check alone.
If the evidence no longer supports the pass, or a first attempt can't prove
it, the worker tries to revoke the same Check Run. It does not create or
restore a passing check from a timer. A confirmed closed PR is history;
the timer retires without a write.

Retirement keeps a terminal row for that commit, so a delayed webhook or an
authority refresh can't turn old history back into live work. A verified
replacement on the same ref can retire a candidate that never had a check.
A missing or incomplete provider response doesn't do that. Candidate
metrics count pending events, withdrawals, and due rechecks separately. A
retry can move the next attempt without moving the original due time.

The [serial queue decision](adrs/2026-11-25-require-a-serial-merge-queue.md)
explains why the queue needs a check on that candidate.

The reconciler keeps each completed-pull fingerprint for whichever is longer:
delivery retention, or one scan interval plus one recheck interval. A slow
scan therefore cannot erase the fingerprint before it reaches the same pull
request again.

### Discovery reuse and retries

Discovery uses disposable caches within each process; replicas don't share
cached representations. Page bodies use zlib encoding only when it saves
space, after the unencoded entry passes its admission limit. The compact
partition stays separate so large listings cannot evict branch references and
empty check listings. Corrupt or expired storage becomes a cache miss.

A cache hit never supplies authorization evidence on its own (XCO-001 and
XCO-014). GitHub must authenticate and revalidate the representation before
the client reuses its body or pagination links. Every physical request still
needs quota admission, including a conditional request or retry. The
[metric reference](../reference/http-api.md#get-metrics) defines storage caps,
retention events and the distinction between physical requests and quota use.

Authenticated discovery GETs share one inline retry between a received `500`,
`502`, `503` or `504` without `Retry-After` and an HTTPX `RemoteProtocolError`,
including a disconnect before response headers. A disconnect has no quota
headers to observe and does not refund its debit. The one-second wait and at
most one token refresh share the original operation deadline. Waiting holds
neither a request permit nor a database transaction. Retried reads strip
conditional validators; an unmatched `304` fails closed. Other transport
errors, ordinary requests, streamed reads and writes do not gain this retry.
The [discovery decision](adrs/2026-11-02-bounded-discovery-optimizations.md)
records why local reuse and retries must keep these boundaries.

## Pure evaluator

The evaluator imports no GitHub or database behavior. It accepts typed evidence
and then:

1. parses the standard CODEOWNERS file
2. compiles organization enrollment and repository delegation policy
3. reduces each actor's reviews to the latest opinionated review
4. groups changed paths by effective owner set
5. tests each group against eligible human, explicitly opted-in eligible-author,
   and delegated App evidence.

That network-free boundary makes property tests and adversarial fixtures
practical. It also gives future distributions one semantic core to reuse.

When collecting human evidence, the service checks repository access once
for each team that owns a changed path. It checks membership for each
reviewer or eligible author separately. Both names of a rename count.
The next assessment reads team access again rather than reusing cached
permission across pull requests or review events.

When a parallel evidence read fails, the worker cancels and waits for the
other reads. The REST client stores any rate limit it already received, so
another replica knows to pause even if the assessment no longer needs that
response.

The Python modules are not a public API. A future Action or
hosted service should call an intentionally versioned interface rather than
turning incidental internal imports into another compatibility contract.

## What a `202` means

A `202` with `queued: true` means the trigger is durably queued. It is not
a merge decision. A `202` with `queued: false` can acknowledge an unmapped
event without scheduling an evaluation.

```text
GitHub             ingress             durable store        workers
  | signed event      |                       |                 |
  |------------------>| verify and store      |                 |
  |                    |---------------------->| generation,     |
  |                    |                       | revocation, job |
  |<------------------| 202 after durable work|                 |
  |                    |                       |---------------> | reset exact-head check
  |<------------------------------------------------------------| PATCH existing check
  |                    |                       |---------------> | evaluate current PR
  |<------------------------------------------------------------| publish after all fences
```

Ingress attempts the quick invalidation before returning `202`. If the request
times out, GitHub may still apply it after the response. Either way, the durable
reset has to finish before an evaluation may publish. A completed result comes
only after fresh evidence and the final fences.

## Durable store and deployment

SQLite keeps local development simple. Production startup requires PostgreSQL
through the exact `postgresql+psycopg` driver because all instances must share
delivery deduplication, exact-head invalidation progress, queue leases, retry
state, authority and shared-head generations, publication guards, and audit
records.

PostgreSQL operations use fixed fail-fast budgets: three seconds to connect,
two seconds to obtain a pooled connection, and three seconds for an ordinary
statement. Advisory-lock operations replace the statement timeout with the
bounded guard wait for that operation. Database migrations are explicit and
versioned; normal startup never mutates the schema.

The latest audit record retains the triggering delivery ID and reason for
correlation. Audit data may reveal private repository names, paths, owners, and
decision details, and rows do not expire automatically. Treat the database as
private repository metadata, set an operator-owned retention policy, and
include it in access reviews. Installation tokens and App private keys never
belong there.

The deployed topology is conventional:

```text
public HTTPS load balancer
  -> one or more stateless Extra CODEOWNERS processes
       -> shared PostgreSQL
       -> api.github.com

secret manager
  -> App private key, webhook secret, temporary setup-state secret
```

Bound request size and rate before traffic reaches the service. Metrics and
health endpoints are operator surfaces; keep them on a controlled network or
behind authenticated monitoring.

## Observability and privacy

The service exposes Prometheus metrics on `/metrics` and can export
OpenTelemetry traces over OTLP/HTTP. Metrics are the fleet view: they expose
queue age, worker-attempt duration, GitHub API duration, rate-limit events, and
reconciliation progress using fixed labels only. They never use a repository,
pull request, actor, path, SHA, or delivery ID as a label.
Webhook counters group unknown event and action names under `other`, so new
names don't create new time series.

Tracing is off by default. When enabled, it creates a root span for a webhook
acceptance, reconciliation attempt, or leased worker attempt. Worker GitHub API
calls become child spans. This makes a trace useful on any replica without
changing the durable queue's cross-replica coordination rules. The service
does not join a caller-provided webhook trace: GitHub has not authenticated
that context for the application.

Existing request spans accumulate fixed phase timings for authentication,
permit waiting, quota admission, HTTP, quota accounting and retry waiting;
streamed requests also time body consumption. Phase timing adds no child
spans. The histogram remains available when tracing is disabled. The
post-commit `reconciliation_work_enqueued` log proves that recovery work was
stored, not that its evaluation completed or had no competing trigger.

Reconciliation keeps a small summary trace and starts an independent linked
root for each logical GitHub operation. A request's retries stay inside that
root; nested token operations get separate roots. Each follows the scan's
local sampling decision and carries its opaque trace ID for searches. The
summary records final outcome, request counts and fixed phase totals, excluding
nested token timing already included in outer authentication. It retains no
list of request identities. Private paths and exception fields are capped at
2,048 characters each, with `tracing.truncated_fields` recording clipping on
the affected span. Worker and webhook layouts are unchanged.

```text
Listing request root -- link --+
Token request root   -- link --+--> Scan summary root
Stream request root  -- link --+
```

Each root is a separate trace. The links preserve the scan relationship without
putting all requests in one growing parent trace.

This bounds the source-owned instrumentation per trace, not the total traffic
or backend retention. Export, ingestion and retention failures can still lose
data. Use completion logs, outcome counters and the last-success gauge before
interpreting retained spans. The
[linked-trace decision](adrs/2026-11-05-linked-reconciliation-traces.md)
records the size evidence and volume tradeoff; the
[trace reference](../reference/http-api.md#reconciliation-trace-fields)
defines the fields.

For a sampled, verified direct webhook, ingress keeps its own opaque span
identity with the delivery record. The corresponding worker attempt starts a
separate root trace and links back to that acceptance span. It is a link, not a
parent-child relationship, because the database queue may hand work to another
replica minutes later or retry it after a failure. The link carries no GitHub
payload fields. An unsampled, expired, or recovery-only delivery has no link,
so logs and durable queue identifiers remain the fallback path.

For a slow review, follow links from the verified delivery to
`queue.observation` and `worker.evaluation`. The delivery age starts at the
last linked webhook, even when a later recovery request replaces the queue
timestamp. A newer direct delivery replaces that link. Each attempt records
its outcome and age since availability. Compare these ages with the span
duration to separate waiting from processing. Check events distinguish
creation, updates, cancellations and unchanged results. A `check.skipped.*`
event gives the reason for a skip, such as `check.skipped.unenrolled`.

The metrics sampler on each replica reads at most 64 pending interactive
rows with sampled deliveries, oldest first. It reports the first observation
and state changes, not every poll. A state starting with `authority.` means
the database also showed a matching fence. Search `worker.authority` for the
same opaque `queue.authority_attempt` to see the leased attempt's duration.
Intersect that span with the review's wait interval; other gates can overlap.
Unleased fences have no attempt key. The remaining state describes a lease,
retry backoff, provider pause, pending invalidation or ready work. Local slot
counts describe only the observing replica, not fleet saturation.

Observations are samples, not a complete timeline. Short waits can fall
between polls, replicas can observe the same transition, and the authority
attempt may have started before the review and been sampled out. An absent
observation never proves the queue was idle.

The normal trace mode records fixed operational attributes. An explicit
private-metadata mode adds repository and work identifiers for a short,
access-controlled investigation. Operators should use metrics to select the
incident window, enable detailed tracing only when necessary, and keep trace
retention no longer than the repository metadata policy allows.

## The remaining consistency boundary

GitHub stores a Check Run on a commit, while Extra CODEOWNERS evaluates one
pull request. Before success, the worker confirms that no other open pull
request currently uses the same head. A pull request opened or retargeted later
can still inherit the completed result until its event is accepted and the
check is invalidated.

Generation fences, authority epochs, the fast path, and reconciliation all
make that window smaller. They cannot turn a commit-scoped GitHub object into a
pull-request-scoped one. The
[direct-merge security assumptions](threat-model.md#required-checks-without-a-merge-queue)
explain when a repository can rely on the PR-head check.

## CI and release path

Pull-request build and test checks run through one `CI` workflow. Linting, the
Python test matrix, package build, documentation, Helm validation, and native
container builds can run in parallel. A final `Required` job succeeds only when
every group succeeds, so repository rules need one stable check name rather
than a list that changes as the matrix grows. CodeQL, dependency review,
the larger property-test profile, and workflow-security checks remain
independent controls.

An update to a pull request cancels that pull request's stale CI run. Runs on
`main` use `queue: max`, so a newer push cannot discard an earlier run. GitHub
does not promise that queued runs will start in commit order. If a descendant
run publishes first, the older run proves that the descendant tag is on `main`
and its release is complete and immutable, then finishes without publishing a
second version. One release can therefore cover two closely spaced merges
without turning the older run red.

The container jobs build on native `amd64` and `arm64` runners. Each one runs
the same hardened smoke test and vulnerability policy. Their BuildKit caches
are separate because native wheels and image layers are architecture-specific.
A weekly cold run disables those caches and proves that the build still has all
of its declared inputs.

On a push to `main`, the `Release` job invokes the reusable release workflow
after `Required` succeeds. The job stays inside the original CI run, so its
OpenID Connect (OIDC) attestations and artifacts remain bound to the tested
commit. There is no release pull request, version file, or manually created tag
in the normal path.

```text
merge to main
    |
    v
successful CI on the exact commit
    |
    +--> Python wheel and source distribution
    +--> Helm chart
    +--> native amd64 image by digest
    `--> native arm64 image by digest
             |
             v
      create or verify immutable Git tag
             |
             v
      one versioned multi-platform image
             |
             v
      signatures, attestations, and OCI Helm chart
             |
             v
      draft release and uploaded assets
             |
             v
      published, immutable completion record
```

The planner reads the reachable release tags and refuses malformed, ambiguous,
nonlinear, or nonmonotonic history. Release-channel transitions are terminal
Git trailers in commits on `main`: `Release-Channel: alpha` starts an alpha
line and `Release-Channel: stable` promotes its current base version. It
replays meaningful transitions in commit order. On an existing alpha line, an
explicit `alpha` trailer on a breaking-change commit starts the next major
line as an alpha. The new line must publish before a later commit can promote
it. Other repeated transitions and malformed or duplicated trailers fail
planning. Without a transition, an alpha increments
its numeric suffix and a stable release applies conventional-commit rules: a
breaking change bumps the major version, `feat` bumps the minor version, and
everything else bumps the patch version. Python archive metadata uses the
matching PEP 440 form. The
[major-alpha decision record](adrs/2026-11-23-start-a-new-major-alpha-line.md)
explains the exception to the original release rules.

A release that has not been superseded builds the Python wheel, source
distribution, chart, and two native images in parallel from the exact commit
that passed CI. The architecture jobs push unnamed image digests. Only after
every build succeeds does the publisher create or verify the immutable tag,
assemble the versioned multi-platform image, attest and sign the artifacts, and
publish the OCI chart. It then stages a draft GitHub release, uploads the
assets, and publishes it. The Python artifacts are GitHub release assets;
Extra CODEOWNERS is not published to PyPI.

The Actions token cannot read GitHub's **Immutable releases** repository setting
before publication. The workflow therefore reads the published release object
and succeeds only when GitHub reports it as immutable. It won't allocate the
next version until the preceding release meets that contract. The historical
`v0.1.0-alpha.7` release is the one migration exception when it appears as the
predecessor.

The published immutable GitHub release is the completion record. If publication
fails, rerunning the failed job in the original CI run keeps the original
commit. The workflow reuses a valid tag that already points there. When the
release already exists, it verifies the required assets, image digests, and
chart artifact instead of publishing a second release. It also verifies GitHub
provenance and Sigstore signatures against the release workflow and original
commit. Conflicting, missing, or ambiguous evidence fails closed.

These controls make releases repeatable. Operators set enforcement separately
in the [repository rules](../how-to/prepare-repository-rules.md).

The planned `extra-codeowners-action` should run a prebuilt, signed container
and reuse the same evaluator and policy schema. A hosted service would add new
requirements—tenant isolation, abuse handling, privacy, billing, support, and
service objectives—but must not introduce a second authorization engine with
almost the same rules.
