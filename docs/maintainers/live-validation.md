# Live validation results

These results record what GitHub.com and the deployed App did under the
conditions of each test. The
[project status](../reference/project-status.md#production-enforcement-blocker)
describes the production enforcement modes.

The [1.0.0 clean-client verification](https://github.com/stampbot/extra-codeowners/issues/74#issuecomment-7246847978)
records checks on the published release artifacts. The
[source and notice receipt](evidence/2026-11-23-alpha107-source-and-notices.md)
documents the validation that closed
[issue #18](https://github.com/stampbot/extra-codeowners/issues/18).

New runs have their own dated [evidence receipts](evidence/index.md). The
[November 2 reconciliation and alpha.67 receipt](evidence/2026-11-02-reconciliation-and-alpha67.md)
records the completed observation windows, release verification and restored
label probe. The older sections below retain their original observations;
later evidence does not silently turn them into tests of a newer release.

The [November 5 alpha.69 receipt](evidence/2026-11-05-alpha69-release-and-approval.md)
records verified publication, automatic rollout, the restored approval probe
and complete linked telemetry for a large partial scan. It does not establish
a successful full scan or the remaining provider and performance contracts.

The [later successful-scan receipt](evidence/2026-11-05-alpha69-successful-reconciliation.md)
records the completed outcome and all 6,352 linked request traces. It is one
successful cycle; the other performance and provider gates remain separate.

The [November 6 receipt](evidence/2026-11-06-reconciliation-and-alpha73.md)
records two later successful alpha.69 attempts, a natural quota-window
observation, and alpha.73 verification, rollout and the restored label probe.
It distinguishes queue age from delivery latency and leaves isolated
missed-webhook and multipage/reset validation open.

The [later missed-policy webhook test](evidence/2026-11-06-missed-policy-webhook.md)
observed periodic recovery without a redelivery or manual kick. The first
observed denial took about 27 minutes; the original policy and receiver URL
were restored. This does not close the other recovery or performance gates.

The [November 10 receipt](evidence/2026-11-10-quiet-reconciliation-and-new-enrollment.md)
records two wholly observed successful reconciliation attempts, the alpha.77
rollout and eventual discovery of a newly enrolled repository after a missed
push. That recovery took about 28 minutes. It does not establish a recovery
deadline or the separate multipage/reset contract.

The [later policy and component audit](evidence/2026-11-10-policy-withdrawal-and-component-audit.md)
records delivered policy-withdrawal tests, alpha.79 artifact verification and
the remaining native-component catalog gap. The
[operation-cost receipt](evidence/2026-11-10-reconciliation-operation-costs.md)
breaks down all 6,379 linked requests in one successful alpha.73 attempt;
check and PR listings were the largest groups.

The [alpha.79 rollout and budget-boundary receipt](evidence/2026-11-10-alpha79-rollout-and-budget-boundaries.md)
records a passing approval probe and completed 140-PR fan-outs. The timed cases
did not establish the intended checkpoint continuation across a deadline;
that result remains inconclusive.

The [November 11 cadence receipt](evidence/2026-11-11-alpha82-cadence-and-scan-cost.md)
records alpha.82 verification, rollout, a restored approval probe and two
completed reconciliation cohorts. Healthy-installation skipping and early
retry timing were observed. Those observations left request cost and checkpoint
recovery unresolved; the later alpha.92 receipt below covers the follow-up.

The [native catalog and VEX receipt](evidence/2026-11-11-native-catalog-and-vex.md)
records independently verified publication, scoped OpenSSL exclusions and real
scanner comparisons on both architectures. The reports still show the findings
outside those exclusions.

The [November 12 base-refresh receipt](evidence/2026-11-12-base-refresh-stability.md)
records alpha.89 verification and rollout. An unchanged base update retained
success without a Check Run write in its completed worker trace; policy
withdrawal denied approval and restoration passed. The performance and other
provider gates remain separate.

The [alpha.92 checkpoint receipt](evidence/2026-11-12-checkpoint-continuation-and-alpha92.md)
records verified publication, two complete quiet reconciliation cohorts, and
the strict checkpoint proof across a stored accounting deadline. The direct
label probe passed while background work was pending. It also records an
incomplete telemetry candidate rather than counting it as a pass. These
observations complete the performance validation in issue #203, not the
separate provider/lifecycle and distribution-review gates.

The [November 19 suspension receipt](evidence/2026-11-19-installation-suspend-resume.md)
records a playground suspension and resume on alpha.95. A passing advisory
check remained visible with App access blocked. The native-review fixture
stayed blocked, and the resume event started installation-wide recovery.

The [November 20 uninstall receipt](evidence/2026-11-20-installation-uninstall.md)
records how recovery finished and what GitHub showed after the playground
installation was removed. The old advisory success remained visible, and
native review still blocked the other fixture. A separate
[reinstall test](evidence/2026-11-20-installation-reinstall.md) restored
access to three selected repositories and reevaluated both fixture PRs.

The [single-repository access test](evidence/2026-11-20-selected-repository-access.md)
found that deselection also left the old check visible. Reselecting the
repository queued work for that repository and refreshed the advisory check.

The [transfer, deletion, and queue receipt](evidence/2026-11-20-repository-lifecycle-and-queue.md)
records a transfer that kept native review in force and a deletion that
removed the repository. A separate merge-queue fixture required an App
check on its candidate even after the PR head passed. The queue probe
used manual results; it did not validate automatic merge-group evaluation
or close the shared-commit enforcement gap.

The [November 21 delivery probe](evidence/2026-11-21-merge-group-delivery.md)
matched two real App deliveries to separate candidates for the same PR.
GitHub waited for a candidate check both times. The receiver accepted the
events but didn't evaluate the candidates.

The [November 21 policy probe](evidence/2026-11-21-queued-policy-proof.md)
evaluated live approval evidence outside the deployed worker. A dismissed
App review changed the result to failure on the same candidate. A separate
pass let GitHub merge only into the disposable branch. The verifier refused
a PR based on the earlier tip.

The [November 22 relative-path probe](evidence/2026-11-22-relative-queue-candidate.md)
evaluated a behind-base PR with two commits. GitHub had preserved both sides
of a clean merge, and the PR review covered the paths the candidate changed
relative to its target. A separate control published success on an obsolete
candidate; GitHub kept waiting for a check on the replacement.

The [November 23 deployed-worker receipt](evidence/2026-11-23-candidate-checks-during-delivery-loss.md)
records a new PR and a retargeted PR that inherited an old pass. GitHub
waited for a check on each candidate instead of merging on the old pass.
The App rejected a redelivered candidate, GitHub dropped the undelivered
candidate on timeout, and a fresh eligible candidate merged. Restoring
native review also blocked a PR with an old passing check after the
playground installation was suspended.

The [November 23 queue observation](evidence/2026-11-23-queue-entry-waiting.md)
separated the number of entries from the number of candidates. With one
build slot and one PR per merge, a second PR waited without a candidate.
The first candidate stayed unchanged. The App did not evaluate either entry.

The [November 23 withdrawal probe](evidence/2026-11-23-held-candidate-check-withdrawal.md)
held a candidate behind a second required check. The expected App changed
the same Check Run from success to failure, and GitHub removed the candidate.
The probe wrote the result by hand; it didn't test a review dismissal.

The [November 23 review-count probe](evidence/2026-11-23-independent-review-count.md)
found that GitHub refused queue entry until Stampbot approved, even though
Extra CODEOWNERS had already passed on the same PR head. A separate required
check kept the candidate waiting. An ordinary PR test showed the App change
the head's check to failure after review dismissal, not a candidate check.

The [November 23 missed-dismissal probe](evidence/2026-11-23-missed-review-dismissal.md)
ran alpha.115 in an isolated Job. The worker kept a valid candidate check
passing through a timer recheck, then changed it to failure after a real
Stampbot review was dismissed. The worker didn't receive the dismissal event.
GitHub removed the candidate without merging the PR.

The [November 23 two-entry probe](evidence/2026-11-23-worker-with-queued-follower.md)
repeated the test with a second PR waiting without a candidate. After the
first check failed and GitHub removed its candidate, GitHub built a new
candidate for the second PR. The new commit had neither required check.

The [November 23 merge control](evidence/2026-11-23-approved-candidate-merged.md)
kept GitHub's ordinary review requirement on. Stampbot supplied the review,
and the alpha.115 worker passed the candidate. GitHub merged that commit
without a bypass. The worker retired the check's timer and left its
successful result intact.

The [November 23 database rehearsal](evidence/2026-11-23-published-schema-0012-restore.md)
used the published alpha.114 and alpha.115 images. It migrated an isolated
restore to schema 0012, verified that each image refused the other's schema,
and restored the earlier backup with the test delivery intact.

The [November 23 native-review handback](evidence/2026-11-23-native-review-restored-with-queue.md) kept the queue and one ordinary review in place. GitHub first admitted a Dependabot PR with Stampbot's approval. After we restored native review, GitHub refused to queue the same head even though the App check and Stampbot review were unchanged.

The [November 27 admission test](evidence/2026-11-27-queue-admission-and-candidates.md)
ran the patched App workers against GitHub.com. Two eligible PRs entered
with passing App checks on their test merges and each merged only after its
own candidate passed. A PR with an ordinary review but no qualifying
code-owner approval stayed out of the queue. This was a source-build test.

The [November 28 merge-method test](evidence/2026-11-28-queue-merge-methods.md)
ran the App workers from source against three disposable queues. GitHub used
rebase, a merge commit, and squash, with a separate checked candidate for
each PR. A denied rebase control never entered the queue.

The [published alpha.6 test](evidence/2026-11-28-alpha6-release-validation.md)
repeated the three queue methods with the signed image and replayed GitHub
deliveries. It also verified that a required App check allowed a qualifying
direct merge and blocked an out-of-scope Stampbot approval.

## Diagnostics and approval probe: November 2, 2026

Alpha.65 runs on two Kubernetes nodes with shared PostgreSQL state. The
diagnostics from [PR #253][diagnostics] are deployed through
[Argo PR #2626][diagnostics-deployment]. Release signatures and source-bound
provenance verified against the exact main commit. Inventory, notice, source
and OpenVEX verification passed too. Those checks didn't establish whether the
release included every required notice and source file ([issue #18][sources]).

On a retained delegated-path PR, removing its required label produced an
explicit blocking failure after about 8.5 seconds and the final
missing-approval failure after about 13.5 seconds. Restoring the label
produced success after about 11.5 seconds. These intervals start when the API
request began and end at GitHub's whole-second completion timestamp. They
are individual observations, not latency percentiles. The label is restored
and the PR head is unchanged.

Both evaluation traces were retrieved from Tempo. They last about 8.00 and
7.74 seconds, with 17 and 18 outer GitHub operations. Every operation records
zero retries and no error. Semaphore wait is negligible in those traces;
HTTP reads and writes dominate. This does not explain the older 32.5-second
withdrawal or establish acceptable reconciliation performance.

The first elected scan in the subsequent observation ended partial at
16:57:41 UTC. A GitHub HTTP 500 while listing checks failed one installation;
the outcome reports neither a quota deferral nor a lost lease. Its trace lasts
1,783 seconds and contains 4,615 outer GitHub operations. Their phase totals
include 1,490 seconds in HTTP and 201 seconds in quota admission/accounting,
with only 0.017 seconds waiting for the request semaphore. Nested token requests
are excluded from these operation totals to avoid double-counting.

The new retention counters also recorded page-cache byte evictions, proving
storage pressure rather than inferring it from a full byte gauge. Reducing
that pressure may improve reuse, but a cached response still needs a GitHub
request. It will not remove the cost of thousands of serial validations.

No installation selection, queue, quota or deployment setting was changed to
obtain these measurements; no webhook was redelivered. The quiet window has
no further controlled fixture changes, not a guarantee that every repository
in the installation is idle. These results do not complete the two-success
quiet-cycle gate, isolate missed-webhook recovery, or test a multipage
checkpoint across a quota reset. See the [dated evidence][november-evidence]
and the [performance gate][performance].

## Deployed approval checks: September 14, 2026

The App ran `v0.1.0-alpha.45` on two Kubernetes nodes with PostgreSQL state.
Tests used a disposable organization with an all-repositories installation.
The installation's existing repository workload and provider backoff were
left in place.

| Test | Observed result |
| --- | --- |
| Human approves a bot-authored PR outside bot-delegated paths | Failure changed to success in 11 seconds. |
| Human dismisses that approval | Success changed to failure in 3 seconds. |
| Human approves again | Failure changed to success in 10 seconds. |
| Close the approved PR without merging | The successful result and completion timestamp were unchanged when checked 30 seconds later. |
| Eligible author with author-as-owner enabled | The check passed. |
| Non-delegated changed path without eligible approval | The check failed. |
| Stampbot approves a delegated path while recovery is preserving its API reserve | The check passed 13 seconds after the approval request. |
| Remove the required delegation label, then restore it | The check failed after 4 seconds and passed 9 seconds after the label was restored. |

These timings run from the recorded API action or review timestamp to GitHub's
completed check timestamp. They are individual observations, not latency
percentiles or a service-level objective. The Stampbot interval includes the
time Stampbot took to submit its review.

The same run exposed a slow first check: one newly opened PR waited about
3 minutes 52 seconds for a final result. Database inspection showed its
repository authority refresh was still pending while API quota was available.
[PR #212][priority] prioritizes those refreshes when a direct PR event is
waiting. The alpha.48 observations below include that fix; the table above
predates it.

See [issue #1's dated evidence][live-evidence] for the human-review sequence.
The missed opening webhook also recovered without redelivery, but repository
fan-out visited the PR during recovery. That observation does not isolate the
periodic reconciliation path or establish acceptable recovery latency.

## Authority refresh and native handback: September 14, 2026

With `v0.1.0-alpha.48`, a PR opened after a repository rename reached its first
final result in 64 seconds. Part of that wait was existing provider backoff;
the result arrived 29 seconds after quota became available. Stampbot approval
then passed in 31 seconds, including Stampbot's review submission.

Broad authority work still exhausted the test installation's quota later in
the run. Prioritizing direct events helps while capacity is available, but
does not create capacity once GitHub has denied further requests. The
[performance gate][performance] remains open.

The native-enforcement handback passed on a separate, bot-authored PR. Native
code-owner review was active with no bypass actors before the Extra CODEOWNERS
requirement was removed. After dismissing the human approval, GitHub reported
`BLOCKED` and `REVIEW_REQUIRED`. A merge request for that exact head returned
HTTP 405, citing the missing code-owner review. The PR remained open under
native enforcement.

This verifies the handback on that fixture, not installation suspension,
uninstall, or repository-selection removal. An earlier PR authored by its
sole code owner was not a useful negative control: GitHub still reported it
approved with Stampbot's review. The bot-authored PR kept author ownership
out of the negative control. See the [dated handback evidence][handback].

## Scoped repository addition: September 14, 2026

With `v0.1.0-alpha.51`, a newly created repository's first PR reached a final
missing-approval result in 8 seconds. Stampbot approval then passed in
12 seconds, including its review submission. Both service replicas were
healthy on separate nodes.

The installation-wide authority generation did not change, and no authority
jobs remained after the test. The earlier stuck addition job for the old
repository name also cleared. No queue reset, rename, or webhook redelivery
was used for this test.

The lifecycle collector retained an automatic repository-addition delivery
with HTTP 202. Its bounded listing was incomplete, so it does not establish
an exhaustive delivery history. These are positive observations of one
addition, not proof of every lifecycle transition. See the
[dated addition evidence][addition].

## GitHub's check contract

The schema-3 provider fixture completed its automated observations on
September 14. Expected App sources worked in repository and organization
rulesets, and an App-authored approving review satisfied GitHub's ordinary
numeric review requirement.

An explicit completed failure blocked merging. Moving a previous successful
check back to `in_progress` did not reliably do so in the earlier September 12
run; the App now publishes an explicit blocking failure while reevaluating.

The shared-head result remains unsafe: opening or retargeting another PR to
an already-successful commit can inherit that success before the new event
is invalidated. The fixture recorded `github_contract_fail_closed: false`.
Completing the fixture does not turn that result into a pass. See
[issue #1][contract] and the [threat model][threat-model].

## Work still needed

See [remaining work](../reference/project-status.md#remaining-work) for
current release gates. This page keeps historical results, including tests
that didn't settle a gate and runs that passed on an older release.

When you add results here, record delivery payload contracts separately from
service behavior: an event in GitHub's delivery log doesn't prove the service
processed it.

[priority]: https://github.com/stampbot/extra-codeowners/pull/212
[live-evidence]: https://github.com/stampbot/extra-codeowners/issues/1#issuecomment-5671232698
[contract]: https://github.com/stampbot/extra-codeowners/issues/1
[threat-model]: ../explanation/threat-model.md
[sources]: https://github.com/stampbot/extra-codeowners/issues/18
[performance]: https://github.com/stampbot/extra-codeowners/issues/203
[handback]: https://github.com/stampbot/extra-codeowners/issues/1#issuecomment-5672325273
[addition]: https://github.com/stampbot/extra-codeowners/issues/203#issuecomment-5672497697
[diagnostics]: https://github.com/stampbot/extra-codeowners/pull/253
[diagnostics-deployment]: https://github.com/neverendingsupport/argo-apps/pull/2626
[november-evidence]: https://github.com/stampbot/extra-codeowners/issues/203#issuecomment-6583054451
