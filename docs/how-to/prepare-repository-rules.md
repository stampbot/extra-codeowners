# Prepare repository rules

Require the Extra CODEOWNERS check to replace GitHub's native code-owner
review without a merge queue.

## Before you begin

- [Configure the repository](configure.md) and get a passing check.
- Obtain permission to administer the applicable ruleset or branch protection.
- Let the App publish `Extra CODEOWNERS / approval` at least once so GitHub can
  offer the App as the check's expected source.

Use direct merges only if you trust everyone who can create target branches
to approve changes. A passing check reflects the ownership rules of the
target at evaluation time. Use a fresh head commit for each PR and after
changing targets. Otherwise, keep native code-owner review or use a
[one-at-a-time queue](test-merge-queue.md) for a separate candidate check. The
[direct-merge limits](../explanation/threat-model.md#required-checks-without-a-merge-queue)
explain how shared heads and check update timing affect this setup, and when
to use native review instead.

## 1. Record the current protection

Export the ruleset or otherwise capture the complete rule for the target
branch. At minimum, record:

- required approval count
- stale-review dismissal
- approval of the most recent push
- native code-owner review
- every required check and its expected source
- bypass actors
- merge-queue, signed-commit, and branch-update requirements.

Keep the record with the test plan. It is your rollback baseline.

## 2. Replace only native code-owner review

In the applicable ruleset or branch-protection rule:

1. Keep **Require a pull request before merging** enabled.
2. Keep the desired **Required approvals** count, including `1` or more.
3. Enable **Dismiss stale pull request approvals when new commits are pushed**
   and keep any latest-push approval rule. A review identifies a head commit.
   It doesn't tell the App which target the reviewer saw. After a target
   change, require a fresh head and new reviews even with dismissal enabled.
4. Require `Extra CODEOWNERS / approval`, selecting the Extra CODEOWNERS App as
   its expected source.
5. Verify that GitHub applies the App requirement to the target branch. Only
   then disable **Require review from Code Owners** on that branch.
6. Verify that every unrelated check, bypass restriction, and merge rule
   still applies.

GitHub still enforces the approval count separately. If you expect an App's
review to satisfy the count, check that GitHub counts it on your test PR.

Organization-level rulesets require Commit statuses (`statuses`) write on the
App registration before GitHub offers the App in the expected-source selector.
Runtime installation tokens omit that permission and cannot write commit
statuses.

The resulting merge policy is:

```text
ordinary approval count is satisfied
AND Extra CODEOWNERS / approval succeeds from the expected App
AND every other required rule succeeds
```

## 3. Exercise the complete rule

Use a test repository to confirm how the branch rules apply to your policy.
For cases that should fail without a review, use an author who cannot already
satisfy the check:

| Pull request | Expected Extra CODEOWNERS result |
| --- | --- |
| Delegated path, current-head App approval, label restrictions met | Success; ordinary approval count and other checks still apply. |
| Delegated path with no approval | Blocking. |
| Delegated path with an App approval on an older head | Blocking. |
| Undelegated owned path with only an App approval | Blocking until an eligible human approves. |
| Mixed delegated and undelegated owned paths | Blocking until every effective owner set is satisfied. |
| A second open pull request already uses the same head | The App refuses to publish a new success if it sees the other PR. GitHub may still count an earlier success. |
| Owned non-delegable path, including ownership policy, approving-App controls, workflows, local actions, or organization guardrails | Blocking until an eligible human approves. |
| GitHub reports the 3,000-file API maximum | Diagnostic failure because the service cannot prove that the file list is complete. |
| GitHub or database evidence is unavailable | Blocking while durable work retries. |

Confirm that the required rule names the Extra CODEOWNERS App as its expected
source. A workflow or another App can publish the same check name; a name-only
rule would accept the wrong publisher.

To see the shared-head limit, use disposable PRs only. After an ordinary
success, open or retarget another test PR to the same head. Observe the result
before and after webhook handling. Don't treat an inherited success as an
approval of the second PR.

The [live GitHub contract fixture](run-live-github-contract.md) makes the Check
Run transition, source selection, shared-head, retargeting, App-review, and
webhook-payload field checks repeatable. It does not simulate delayed or missed
delivery to the deployed service, so keep those failure tests in the operator
plan too.

## Roll back without leaving a gap

Use this order if evaluation is unavailable, wrong, or being retired:

1. Restore GitHub's native **Require review from Code Owners** rule.
2. Wait until GitHub shows that protection as active. Use a test PR whose
   author doesn't own the changed path. Confirm GitHub reports a missing
   code-owner review even though the App check and ordinary approval count
   are already satisfied.
3. Remove the `Extra CODEOWNERS / approval` requirement.
4. Disable or remove repository policy.
5. Only then remove the repository from the App installation or suspend the
   App.

Restoring human enforcement first prevents a period in which neither system
protects code-owner obligations. It also gives Extra CODEOWNERS a chance to
revoke its own managed result while it still has repository access.
The [suspension test](../maintainers/evidence/2026-11-19-installation-suspend-resume.md)
observed that an old passing check remained visible after GitHub blocked App
access. For an installation-wide change, follow the
[operator handback steps](operate.md#suspend-or-uninstall-an-installation).
