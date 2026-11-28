# Prepare repository rules

Use this procedure to require Extra CODEOWNERS without a merge queue. Rehearse
in a disposable repository before changing a protected branch.

## Before you begin

- Install Extra CODEOWNERS on the test repository.
- Configure both policy scopes and pass every negative test in the
  [configuration guide](configure.md#5-test-the-boundary).
- Obtain permission to administer the applicable ruleset or branch protection.
- Let the App publish `Extra CODEOWNERS / approval` at least once so GitHub can
  offer the App as the check's expected source.

For production, use a supported release. Use a fresh head commit for each PR
and don't reuse a passing head when retargeting. Read the
[no-queue security assumptions](../explanation/threat-model.md#required-checks-without-a-merge-queue)
before replacing native review. If your repository can't meet those
assumptions, use the [one-at-a-time queue](test-merge-queue.md) or keep native
review. Keep native review on production repositories while testing a
prerelease.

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
3. Keep stale-review dismissal and latest-push approval rules.
4. Require `Extra CODEOWNERS / approval`, selecting the Extra CODEOWNERS App as
   its expected source.
5. Verify that GitHub applies the App requirement to the target branch. Only
   then disable **Require review from Code Owners** on that branch.
6. Verify that every unrelated check, bypass restriction, and merge rule
   still applies.

GitHub's public documentation does not promise that a third-party App review
counts toward the ordinary numeric approval rule. Verify that behavior in this
disposable repository. Extra CODEOWNERS neither requires nor recommends
removing the numeric count.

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

Run each case before expanding the experiment:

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
