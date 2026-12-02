# Troubleshoot a check

Open the PR's **Checks** and select **Details** next to
**Extra CODEOWNERS / approval**. If your repository uses a merge queue, use
[the merge queue guide](test-merge-queue.md) for the separate candidate check.

| What you see | Start here |
| --- | --- |
| No Extra CODEOWNERS check | [Check that the repo is enabled](#if-the-check-is-missing). |
| A failure with files or owners listed | [Match the message to the fix](#if-the-check-failed). |
| Pending or re-evaluating for longer than usual | [Send the operator the PR and check details](#if-the-check-stays-pending). |
| A pass but GitHub still won't merge | Check GitHub's ordinary approval count and other required rules. A successful check isn't a review. |

## If the check is missing

1. Open `.github/extra-codeowners.toml` on the PR's **target branch**.
   It needs `schema_version = 1` and `enabled = true`. A file on the PR
   branch doesn't turn on the check.
2. Confirm that the checker App can access both the target repository and the
   organization policy repository (`<org>/.github` by default). The App
   doesn't publish checks on the organization policy repository itself.
3. Check the name against the repository's required rule. The operator can
   [change the check name](../reference/runtime-settings.md#policy-and-security-settings).
   Check that the rule expects the Extra CODEOWNERS App, not an unrelated
   publisher using the same name.

If these are correct, give the operator the details listed below.

## If the check failed

| Message or situation | What to do |
| --- | --- |
| An owner hasn't approved, or the approval is for an older commit | Ask an eligible owner or delegated App to approve the current commit. A comment isn't a review. |
| An App approval doesn't qualify | Compare the path, listed owner, and labels with the same `[[delegations]]` entry. Check that the organization enrolled the App that actually submitted the review. |
| A path is non-delegable | Ask an eligible human code owner to approve. |
| Policy is disabled or missing | Restore the enabled policy on the target branch, or [follow the rollback procedure](#disable-the-check-without-leaving-a-gap). |
| `organization_policy_repository_unavailable` | Restore the checker App's access to the organization policy repository, then select **Re-evaluate**. The repository can be accessible without having a policy file. |
| Invalid policy or CODEOWNERS | [Validate the TOML files](policy-recipes.md#validate-two-policy-files) and check [GitHub's CODEOWNERS error report](../explanation/native-codeowners.md#keep-codeowners-valid). |
| Shared head commit | Give each PR its own head commit so a result can't be shared. |
| Too many changed files | Split the PR. Extra CODEOWNERS won't approve a partial list of changed paths. |

After correcting the problem, confirm the passing check came from the
expected App and applies to the current commit. If you changed delegation
policy, try a PR outside the delegation as well.

## If the check stays pending

The check may show pending or a temporary failure titled re-evaluating while
the App checks current evidence. Both block merging. If it stays there longer
than usual, tell the operator:

- the PR link and its head commit SHA
- the check name and summary, with private details removed
- when the last push, review, or label change happened
- the GitHub webhook delivery ID, if you can see it.

Don't include credentials or raw webhook payloads. Operators can use
[Investigate a missing or stale check](operate.md#investigate-a-missing-or-stale-check).

## Disable the check without leaving a gap

[Restore and verify native code-owner review first](prepare-repository-rules.md#roll-back-without-leaving-a-gap).
Then remove the required check and disable or remove repository policy. If you
remove App access first, the App may be unable to update an earlier pass.
