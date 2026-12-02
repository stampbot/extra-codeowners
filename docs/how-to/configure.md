# Configure a repository

Use Extra CODEOWNERS to let an approving App such as Stampbot cover one path
without giving it ownership of the rest of the repository. This example lets
an App approve changes to the root `uv.lock` for the platform team.

## Before you begin

- [Deploy Extra CODEOWNERS](deploy.md), or ask your operator to install it.
  If the installation is limited to selected repositories, include both the
  target repository and the organization's `.github` repository.
- Make sure the App that **submits the review** can approve PRs in the target
  repository. That is Stampbot in this example. Extra CODEOWNERS only posts the
  check.
- Have permission to update policy in both repositories.

The three files do different jobs:

| File | Where it goes | What it does |
| --- | --- | --- |
| `CODEOWNERS` | Your target repository | Names the people and teams that own paths. Keep App logins out of this file. |
| `.github/extra-codeowners.toml` | Your organization's `.github` repository | Enrolls Apps that repositories may delegate to. |
| `.github/extra-codeowners.toml` | Your target repository | Turns on the check and limits what an enrolled App may cover. |

If your operator changed the default repository or filename, use the
[configured locations](../reference/configuration.md#policy-locations).
For this example, `CODEOWNERS` lists `@example-org/platform` as an owner of
`uv.lock`. Use the owner of that file in your own repository.

## 1. Enroll the approving App

Find the approving App's numeric **App ID** and slug in its GitHub App settings.
For the bot's numeric **user ID**, run this in Bash with the GitHub CLI
authenticated. Replace `example-automation` with the App's slug:

```bash
APP_SLUG=example-automation
gh api "users/${APP_SLUG}%5Bbot%5D" --jq .id
```

The command prints the bot user ID, a number. It is not the App ID or an
installation ID.

On the default branch of the organization's `.github` repository, add or update
`.github/extra-codeowners.toml`. Replace the example slug and IDs with the ones
you recorded:

```toml
schema_version = 1

[apps.example-automation]
slug = "example-automation"
app_id = 123456
bot_user_id = 234567
```

`example-automation` in the table name is an alias. Use the same alias in the
target repository. Keep native code-owner review on the organization policy
repository; Extra CODEOWNERS doesn't publish checks there.

## 2. Enable the check and delegate the lockfile

In the target repository, merge this `.github/extra-codeowners.toml` to the
branch that PRs target. Replace the team and App alias as needed:

```toml
schema_version = 1
enabled = true

[[delegations]]
app = "example-automation"
paths = ["/uv.lock"]
for_owners = ["@example-org/platform"]
```

The leading slash limits the rule to the root lockfile. The App can cover that
path only if the effective `CODEOWNERS` rule includes the named owner.
Extra CODEOWNERS reads `CODEOWNERS` and repository policy from the target
branch, so a PR can't grant itself approval by editing its own policy.

If you only want human code-owner reviews to count, use the same two top-level
settings without a `delegations` table. You don't need to enroll an approving
App, but the checker still needs access to the organization policy repository.

## 3. Verify the result {#5-test-the-boundary}

Open a PR that changes only the owned `uv.lock`. Have the enrolled App submit
an approving review on the current commit. **Extra CODEOWNERS / approval**
should pass and identify the delegation in its details.

Try a second PR that changes an owned file outside the delegation. Use an
author who can't satisfy ownership on their own. An App review alone should
leave the check failing for that path; an eligible human code owner can
approve it. GitHub's ordinary approval count remains separate.

If GitHub doesn't show the check or the result isn't what you expect, see
[Troubleshoot a check](troubleshoot-check.md). In particular,
`organization_policy_repository_unavailable` means the checker needs access
to the configured organization policy repository before it can evaluate the PR.

When you're ready, [require the check for PRs](prepare-repository-rules.md)
or [configure it for a merge queue](test-merge-queue.md). To add labels,
author approval, or other options, see [Policy recipes](policy-recipes.md).
