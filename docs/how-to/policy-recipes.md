# Adjust approval policy

Use these recipes after you've [configured your first repository](configure.md).
The [policy reference](../reference/configuration.md) lists the available fields
and which file accepts each one.

## Approve routine dependency updates with Stampbot

Let Renovate open a lockfile PR, Stampbot approve it, and Extra CODEOWNERS
count that approval for the lockfile's owners. Each App has a different job.

Start with Renovate enabled for a Python project with a root `uv.lock`.
This recipe assumes [Stampbot is set up for your organization](https://github.com/dannysauer/stampbot/blob/main/INSTALLATION.md)
and can review PRs in the target repository. In Extra CODEOWNERS,
[enroll Stampbot](configure.md#1-enroll-the-approving-app) under the alias
`stampbot`. Leave the human team in `CODEOWNERS`; don't add either bot there.
The example uses `@example-org/platform` as the owner of `uv.lock`. Substitute
your own team and enrollment alias.

### Label the lockfile PRs

Create a `stampbot-deps` label in the repository. Merge these settings into
`renovate.json` on the default branch to label lockfile maintenance PRs from
Renovate's `pep621` manager:

```json
{
  "pep621": {
    "lockFileMaintenance": {
      "enabled": true,
      "addLabels": ["stampbot-deps"]
    }
  }
}
```

### Have Stampbot review the labeled PRs

In the effective `stampbot.toml`, configure label approval for the updater:

```toml
auto_approve_on_label = true
approval_labels = ["stampbot-deps"]
allowed_authors = ["renovate[bot]"]
reapprove = false
```

If your organization policy already has this rule, use it as-is. To apply the
rule in just this repository, put it in the root `stampbot.toml` on the default
branch. A repository policy replaces the organization file rather than merging
with it, so carry over any other settings you still need. Use the login that
actually opened the PR if you self-host Renovate under a different identity.
With `reapprove = false`, a push doesn't trigger a new approval on its own.
See the [Stampbot policy reference](https://github.com/dannysauer/stampbot/blob/main/docs/repository-policy.md)
for reapproval and the separate rules for comment commands.

### Count the review for the lockfile

In the repository's `.github/extra-codeowners.toml`, add this delegation to
the enabled policy. If an existing Stampbot delegation already covers
`uv.lock` for that team, narrow that entry instead of adding a second one:

```toml
[[delegations]]
app = "stampbot"
paths = ["/uv.lock"]
for_owners = ["@example-org/platform"]
required_labels = ["stampbot-deps"]
```

After the policy changes land, check a Renovate PR that only changes `uv.lock`.
It should have the label, a Stampbot approval on the current commit, and a
passing **Extra CODEOWNERS / approval** check. A PR that also changes an
owned file outside the delegation still needs a code owner for that file,
even if Stampbot submitted a review.

### Leave auto-merge off until the checks work

Approval and merging are separate. Once the checks behave as expected, some
teams also [configure Renovate to auto-merge](https://docs.renovatebot.com/key-concepts/automerge/)
selected minor and patch updates. That's a separate step; keep your required
checks in place.

### Use Dependabot instead

Set [`labels`](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#labels)
on the relevant update entry in `.github/dependabot.yml` to include
`stampbot-deps`, and use `dependabot[bot]` in Stampbot's `allowed_authors`.
The Extra CODEOWNERS delegation stays the same: Stampbot still submits the
review. If Dependabot also changes an owned manifest, that file still needs a
code owner unless you explicitly delegate it too.

## Gate an App approval on labels

Add these fields to the `[[delegations]]` entry they should restrict:

```toml
required_labels = ["automation-approved"]
forbidden_labels = ["needs-security-review"]
```

That entry applies only when all required labels are present and none of the
forbidden labels are present. A label doesn't count as a review, and it doesn't
limit what a compromised App can do: an App that can approve may also be able
to edit labels. Use paths and owners to limit approval authority.

Each delegation can qualify on its own. If two entries cover the same App,
path, and owner, a label on one entry doesn't restrict the other.

## Let code owners cover their own PRs

Set the following **at the top level** of the repository policy, before any
`[[delegations]]` tables. This option is off by default:

```toml
allow_author_as_codeowner = true
```

An eligible user who opens a PR can satisfy the check for paths they own,
including paths that don't accept App approvals. The same current access and
team membership requirements apply as for a human reviewer. This setting does
not submit a review or satisfy GitHub's ordinary review count. Leave it off
when a different person must review the change.

## Let an App update repository policy

By default, an App can't stand in for a code owner on the repository policy
file. This option lets a selected App approve later policy changes, including
changes that grant it more authority. Have a human code owner review the PR
that enables it: the PR can't use its own proposed policy.

Here is a complete repository policy for this case. Merge it to the target
branch. In an existing policy, put `allow_delegation_for_policy_file` before any
`[[delegations]]` tables and append the delegation as a separate entry:

```toml
schema_version = 1
enabled = true
allow_delegation_for_policy_file = true

[[delegations]]
app = "example-automation"
paths = ["/.github/extra-codeowners.toml"]
for_owners = ["@example-org/platform"]
```

Use your enrolled App alias, the configured policy path, and the owner of
that file. A later PR still needs the App's review on its current head. The
organization can veto this delegation by adding the path to
`guardrails.non_delegable_paths`.

## Keep important files under human ownership

Give the paths an owner in `CODEOWNERS`. Then add their patterns to
`guardrails.non_delegable_paths` in the organization policy. A pattern like
`/infrastructure/production/**` applies in any opted-in repository where it
matches. A guardrail prevents App substitution; it doesn't assign ownership.

Extra CODEOWNERS [protects several paths by default](../reference/configuration.md#built-in-non-delegable-paths).
Add the files that decide what your approving Apps can do, including rules,
prompts, and any scripts or generated inputs that can change an approval
decision. Protect the code called by privileged workflows as well as the
workflows themselves.

## Validate two policy files

If you've installed the `extra-codeowners` CLI, run this from the directory
containing copies of the two policy files. Substitute your own filenames:

```bash
extra-codeowners validate-policy --organization organization.toml --repository repository.toml
```

Success prints `Policy files are valid.` This checks the TOML and confirms
that repository delegations refer to enrolled aliases. A live PR check still
verifies the actual App identity, `CODEOWNERS`, and review.
