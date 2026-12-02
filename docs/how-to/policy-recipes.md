# Adjust approval policy

Use these recipes after you've [configured your first repository](configure.md).
The [policy reference](../reference/configuration.md) lists the available fields
and which file accepts each one.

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
