# Policy reference

This page documents the two TOML files that control App approvals. For a
worked example, see [Configure a repository](../how-to/configure.md). For
environment variables and service settings, see [App runtime settings](runtime-settings.md).

## Policy locations

Both files default to `.github/extra-codeowners.toml`. A deployment can set
[`EXTRA_CODEOWNERS_POLICY_PATH`](runtime-settings.md#policy-and-security-settings)
to change the path for both scopes; individual repositories cannot override it.

| File | Repository | Revision used |
| --- | --- | --- |
| Organization policy | The organization’s `.github` repository by default | Default branch |
| Repository policy | The repository the PR targets | Current target-branch commit |
| `CODEOWNERS` | The repository the PR targets | Current target-branch commit |

The checker must have access to the organization policy repository even if
that repository has no policy file. An accessible repository with no file
means empty organization policy; a missing or inaccessible repository reports
`organization_policy_repository_unavailable`. Extra CODEOWNERS doesn't check
PRs in the organization policy repository. Use native code-owner review there.

## Organization policy

Organization policy enrolls the Apps that can submit eligible reviews. The
Extra CODEOWNERS App publishes the check; its runtime App ID is not the ID of
the approving App.

### Organization fields

| Field | Required | Value |
| --- | --- | --- |
| `schema_version` | Yes | Integer `1`. |
| `apps` | No | Up to 50 named App entries. An alias uses letters, digits, internal hyphens or underscores. Aliases are normalized to lowercase. Default: empty. |
| `apps.<alias>.slug` | Per App | GitHub App slug. Letters, digits, and internal hyphens; normalized to lowercase. |
| `apps.<alias>.app_id` | Per App | Positive integer App ID, not an installation ID. |
| `apps.<alias>.bot_user_id` | Per App | Positive integer GitHub user ID of the App's bot account. |
| `guardrails.non_delegable_paths` | No | Up to 100 path patterns. An App cannot satisfy ownership for those paths. Default: empty. |
| `guardrails.allowed_base_branches` | No | 1–100 exact, case-sensitive target branch names. Omit to leave targets unrestricted. An empty list is invalid. |

Slugs, App IDs, and bot user IDs must each be unique across the enrollment.
The numeric IDs identify the App and its review account. The slug is also
checked but is not enough to identify a review. If you change an alias,
update repository delegations that reference it.

### Limit the branches eligible for a passing check

Use this organization policy when every enrolled repository should accept
the same set of trusted targets. For example, to allow only two branches
in every enrolled repository, add the following to the organization file.

```toml
[guardrails]
allowed_base_branches = ["main", "release/1"]
```

Use short names such as `main`. Patterns and full refs such as
`refs/heads/main` are invalid. The setting covers both direct and queued
evaluations, including stacked PRs. A repository policy cannot override it.
Protect creation and updates of every listed branch across all affected
repositories. Use branches with equivalent review requirements. Two listed
targets can still share a commit check, so follow the
[direct-merge limits](../explanation/threat-model.md#required-checks-without-a-merge-queue).

Upgrade all workers before adding this field. Older workers reject unknown
fields. Confirm that each repository's intended targets are listed before
enabling the restriction. Request a fresh evaluation of open PRs and check
their results before relying on the change.

## Repository policy

Only repository policy opts in a repository. Add `schema_version = 1` and
`enabled = true` to count human code-owner reviews. Add a delegation to also
count an enrolled App's review for selected paths.

### Repository fields

| Top-level field | Required | Value |
| --- | --- | --- |
| `schema_version` | Yes | Integer `1`. |
| `enabled` | Yes | Boolean. `true` enables evaluation. `false` produces a blocking check. |
| `allow_author_as_codeowner` | No | Boolean, default `false`. An eligible code owner who opened the PR can satisfy the owner set, including on non-delegable paths. Does not submit a GitHub review. |
| `allow_delegation_for_policy_file` | No | Boolean, default `false`. Lets an explicit delegation cover the repository policy file. Organization guardrails still apply. |
| `delegations` | No | Up to 100 `[[delegations]]` entries. Default: none. |

Place top-level fields before the first `[[delegations]]` table. The
[policy recipes](../how-to/policy-recipes.md) show where to put optional fields
and explain what changes when you enable them.

| Delegation field | Required | Value |
| --- | --- | --- |
| `app` | Yes | An alias from the organization's `apps` table. |
| `paths` | Yes | 1–100 changed-path patterns. Maximum 1,000 patterns across the repository policy. |
| `for_owners` | Yes | 1–100 unique `@user` or `@org/team` owners, matched case-insensitively. At least one must appear in the effective owner set. Use `["*"]` alone to match any owner set. |
| `required_labels` | No | Up to 50 labels, all of which must be present. Default: empty. |
| `forbidden_labels` | No | Up to 50 labels, none of which may be present. Default: empty. |

Labels are matched case-insensitively. A label cannot be both required and
forbidden in the same entry. Each delegation is an alternative: put all
conditions that should apply together in one entry. Adding a narrower entry
does not restrict a broader one.

## Path pattern rules

Patterns match case-sensitive repository-relative paths. A leading slash
anchors the match at the root. An internal slash also anchors the directory
portion at the root.

| Pattern | Matches |
| --- | --- |
| `/uv.lock` | Only the root lockfile. |
| `*.lock` | Files with the extension at any depth. |
| `docs/*` | Direct children of the root `docs` directory. |
| `docs/**` or `/docs/` | Files below the root `docs` directory, at any depth. |
| `apps/` | Files below a directory named `apps` at any depth. |
| `release-?.toml` | A name with one character in place of `?`. |

A standalone `**` path component can cross directories; stars inside a name
can't. Don't use `***`, negation with `!`, or character ranges with `[]`.
Both names of a rename are checked. If a delegation doesn't cover both owned
names, the other name still needs its own approval evidence.

Save `CODEOWNERS` with LF or CRLF line endings. Separate fields with spaces
or tabs. Other whitespace and control characters, even in comments, block
evaluation because they can make rule boundaries ambiguous.

An ownerless last matching rule in `CODEOWNERS` clears ownership for the
matching path. Other merge rules still apply. Use `@user` or `@org/team`:
Extra CODEOWNERS can't resolve email owners to verified review actors.

## Built-in non-delegable paths

By default, Apps can't replace code-owner approval for:

- `/CODEOWNERS`, `/.github/CODEOWNERS`, and `/docs/CODEOWNERS`
- the configured repository policy file
- `/stampbot.toml`
- `/.github/workflows/**` and `/.github/actions/**`.

These restrictions don't assign owners. Put the relevant paths under human
ownership in `CODEOWNERS`. Repositories can opt in to delegation for their own
policy file but cannot remove other built-in restrictions. Organization
guardrails always apply. The
[security settings](runtime-settings.md#policy-and-security-settings) describe
the deployment-wide override and its scope.

## Loading and failure behavior

Each policy must be a regular UTF-8 TOML file, at most 1,000,000 bytes.
`CODEOWNERS` must also be a regular file and has a separate 3 MiB limit.
A symlink or submodule in a file's path blocks evaluation.

- Missing repository policy: the App does not publish a check on a head that
  has no managed check. If it already manages a check on that head, it updates
  it to failure on reevaluation.
- Disabled, malformed, or unknown policy: the App publishes a diagnostic
  failure. An unknown App alias in a delegation also makes policy invalid.
- App identity mismatch: that App's approval doesn't count. Other eligible
  evidence can still satisfy the owner set.

To stop requiring the check, follow
[the branch-rule rollback](../how-to/prepare-repository-rules.md#roll-back-without-leaving-a-gap)
before you disable the policy or remove the App's access.

## Runtime settings

For process configuration, see [App runtime settings](runtime-settings.md):

- [Service and database settings](runtime-settings.md#service-settings){#service-settings}
- [GitHub settings](runtime-settings.md#github-settings){#github-settings}
- [Tracing](runtime-settings.md#tracing-settings){#tracing-settings}
- [Queue and reconciliation](runtime-settings.md#queue-and-reconciliation-settings){#queue-and-reconciliation-settings}
- [Policy and security settings](runtime-settings.md#policy-and-security-settings){#policy-and-security-settings}
- [App setup settings](runtime-settings.md#app-setup-settings){#app-setup-settings}
