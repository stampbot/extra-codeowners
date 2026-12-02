# Extra CODEOWNERS

Let an App like Stampbot approve a lockfile update while people still review
the rest of your code. Extra CODEOWNERS is a self-hosted GitHub App. It
publishes a check that can replace GitHub's native code-owner review rule
without replacing GitHub's ordinary approval count.

## Set up a repository

Start here if someone already runs Extra CODEOWNERS for your organization.

1. [Configure a repository and get a passing check](how-to/configure.md).
   This shows which file to edit in each repository, including `CODEOWNERS`.
2. [Require the check on regular PRs](how-to/prepare-repository-rules.md), or
   [use it with a one-at-a-time merge queue](how-to/test-merge-queue.md).

To tune what counts as approval, use the [policy recipes](how-to/policy-recipes.md)
or look up a field in the [policy reference](reference/configuration.md).
If a check is missing, failing, or stuck, start with
[Troubleshoot a check](how-to/troubleshoot-check.md).

## Run the App

[Deploy Extra CODEOWNERS with Helm](how-to/deploy.md) from a
[stable release](https://github.com/stampbot/extra-codeowners/releases/latest).
Use the [App registration guide](how-to/register-app.md) if you need to create
your own GitHub App.

- [App runtime settings](reference/runtime-settings.md): environment variables,
  credentials, database, and background workers.
- [Operate and recover](how-to/operate.md): health, stuck work, credential
  rotation, and removing repository access.
- [Upgrade, back up, and restore](how-to/upgrade.md): rollout and database
  migration steps.

## Understand what GitHub enforces

[How this differs from native CODEOWNERS](explanation/native-codeowners.md)
explains who can approve and how commit-scoped checks affect branch rules.
The [threat model](explanation/threat-model.md) covers the trust assumptions
and failure modes.

## Contribute or get help

For development, start with the
[contributor guide](https://github.com/stampbot/extra-codeowners/blob/main/CONTRIBUTING.md)
or [publish a check from a local checkout](tutorials/development-installation.md).
The [maintainer guide](maintainers/index.md) covers releases and validation.

Use the [support policy](https://github.com/stampbot/extra-codeowners/blob/main/SUPPORT.md)
for questions and operational problems. Use the
[private reporting form](https://github.com/stampbot/extra-codeowners/security/advisories/new)
for suspected vulnerabilities.
