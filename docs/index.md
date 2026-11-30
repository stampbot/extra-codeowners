# Extra CODEOWNERS

Extra CODEOWNERS lets a repository accept either a human CODEOWNER approval or
an approval from a trusted GitHub App for selected pull-request paths. It is
built for teams whose automation, such as
[Stampbot](https://github.com/dannysauer/stampbot), already has its own policy
for approving routine work.

## Get started

1. [Deploy the self-hosted App](how-to/deploy.md) with the
   [latest stable release](https://github.com/stampbot/extra-codeowners/releases/latest).
2. [Enroll an approving App and delegate paths](how-to/configure.md).
3. [Require the check directly](how-to/prepare-repository-rules.md), or
   [configure a one-at-a-time merge queue](how-to/test-merge-queue.md) to check
   a separate candidate for each pull request.

If you want to run the App from source, the
[first-check tutorial](tutorials/development-installation.md) shows how to
register it and publish a check from a local checkout. Use the
[App Manifest guide](how-to/register-app.md) if you prefer to register the App
using a manifest.

## What the check covers

Keep people and teams in GitHub's `CODEOWNERS` file. For each set of owners
affected by a pull request, `Extra CODEOWNERS / approval` accepts:

- an appropriate human CODEOWNER approves the current head
- an enrolled App approves the current head and its delegation matches the
  changed paths and owners
- if enabled, the pull-request author is an eligible code owner for that set.

Every owner set must pass. A pull request may use human evidence for one set
and App evidence for another. Paths with no effective `CODEOWNERS` match create
no code-owner requirement.

This check replaces GitHub's **Require review from Code Owners** rule. Your
minimum approval count, stale-review setting, and other required checks stay
in GitHub. The [native CODEOWNERS comparison](explanation/native-codeowners.md)
explains which results belong to a commit and which rules still apply to the
pull request.

## Configure policy

In addition to `CODEOWNERS`, configure App delegation with two policy files:

- organization policy enrolls Apps by immutable identity and sets guardrails
- repository policy opts in and grants narrower path-and-owner delegations

A repository can narrow organization policy, but it can't enroll a new App or
weaken an organization guardrail. Start with the
[configuration guide](how-to/configure.md), then use the
[configuration reference](reference/configuration.md) for field types,
defaults, limits, and validation errors.

## Diagnose and operate

If a Check Run is missing, pending, or failed, start with
[Troubleshoot a check](how-to/troubleshoot-check.md). It follows the text
shown in GitHub and says when an operator needs to step in.

The repository also contains deployment and operations guides:

- [deploy the GitHub App](how-to/deploy.md)
- [upgrade, back up, and restore](how-to/upgrade.md)
- [operate and recover](how-to/operate.md)
- [review the architecture](explanation/architecture.md).

## Look up exact behavior

Reference pages describe the current contract:

- [project status](reference/project-status.md)
- [checks and evaluation](reference/checks.md)
- [configuration](reference/configuration.md)
- [command line](reference/cli.md)
- [GitHub permissions and webhook events](reference/github-permissions.md)
- [HTTP API](reference/http-api.md).

Maintainers and contributors should start at the
[maintainer index](maintainers/index.md). It collects release evidence,
supply-chain controls, dependency review, and live-contract procedures. The
[contributor guide](https://github.com/stampbot/extra-codeowners/blob/main/CONTRIBUTING.md)
covers local development and pull-request requirements.

## Get help

Use the repository's
[support policy](https://github.com/stampbot/extra-codeowners/blob/main/SUPPORT.md)
for questions and operational incidents. Report vulnerabilities through the
[private security policy](https://github.com/stampbot/extra-codeowners/security/policy),
not through a public issue.
