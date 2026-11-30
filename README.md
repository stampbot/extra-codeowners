# Extra CODEOWNERS

[![CI](https://github.com/stampbot/extra-codeowners/actions/workflows/ci.yml/badge.svg)](https://github.com/stampbot/extra-codeowners/actions/workflows/ci.yml)
[![Property testing](https://github.com/stampbot/extra-codeowners/actions/workflows/property-tests.yml/badge.svg)](https://github.com/stampbot/extra-codeowners/actions/workflows/property-tests.yml)
[![Coverage report](https://github.com/stampbot/extra-codeowners/actions/workflows/coverage-pages.yml/badge.svg)](https://stampbot.github.io/extra-codeowners/)
[![CodeQL](https://github.com/stampbot/extra-codeowners/actions/workflows/codeql.yml/badge.svg)](https://github.com/stampbot/extra-codeowners/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/stampbot/extra-codeowners/badge)](https://scorecard.dev/viewer/?uri=github.com/stampbot/extra-codeowners)
[![Documentation](https://readthedocs.org/projects/extra-codeowners/badge/?version=latest)](https://extra-codeowners.readthedocs.io/)
[![Python 3.12–3.14](https://img.shields.io/badge/python-3.12%E2%80%933.14-blue.svg)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Extra CODEOWNERS is a self-hosted GitHub App that lets trusted automation
approve routine pull requests without changing who owns the code. Use it in
place of GitHub's native code-owner review rule when you want an App like
[Stampbot](https://github.com/dannysauer/stampbot) to approve a lockfile update
while code owners still review application changes.

## Get started

1. [Deploy the App](docs/how-to/deploy.md) with the
   [latest stable release](https://github.com/stampbot/extra-codeowners/releases/latest).
2. [Enroll an approving App and delegate paths](docs/how-to/configure.md).
3. [Require the Extra CODEOWNERS check](docs/how-to/prepare-repository-rules.md),
   or [configure it for a one-at-a-time merge queue](docs/how-to/test-merge-queue.md).

## Why this exists

GitHub's **Require review from Code Owners** rule accepts people and teams,
not App approvals. Extra CODEOWNERS reads your `CODEOWNERS` file and accepts
an enrolled App's approval where your policy delegates it. A lockfile
delegation doesn't give Stampbot approval rights over the rest of the pull
request. Each set of owners still needs coverage.

Repositories can also opt in to counting the author for paths they already
own. See [how approvals are evaluated](docs/reference/checks.md) for details.

## What stays in GitHub

Extra CODEOWNERS posts a check. It doesn't submit reviews or merge pull
requests. GitHub still enforces your minimum approval count, stale-review
settings, and other requirements.

GitHub attaches checks to commits, so two pull requests that share a head
commit can share a result. Use a fresh head for each pull request, or use a
one-at-a-time merge queue to check a separate candidate for each PR. If someone
dismisses a review, the previous result can remain visible until the App updates
it. The [native CODEOWNERS comparison](docs/explanation/native-codeowners.md)
explains these limits and how GitHub counts reviews.

## How delegation is split

Your existing `CODEOWNERS` file still names the people and teams that own
each path. App delegation uses two policy files. By default, both are named
`.github/extra-codeowners.toml`, but they live in different repositories:

| Policy file | Default repository | Decides |
| --- | --- | --- |
| Organization policy | The organization's `.github` repository | Which Apps may approve and which paths stay human-only |
| Repository policy | The repository the policy applies to | Which paths and owners an enrolled App can cover |

The repository policy can narrow organization policy, but it can't enroll an
App or weaken an organization guardrail.

This repository policy lets an enrolled App approve changes to `uv.lock`
for the platform team when the PR has the `automation-approved` label:

```toml
schema_version = 1
enabled = true

[[delegations]]
app = "example-automation"
paths = ["/uv.lock"]
for_owners = ["@example-org/platform"]
required_labels = ["automation-approved"]
```

The `app` value is an alias from the organization policy's `[apps.<alias>]`
table. Start with the [example policy files](examples/policy/) and use the
[configuration guide](docs/how-to/configure.md) for path matching, labels,
and protected paths.

## Run the project locally

You can inspect the code and run the local suite from a clean checkout with
Bash, Git, and [`mise`](https://mise.jdx.dev/) installed:

```bash
git clone https://github.com/stampbot/extra-codeowners.git
cd extra-codeowners
```

Read `mise.toml` before running `mise trust`; that command records a local
trust decision.

```bash
mise trust
mise install
mise run bootstrap
mise run test
```

To see a Check Run on GitHub from your local checkout, follow the
[first-check tutorial](docs/tutorials/development-installation.md).

## Documentation

These are the shortest routes into the manual:

| I want to… | Read |
| --- | --- |
| See supported integrations and plans | [Project status](docs/reference/project-status.md) |
| Decide whether the trust model fits | [Native CODEOWNERS comparison](docs/explanation/native-codeowners.md) and [threat model](docs/explanation/threat-model.md) |
| Publish your first check | [First-check tutorial](docs/tutorials/development-installation.md) |
| Enroll an App and delegate paths | [Configuration guide](docs/how-to/configure.md) |
| Diagnose a check | [Troubleshooting guide](docs/how-to/troubleshoot-check.md) |
| Review deployment and operations | [Deployment guide](docs/how-to/deploy.md) and [operations guide](docs/how-to/operate.md) |
| Inspect release notice evidence | [Recipient notice bundles](docs/reference/recipient-notices.md) |
| Understand CI and releases | [Architecture](docs/explanation/architecture.md#ci-and-release-path) and [maintainer guide](docs/maintainers/index.md) |
| Understand why it's built this way | [Decision records](docs/explanation/adrs/index.md) |
| See ongoing work and plans | [Remaining work](docs/reference/project-status.md#remaining-work) |
| Contribute | [Contributor guide](CONTRIBUTING.md) |

The full manual is on
[Read the Docs](https://extra-codeowners.readthedocs.io/).

## Project policy

Use the [support policy](SUPPORT.md) for questions and operational incidents.
Report vulnerabilities privately under the [security policy](SECURITY.md).
See the [changelog](CHANGELOG.md) for release history and
[governance](GOVERNANCE.md) for how the project makes decisions.

Extra CODEOWNERS is licensed under the [Apache License 2.0](LICENSE).
