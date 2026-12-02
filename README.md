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
approve selected changes without taking human code owners out of the loop.
Let [Stampbot](https://github.com/dannysauer/stampbot) approve a lockfile
update, for example, while the owners still review application code.

## Get started

- **Already have the App?** [Configure your repository](docs/how-to/configure.md).
  The guide takes you from enrolling an approving App to a passing check.
- **Need to run the App?** Follow the [deployment guide](docs/how-to/deploy.md)
  with the [latest stable release](https://github.com/stampbot/extra-codeowners/releases/latest).
- **Ready to enforce it?** [Require the check](docs/how-to/prepare-repository-rules.md)
  in place of GitHub's native code-owner review requirement.

## How it works

Your `CODEOWNERS` file still says who owns each path. An organization policy
lists which Apps may approve; a repository policy says which paths and owners
those Apps may cover. An App delegated only a lockfile can't approve changes
to the rest of a pull request.

Extra CODEOWNERS posts a check; it doesn't submit reviews or merge PRs.
GitHub still enforces the minimum approval count and your other merge rules.
GitHub attaches checks to commits, so use a distinct head commit for each PR.
A dismissed review can also leave the previous check result visible until
the App reevaluates it. See [how this differs from native CODEOWNERS](docs/explanation/native-codeowners.md).

## Learn more

- [Policy recipes](docs/how-to/policy-recipes.md): gate App approvals on labels
  or count a PR author for paths they already own.
- [Policy field reference](docs/reference/configuration.md) and
  [App runtime settings](docs/reference/runtime-settings.md).
- [Troubleshoot a check](docs/how-to/troubleshoot-check.md) or
  [set up a one-at-a-time merge queue](docs/how-to/test-merge-queue.md).
- [Read the full manual](https://extra-codeowners.readthedocs.io/) or
  [contribute](CONTRIBUTING.md).

For help, see [Support](SUPPORT.md). Report vulnerabilities privately under
the [security policy](SECURITY.md). See the [changelog](CHANGELOG.md) for
release history and [governance](GOVERNANCE.md) for project decisions.

Extra CODEOWNERS is licensed under the [Apache License 2.0](LICENSE).
