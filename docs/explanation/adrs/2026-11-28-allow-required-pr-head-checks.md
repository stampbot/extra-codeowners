# ADR: Allow a required PR-head check without a merge queue

| Field | Value |
| --- | --- |
| Date | 2026-11-28 |
| Status | Accepted |
| Owner | Maintainers |
| Scope | Replacing native code-owner review on GitHub.com with a supported release |
| Revises | The queue-only support rule in the [serial queue decision](2026-11-25-require-a-serial-merge-queue.md). Its queue requirements are unchanged. |

## Decision

A repository can require `Extra CODEOWNERS / approval` directly, without a
merge queue. The repository must use a fresh head for each pull request and
must not carry a passing head over to another target. The administrator
accepts that GitHub doesn't enforce either practice and that a check can
remain green after the underlying approval changes.

Keep the ordinary approval count and other branch protections. Require the
check from the installed Extra CODEOWNERS App, not from any source that can
publish the same name.

## Why

A one-at-a-time queue gives GitHub a separate candidate to check for each
pull request. That is still the option when sharing a PR-head result isn't
acceptable. But teams that don't reuse PR heads can keep their direct-merge
workflow if they accept the difference. Requiring this check does not make
it equivalent to native CODEOWNER review.

The [threat model](../threat-model.md#required-checks-without-a-merge-queue)
explains the constraint and when to keep native review.
