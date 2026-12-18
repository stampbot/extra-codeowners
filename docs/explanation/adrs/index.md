# Decision records

These architecture decision records (ADRs) explain choices that a later change
has to respect, and the alternatives each one beat. The pages elsewhere in this
manual describe how the system works now; a record here says why it works that
way.

Each file is named for the date the decision was made. A record isn't edited
once it's Accepted. A changed decision gets a new record that supersedes the
old one.

| Date | Decision | Status |
| --- | --- | --- |
| 2026-07-13 | [Delegate App approvals through a required check](2026-07-13-app-approvals-through-a-required-check.md) | Accepted |
| 2026-07-13 | [Store webhook work before acknowledging it](2026-07-13-store-webhook-work-first.md) | Accepted |
| 2026-07-15 | [Apply schema changes only through an explicit migrator](2026-07-15-explicit-schema-migrations.md) | Accepted |
| 2026-08-17 | [Build the runtime image on Debian slim](2026-08-17-debian-slim-runtime.md) | Accepted |
| 2026-08-17 | [Release every main commit from its CI run](2026-08-17-release-from-main-ci.md) | Accepted; [major-alpha exception](2026-11-23-start-a-new-major-alpha-line.md) |
| 2026-10-11 | [Keep the published result on a scheduled recheck](2026-10-11-keep-results-on-scheduled-rechecks.md) | Accepted |
| 2026-11-02 | [Bound discovery optimizations without weakening evidence](2026-11-02-bounded-discovery-optimizations.md) | Superseded |
| 2026-11-05 | [Link bounded request traces to a reconciliation summary](2026-11-05-linked-reconciliation-traces.md) | Accepted |
| 2026-11-05 | [Reuse authenticated, version-matched Debian sources](2026-11-05-reuse-authenticated-debian-sources.md) | Accepted |
| 2026-11-11 | [Retry due installations without replaying healthy scans](2026-11-11-installation-retry-cadence.md) | Accepted |
| 2026-11-12 | [Keep valid results while reassessing a base update](2026-11-12-keep-valid-results-on-base-refresh.md) | Accepted; a later record revises the success-only limit |
| 2026-11-12 | [Bound read-ahead and resume an active reconciliation sweep](2026-11-12-bound-active-reconciliation-sweeps.md) | Accepted |
| 2026-11-12 | [Scope repository access grants to their repository](2026-11-12-scope-repository-team-grants.md) | Accepted |
| 2026-11-23 | [Start a new major alpha line without publishing stable](2026-11-23-start-a-new-major-alpha-line.md) | Accepted |
| 2026-11-25 | [Require a one-at-a-time merge queue for enforcement](2026-11-25-require-a-serial-merge-queue.md) | Accepted; later records revise the squash and queue-only requirements |
| 2026-11-28 | [Verify candidates without choosing the merge method](2026-11-28-verify-candidates-without-choosing-merge-method.md) | Accepted; revises the squash requirement |
| 2026-11-28 | [Allow a required PR-head check without a merge queue](2026-11-28-allow-required-pr-head-checks.md) | Accepted; revises the queue-only requirement |
| 2026-12-09 | [Keep a failing result while reassessing a base update](2026-12-09-keep-failing-results-on-base-refresh.md) | Accepted; revises the success-only limit |
| 2026-12-12 | [Trust a branch's PR listing only when it fits in one response](2026-12-12-trust-branch-listings-in-one-response.md) | Accepted |
| 2026-12-17 | [Wait for discovery on the PR's target branch](2026-12-17-scope-pr-fences-by-base.md) | Accepted |
| 2026-12-17 | [Skip repeat probes for unchanged, unenrolled PRs](2026-12-17-skip-unchanged-unenrolled-pulls.md) | Accepted |

These first five were written in October 2026 to record decisions already in
effect. Their dates come from the commits and pull requests that made each
decision. Each record states the decision as it stands now, including later
refinements, and its Implementation row names the pull requests that added
them.
