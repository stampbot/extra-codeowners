# Validation evidence

These dated receipts record what a particular run established. They are not
the current architecture, a rollout plan or proof that every release gate
passed. The [project status](../../reference/project-status.md) describes
support and remaining work; [live validation](../live-validation.md) retains
the older results and links newer receipts.

## Receipts

- [November 2, 2026: reconciliation and alpha.67](2026-11-02-reconciliation-and-alpha67.md)
- [November 5, 2026: trace-size investigation](2026-11-05-trace-size-investigation.md)
- [November 5, 2026: Debian source outage and reuse](2026-11-05-debian-source-reuse.md)
- [November 5, 2026: alpha.69 release and approval validation](2026-11-05-alpha69-release-and-approval.md)
- [November 5, 2026: alpha.69 successful reconciliation](2026-11-05-alpha69-successful-reconciliation.md)
- [November 6, 2026: discovery validator expiry](2026-11-06-discovery-retention.md)
- [November 6, 2026: reconciliation and alpha.73 rollout](2026-11-06-reconciliation-and-alpha73.md)
- [November 6, 2026: missed policy webhook recovery](2026-11-06-missed-policy-webhook.md)
- [November 10, 2026: quiet reconciliation and new enrollment](2026-11-10-quiet-reconciliation-and-new-enrollment.md)
- [November 10, 2026: policy withdrawal and component audit](2026-11-10-policy-withdrawal-and-component-audit.md)
- [November 10, 2026: reconciliation operation costs](2026-11-10-reconciliation-operation-costs.md)
- [November 10, 2026: alpha.79 rollout and budget boundaries](2026-11-10-alpha79-rollout-and-budget-boundaries.md)
- [November 11, 2026: alpha.82 cadence and scan cost](2026-11-11-alpha82-cadence-and-scan-cost.md)
- [November 11, 2026: native catalogs and VEX](2026-11-11-native-catalog-and-vex.md)
- [November 12, 2026: base-refresh stability](2026-11-12-base-refresh-stability.md)
- [November 12–13, 2026: checkpoint continuation and alpha.92](2026-11-12-checkpoint-continuation-and-alpha92.md)
- [November 19, 2026: installation suspension and recovery](2026-11-19-installation-suspend-resume.md)
- [November 20, 2026: installation uninstall](2026-11-20-installation-uninstall.md)
- [November 20, 2026: selected-repository reinstall](2026-11-20-installation-reinstall.md)
- [November 20, 2026: removing and restoring one repository](2026-11-20-selected-repository-access.md)
- [November 20, 2026: repository access loss and merge-queue checks](2026-11-20-repository-lifecycle-and-queue.md)
- [November 21, 2026: merge-group delivery and candidate identity](2026-11-21-merge-group-delivery.md)
- [November 21, 2026: policy evaluation on a queue candidate](2026-11-21-queued-policy-proof.md)
- [November 22, 2026: a behind-base PR in the merge queue](2026-11-22-relative-queue-candidate.md)
- [November 23, 2026: candidate checks during webhook loss](2026-11-23-candidate-checks-during-delivery-loss.md)
- [November 23, 2026: alpha.107 source and notices](2026-11-23-alpha107-source-and-notices.md)
- [November 23, 2026: a second PR waits without a candidate](2026-11-23-queue-entry-waiting.md)
- [November 23, 2026: GitHub removes a held candidate after its check fails](2026-11-23-held-candidate-check-withdrawal.md)
- [November 23, 2026: independent review count in the merge queue](2026-11-23-independent-review-count.md)
- [November 23, 2026: a queued candidate lost its approval](2026-11-23-missed-review-dismissal.md)
- [November 23, 2026: the worker checked a candidate with another PR waiting](2026-11-23-worker-with-queued-follower.md)
- [November 23, 2026: an approved candidate merged under both rules](2026-11-23-approved-candidate-merged.md)
- [November 23, 2026: published images migrated and restored schema 0012](2026-11-23-published-schema-0012-restore.md)
- [November 23, 2026: restoring native review with a merge queue](2026-11-23-native-review-restored-with-queue.md)
- [November 27, 2026: queue admission and separate candidate decisions](2026-11-27-queue-admission-and-candidates.md)
- [November 28, 2026: rebase, merge commit, and squash in the queue](2026-11-28-queue-merge-methods.md)
- [November 28, 2026: test the published alpha.6 image](2026-11-28-alpha6-release-validation.md)
- [December 12, 2026: the PR listing's base filter](2026-12-12-pull-listing-base-filter.md)

## Add a receipt

Name each file `YYYY-MM-DD-short-claim.md`, using the observation date. Include
the tested version and source revision, environment, UTC window, method,
results, source evidence, cleanup and limits. Name a requirement ID only when
the receipt actually tests that obligation; a timing observation doesn't prove
an entire authorization invariant.

Once published, a receipt stays unchanged. Add a dated follow-up for a new
run or correction, and update this index or the living page that cites it.
Older evidence remains available. The same rule applies to historical results
already published in the live-validation page.

Inspect evidence before publishing. Keep raw private traces, payloads,
credentials, repository metadata and infrastructure identifiers in the
maintainer's access-controlled records. A public receipt should contain the
sanitized observations needed to assess its claim, not the raw capture.
