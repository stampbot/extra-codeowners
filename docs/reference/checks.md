# Checks and evaluation reference

The default Check Run name is `Extra CODEOWNERS / approval`. A required-check rule must also select the Extra CODEOWNERS App as its expected source; the name alone does not identify who published a check.

This page defines the evaluator's security contract. No change may weaken this contract without a documented security review.

## Evaluation evidence

The evaluator fetches authorization evidence from GitHub instead of trusting mutable webhook fields. It uses:

- the current base repository identity, base commit, base ref, and head commit
- every changed file, including the previous name of a renamed file
- repository policy and standard `CODEOWNERS` from the current target-branch commit
- organization policy from the configured policy repository's default branch
- submitted and dismissed pull-request reviews
- current pull-request labels when delegations depend on them
- current user permission, team visibility, repository access, and active membership
- enrolled App metadata and immutable bot-account identity.

A webhook supplies a trigger and a delivery ID. It does not supply authorization truth.

The evaluator resolves the target branch independently of the PR's reported
base SHA, which GitHub can retain after the branch changes. Policy and
CODEOWNERS are read at that resolved commit, and the branch is revalidated
before publication. A changed branch queues another evaluation; a failed
lookup cannot authorize a result. Proposed policy in the PR head never grants
that PR new authority.

Standard `CODEOWNERS` lookup follows GitHub's precedence: `.github/CODEOWNERS`, then `CODEOWNERS` in the repository root, then `docs/CODEOWNERS`. The first file found is the only one evaluated.

## Evaluation sequence

Exact-head invalidation is a worker phase that runs before authority fan-out
and ordinary pull-request evaluation:

1. The worker claims one pending generation for an exact commit.
2. It looks up this App's named Check Run on that commit under the cross-replica writer guard. If no check exists, it skips reset and fan-out. Queued PRs retain their normal evaluation. An enrolled evaluation with an older head generation requeues itself at the current generation before writing a check; rebinding preserves newer different-head work and retries a concurrent epoch change.
3. If a check exists, it fetches current state for every pull-request candidate GitHub reports and binds open peers to this generation. When at least one is open on the commit, it resets the check by ID to `completed` with conclusion `failure`. Exact-head invalidation never creates a check. If every associated PR is closed, it preserves a completed evaluation result. A closed-pull evaluation cancels an existing queued or in-progress check, or a marked interim failure, instead of leaving unfinished work blocking.
4. It marks that generation invalidated only after the required work finishes. A failed lookup, lost lease, or newer generation leaves the work pending.

After exact-head invalidation, Extra CODEOWNERS evaluates an open pull request
in an enrolled repository:

1. Fetches the pull request and records its current base and head revisions.
   The authoritative `base.repo.full_name` must match the queued repository. A
   mismatch is discarded before any policy read or Check Run write, so a
   delayed old-name delivery cannot revive work after a rename or transfer. If
   the pull request is closed and no open pull request shares the queued head,
   the service leaves a completed evaluation result unchanged. It finishes a
   queued or in-progress managed Check Run, or a marked interim failure, as `cancelled` by ID, so unfinished
   work is not left blocking. It never creates a Check Run for a closed pull
   request.
2. Creates the App's named Check Run as `in_progress`, or updates an existing
   check to `completed` with conclusion `failure`. This revokes an earlier success before mutable
   approval evidence is collected. A repository with no policy and no existing
   managed check remains unenrolled and gets no check.

   A first eligible timer recheck leaves a confirmed result in place instead.
   A base-branch recheck leaves a success in place only after fresh base-side
   inputs match the prior successful audit; changed or unprovable inputs block
   first. It leaves a failure in place only when the head's audit records
   one, the pull request is still open on that head, and the App's latest
   check there is an evaluated failure, not an interim one. Each recheck still
   fetches fresh approval evidence and publishes only after the remaining
   checks below. If the result and output
   match, it makes no Check Run write. Other triggers and new or unconfirmed
   heads still block first. A failed attempt, worker loss or prolonged deferral ends
   that retention; see the [base-refresh decision](../explanation/adrs/2026-11-12-keep-valid-results-on-base-refresh.md)
   and the [failing-result decision](../explanation/adrs/2026-12-09-keep-failing-results-on-base-refresh.md).
3. Confirms that the worker still owns the current leased pull-request
   generation. The captured shared generation must be current and its
   exact-head invalidation must have finished. A newer direct trigger on any
   pull request using that head leaves the check blocking.
4. For enabled policy, checks the reported changed-file count. A count of 3,000 or more produces a diagnostic failure because GitHub cannot prove that the list is complete.

5. Loads and validates repository policy. When policy is enabled, it first confirms that the configured organization-policy repository belongs to the current GitHub App installation. If that repository is missing or outside a selected-repositories installation, the check finishes with `organization_policy_repository_unavailable`.

   An available repository with no policy file remains a supported empty policy. If the policy request returns no file, the service checks installation membership again before accepting that state. It then loads organization policy and standard `CODEOWNERS` from their defined revisions. Disabled policy finishes with a diagnostic failure instead of collecting approval evidence.
6. Paginates GitHub's pull-files API. API or transport failures leave the check blocking while the durable job retries.
7. Evaluates both the old and new path of every rename.
8. Applies last-match-wins `CODEOWNERS` precedence and groups changed paths by their effective owner set. Every distinct owner set is a separate requirement.
9. Accepts a qualifying human's latest effective approval only when that review targets the exact current head. When repository policy explicitly sets `allow_author_as_codeowner = true`, it may instead accept the pull-request author as human evidence for a matching owner set. The author must be a GitHub `User` with the same current direct-owner or eligible-team evidence required of a human reviewer. This does not create a GitHub review.
10. Otherwise, considers application approvals for the current head. The review actor and independently fetched App metadata must match organization enrollment. The delegation must match the path and owner set, and its label restrictions must all pass.
11. Rejects application substitution for every effective non-delegable path. A repository may opt only its configured policy file into ordinary App delegation with `allow_delegation_for_policy_file = true`; an organization guardrail still wins. An opted-in eligible author is human evidence, not application substitution.
12. Fetches the pull request again before publication. If it closed during the
    evaluation, the service follows the same completed-result preservation and
    unfinished-evaluation cancellation rule as in step 1. If the pull request remains
    open but its base ref, reported base commit, head commit, changed-file
    count, or label set changed, the worker discards the result. It also
    revalidates the target branch and discards the result if the branch moved.
    It advances the current head's shared generation and queues
    another evaluation in the same transaction. If only the target branch
    advanced during a preserving recheck, it instead retries the assessment
    under the original recheck deadline without resetting the check. It never
    publishes evidence collected for the older base.
13. Under the publication guards, rechecks the pull-request generation, the
    shared-head generation, its completed exact-head invalidation, and the
    installation authority epoch stored when the row was enqueued. It also
    refuses to finish while relevant authority fan-out is pending, including
    during retry backoff.
14. Before publishing success, confirms that the head belongs to exactly this one open pull request. A shared head produces failure because GitHub Check Runs belong to commits, not individual pull requests.
15. Rechecks the evaluation claim immediately before the completed Check Run
    write. It treats an exception or cancellation during that write as an
    uncertain outcome because GitHub may already have applied it. The service
    attempts a shielded reset to a blocking result before releasing the head writer
    guard, then preserves the original failure.
16. Checks the pull-request claim, shared-head generation, and completed
    invalidation again after a completed write returns. A lost claim, changed
    generation, database error, or task cancellation also triggers the
    shielded reset. Database errors remain pending for retry.

GitHub documents the 3,000-file ceiling in [List pull request files](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files). Extra CODEOWNERS fails at exactly 3,000 because it cannot tell whether GitHub truncated that response.

## Evidence and work limits

The service applies these limits before it can authorize a pull request:

| Evidence or operation | Accepted limit | Behavior beyond the limit |
| --- | --- | --- |
| Repository or organization policy file | 1,000,000 bytes | Reject the fetch. A managed check stays blocking while the worker retries. A repository with no managed check remains without one because enrollment cannot be proved. |
| Standard `CODEOWNERS` | 3 MiB | Reject the fetch and keep the managed check blocking while the worker retries. GitHub also ignores a `CODEOWNERS` file larger than 3 MiB. |
| Changed files | Fewer than 3,000 | A reported or returned count of 3,000 or more produces a diagnostic failure because completeness cannot be proved. |
| Reviews returned by GitHub | At most 1,000 | A 1,001st review exceeds the evidence budget and produces a diagnostic failure. |
| Current human approvals and one opted-in human pull-request author, multiplied by relevant same-organization CODEOWNER teams | At most 250 | A larger membership-query set produces a diagnostic failure instead of skipping teams. |
| Conservative changed-path and policy-pattern estimate | At most 2,000,000 matches | A larger estimate produces a diagnostic failure before expensive matching. The estimate reserves two paths for every changed file to cover renames. |

Changed-file, review, membership, and match-operation limits produce failure
without truncating or skipping authorization evidence. Oversized policy and
`CODEOWNERS` fetches follow the blocking retry behavior in the table.
Exceptions before completed publication keep an existing check blocking and
leave the job pending. An uncertain completed write or post-publication
database exception triggers the shielded reset described above. If that GitHub
request fails, the completed result can remain visible while the job retries.

Large pull requests must be split, or redundant policy and `CODEOWNERS`
patterns reduced. Ownership must not be weakened to fit the budget.

## Authority fan-out order and bounds

The worker claims authority work from broadest scope to narrowest:

1. Installation-wide jobs.
2. Repository-wide jobs.
3. Base-specific push jobs.

Exact-head invalidation has two lanes. One takes direct work first; the other
takes recovery work first. Either lane helps with the other class when its own
queue is empty, so a sustained webhook stream cannot leave missed-event repair
waiting forever. Authority fan-out and pull-request evaluations also have their
own lanes. An evaluation still stays blocking while its relevant authority
fan-out is pending or retrying.

An installation-wide job creates a repository fence covering every base for each accessible, unarchived target. It coalesces with existing discovery without discarding that job's progress.

For each affected open pull request, fan-out advances the exact-head
invalidation generation and queues evaluation in one transaction. It then
attempts a best-effort fast reset. A successful reset does not create another
generation. A base push is the exception: a head that qualifies for
`base_branch_recheck` keeps its current generation and gets no reset.

Repeated pushes coalesce into one discovery job per installation and repository. Up to 100 target branches share each listing pass. A 101st distinct branch broadens that batch to every base. Arrivals during a scan collect in one later batch without discarding current progress. The shared fence blocks publication for the repository until it finishes, even for queued PRs outside its selected branches.

Exact-head invalidation, evaluation, and authority exceptions remain pending.
Ordinary failures retry indefinitely with exponential backoff capped by
`EXTRA_CODEOWNERS_WORKER_RETRY_MAX_SECONDS`. A GitHub rate-limit response uses
its own bounded provider delay. Invalidation cannot be abandoned after a
dependency failure because an earlier success may still be visible.

## Owner-set behavior

The last matching `CODEOWNERS` pattern determines a path's owner set. Multiple owners on that line are alternatives within one set: an eligible approval from any one of them satisfies the human requirement.

Every distinct owner set represented by changed files must be satisfied independently. For example:

```text
/service-a/** @example-org/service-a
/service-b/** @example-org/service-b
```

A pull request that changes both services has two requirements. A delegation for `@example-org/service-a` cannot satisfy the `service-b` path.

A path with no effective `CODEOWNERS` match creates no owner requirement. An ownerless last-matching rule also clears ownership, following native last-match behavior. Ordinary review-count rules and other required checks still apply.

## Human and application reviews

Human review evidence follows these rules:

- Only `APPROVED` on the exact current head is eligible.
- The latest `APPROVED`, `CHANGES_REQUESTED`, or `DISMISSED` review from an actor determines that actor's effective opinion. A review comment does not replace an approval.
- A newer `CHANGES_REQUESTED` or `DISMISSED` review prevents an older approval from counting.
- A direct `@user` owner qualifies only while GitHub reports `write`, `maintain`, or `admin` repository permission.
- A team owner qualifies only while the reviewer is an active member, the team is visible rather than secret, and GitHub reports `push`, `maintain`, or `admin` repository access for the team.
- A new commit invalidates both human and application approvals from the old head for this check, even if GitHub's native stale-review setting would keep them.

Repository policy defaults to `allow_author_as_codeowner = false`. When it is
`true`, the current pull-request author may satisfy a matching owner set without
submitting a review, provided GitHub identifies the author as `User` and the
same direct-owner or team-membership evidence above succeeds. Bots and Apps
never qualify. This is evidence for this Check Run only: it does not create a
GitHub approval or alter a repository's ordinary approval-count rule. It also
applies to non-delegable paths because the author is intentionally treated as
human evidence. Enable it only where an eligible owner is intentionally allowed
to self-satisfy the Extra CODEOWNERS decision.

For an application review, the immutable bot user ID, exact `<slug>[bot]` login, App ID, and App slug must match organization policy. Extra CODEOWNERS also fetches `GET /apps/{slug}` and requires GitHub to return the enrolled App ID and slug. Display names and review text never establish identity.

Missing or malformed fields in an opinionated review are incomplete authorization evidence. They are never silently skipped. Evidence that can be classified safely produces a completed diagnostic failure; an API response that cannot be interpreted safely leaves the check blocking while the job retries.

In this contract, “human” means GitHub returned actor type `User`. The service does not prove personhood. A machine account represented as a normal user can satisfy a direct owner or team requirement when it has the required current access, just as it can under native `CODEOWNERS`. Automation users should not be placed in human owner entries or teams.

## Application delegation

A delegated application approval is eligible only when all of these conditions hold:

- repository policy is present, enabled, and valid
- organization policy enrolls the application
- the review actor matches the complete enrolled identity
- the changed path matches a delegation pattern
- `for_owners` contains an effective owner or the explicit wildcard `"*"`
- every `required_labels` value is present and every `forbidden_labels` value is absent
- the path is not non-delegable.

Label comparison is case-insensitive. A label changes delegation eligibility;
without a valid application review, it never satisfies ownership. Extra
CODEOWNERS reads labels but does not create, remove, or rename them.

Labels are not independent authority. The pull-request write permission an
App needs to approve also lets it change pull-request labels. Use label
conditions for workflow routing or operator intent, and use paths, owners, and
non-delegable files to contain a compromised App.

Overlapping delegation entries are alternatives. If one matching entry for an application passes its label conditions, that application is eligible for the path and owner set. Different approved applications may cover different paths in one owner-set requirement, but every path must have eligible approval coverage.

Unless `EXTRA_CODEOWNERS_ALLOW_INSECURE_CHANGES=true`, these built-in patterns are non-delegable:

```text
/CODEOWNERS
/.github/CODEOWNERS
/docs/CODEOWNERS
/stampbot.toml
/.github/workflows/**
/.github/actions/**
/<configured repository policy path> (unless repository policy enables
`allow_delegation_for_policy_file`)
```

The last entry is the configured `EXTRA_CODEOWNERS_POLICY_PATH`, rooted for matching. It is present by default. A repository can opt only that path into its existing App delegation with `allow_delegation_for_policy_file = true`; it must still supply an enrolled App, an explicit matching delegation, and current-head approval evidence. Organization-defined non-delegable paths remain active and override this opt-in. The insecure-changes escape hatch removes only these built-ins. When it is enabled, the Check Run includes a warning and `extra_codeowners_insecure_changes_enabled` reports `1`.

## Check results

During re-evaluation, an existing check shows `failure` with a re-evaluation
title. New checks can show `queued` or `in_progress`. The GitHub client verifies
that each blocking write returns the requested status and conclusion; an
unexpected response raises an error so the work can retry. HTTP success alone
does not confirm that a previous approval was revoked.

An interim `failure` does not mean evaluation has finished. GitHub's completed
status describes the Check Run, not the worker job. The client marks pending
work with an `extra-codeowners:pending:` prefix in the Check Run's `external_id`
and removes that prefix when publishing the evaluation result. This lets the
close handler distinguish an interim failure from a finished evaluation.
Base-push fan-out reads the same marker, so it never keeps an interim failure
in place as though it were a result.
If the last pull request using the commit closes first, the handler cancels
the unfinished check. Finished evaluation results remain unchanged.

The result for each terminal or retry condition is listed below.

| Condition | Check behavior |
| --- | --- |
| Exact-head invalidation or evaluation is running, retrying after a dependency exception, or superseded by newer evidence | Keep the managed check blocking. Pending work retries indefinitely with bounded delay. |
| Relevant authority fan-out is pending or retrying | Keep the check blocking until the fan-out succeeds. Do not bypass or manually complete it. |
| Every owned path's owner set is satisfied and evidence remains current | Publish `success` for the evaluated head. |
| A required human or application approval is missing or ineligible | Publish `failure` with the unresolved owner sets and paths. |
| Checked-in policy or `CODEOWNERS` is invalid | Publish `failure` with a diagnostic. |
| The organization restricts target branches and the evaluated target is outside the list | Publish `failure` with `base_branch_not_allowed`, even when no changed path has an owner. |
| A deterministic evidence or complexity limit is exceeded | Publish `failure` with a diagnostic. Never truncate or skip evidence. |
| An opinionated review or required response is malformed, GitHub evidence cannot be fetched, GitHub is rate-limited, or the database fails before a complete decision exists | Keep an existing managed check blocking and retry. Some malformed model evidence that can be classified safely produces a completed diagnostic failure. Success is never inferred. |
| Base, head, changed-file count, or labels change during evaluation | Discard the result and queue another evaluation. |
| Several open pull requests share the head at success-publication time | Publish `failure`. Each pull request needs a distinct commit before the check can authorize it. |
| Repository policy is absent and this App has never created its named check on the current head | Publish no check. Organization policy alone does not enroll a repository. |
| Repository policy disappears after this App has created the named check, or policy sets `enabled=false` | Publish `failure` and reject application substitution. GitHub [treats a `neutral` required check as passing](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks), so disabled policy never uses `neutral`. |

## Check output and audit detail

Check details list owner sets, paths, warnings, and failure diagnostics. That content may reveal private repository metadata and inherits the repository's GitHub visibility. It must never contain installation tokens, private keys, webhook signatures, authorization headers, or complete private webhook payloads.

Paths, owners, and diagnostic text are repository-controlled and therefore untrusted. Before building the fixed Markdown layout, Extra CODEOWNERS:

- renders newline, carriage-return, tab, bidirectional controls, other control and formatting characters, and Unicode line and paragraph separators as visible text
- escapes Markdown punctuation in prose fields
- HTML-escapes code-like values inside explicit `<code>` elements.

This encoding prevents a crafted path or diagnostic from forging a heading, list, quote, or HTML element. It is not a confidentiality boundary. Check Run and log access must be restricted like any other private repository metadata.

The GitHub adapter caps the output title at 255 characters. Summary and detail text are each capped at 65,535 characters after output encoding. The authorization decision always uses the complete bounded evidence. After a stable publication, the audit row stores the full structured result even when GitHub's displayed detail omits the tail. The Check Run is a reviewer-facing explanation, not the complete audit record.

## Eventual consistency

Webhook processing and Check Run display are eventually consistent. For a
mapped pull-request or review trigger, ingress records the delivery, exact-head
invalidation, and evaluation together. It then makes a bounded attempt to set
the managed check to a blocking result. A repository with no policy and no previous
managed check is skipped.

A fast-path timeout or GitHub API error is logged and acknowledged after
durable acceptance. GitHub does not automatically redeliver failed webhooks,
so the exact-head invalidation worker remains authoritative. It resets an
existing managed check on the accepted commit and fetches every associated
candidate GitHub returns. Evaluation waits until that generation finishes.

The GitHub reset can still fail after the database accepted the event. A hard
process stop or API failure can leave the completed result visible until fast
invalidation or durable retry reaches GitHub.

GitHub [creates a Check Run for a commit](https://docs.github.com/en/rest/checks/runs#create-a-check-run),
while changed paths, labels, base revision, and reviews belong to a pull
request. The publication-time uniqueness check prevents success when another
open pull request already uses the head. It cannot stop a pull request opened
or retargeted later from temporarily inheriting that commit's earlier success.
Acceptance makes revocation for the payload's exact head durable, even if the
originating pull request closes or moves before a worker reaches it. Scheduled
reconciliation creates the same kind of exact-head work when it recovers a
missing evaluation. Neither mechanism removes the period before GitHub
delivers an event and the service accepts it.

Shared-head discovery paginates GitHub's commit-to-pulls endpoint and fails
closed if it receives a 101st candidate. The service fetches and validates the
current state of every returned candidate. The response has no completeness
marker, so an omitted candidate remains undetectable. The
[live GitHub contract](https://github.com/stampbot/extra-codeowners/issues/1)
observed inherited successes before invalidation.

Requiring a result on the head commit does not make it specific to that PR.
See the
[no-queue security assumptions](../explanation/threat-model.md#required-checks-without-a-merge-queue)
before making the check required.

Durable routes use mutable `owner/repository` names rather than immutable repository IDs. Each evaluation row therefore records the installation authority epoch current at enqueue time. A repository rename, transfer, or installation-owner rename advances that epoch and schedules installation-wide fan-out.

Work queued under an older epoch cannot publish, even if a worker first claims it later. The worker rediscovers repositories under current names, and it rejects a delayed old-name event when the current pull request's `base.repo.full_name` does not match the queued route. Because GitHub [redirects old repository names](https://docs.github.com/en/repositories/creating-and-managing-repositories/renaming-a-repository), Check Run writes are also serialized by installation and head.

These fences cannot preserve a capability after GitHub removes App access. A transfer, repository-selection change, suspension, or uninstall may leave the App unable to revoke an earlier success. Restore native enforcement and remove the Extra CODEOWNERS required check before making an intentional access change.

Archived repositories are excluded from authority fan-out and reconciliation because they cannot merge. A `repository.unarchived` event schedules installation-wide fan-out and rediscovers the target. An earlier success may remain visible until the event, fan-out, and Check Run updates complete, or until reconciliation recovers a missed event. Keep native enforcement enabled until current checks and negative tests pass after unarchive.

The following changes create durable authority fan-out:

- non-deletion pushes to target base branches
- organization-policy changes
- label-definition and collaborator changes
- membership, team, and organization changes
- installation, repository-selection, and repository-lifecycle changes.

Removing the configured organization-policy repository from App selection creates installation-wide work for targets that remain accessible. Missing or malformed removal evidence is treated the same way. A well-formed removal containing only ordinary target repositories is acknowledged without work because access is already gone.

The worker supersedes affected evaluations and attempts to invalidate their checks. A success can remain visible between the external change, webhook acceptance, durable fan-out, and GitHub's Check Run update. Reconciliation is the recovery path for missed delivery. If access has already been removed, it may be impossible for the App to update the old check at all.

The [one-at-a-time merge queue](../how-to/test-merge-queue.md) needs a
separate check on each candidate. A passing admission check on GitHub's PR
test merge does not satisfy the final merge requirement. The worker can
recheck a confirmed candidate pass. It won't discover a candidate whose
first delivery never arrived.
