"""Prometheus metrics exposed by the service."""

from prometheus_client import Counter, Gauge, Histogram

WEBHOOKS = Counter(
    "extra_codeowners_webhooks_total",
    "Verified GitHub webhook deliveries",
    ("event", "action"),
)
_WEBHOOK_ACTION_LABELS = {
    "check_run": {"completed", "created", "requested_action", "rerequested"},
    "installation": {"created", "deleted", "new_permissions_accepted", "suspend", "unsuspend"},
    "installation_repositories": {"added", "removed"},
    "installation_target": {"renamed"},
    "label": {"created", "deleted", "edited"},
    "member": {"added", "edited", "removed"},
    "membership": {"added", "removed"},
    "merge_group": {"checks_requested", "destroyed"},
    "organization": {"deleted", "member_added", "member_invited", "member_removed", "renamed"},
    "ping": set(),
    "pull_request": {
        "closed",
        "converted_to_draft",
        "edited",
        "labeled",
        "opened",
        "ready_for_review",
        "reopened",
        "review_request_removed",
        "review_requested",
        "synchronize",
        "unlabeled",
    },
    "pull_request_review": {"dismissed", "edited", "submitted"},
    "push": set(),
    "repository": {"deleted", "edited", "renamed", "transferred", "unarchived"},
    "team": {"added_to_repository", "created", "deleted", "edited", "removed_from_repository"},
    "team_add": set(),
}


def record_webhook(event: str, action: str) -> None:
    """Count a verified delivery without turning arbitrary values into metric labels."""
    known_actions = _WEBHOOK_ACTION_LABELS.get(event)
    if known_actions is None:
        WEBHOOKS.labels("other", "other").inc()
    else:
        action_label = action if action in known_actions else ("other" if action else "received")
        WEBHOOKS.labels(event, action_label).inc()


WEBHOOK_FAILURES = Counter(
    "extra_codeowners_webhook_failures_total",
    "Rejected or failed GitHub webhook deliveries",
    ("reason",),
)
EVALUATIONS = Counter(
    "extra_codeowners_evaluations_total",
    "Pull request policy evaluations",
    ("conclusion",),
)
EVALUATION_SECONDS = Histogram(
    "extra_codeowners_evaluation_seconds",
    "Time spent evaluating one pull request",
    buckets=(0.1, 0.5, 1, 2.5, 5, 10, 15, 30, 60, 120, 300, 600),
)
WORK_ATTEMPTS = Counter(
    "extra_codeowners_work_attempts_total",
    "Durable worker attempts by work kind, scheduling class, and outcome",
    ("kind", "work_class", "outcome"),
)
WORK_ATTEMPT_SECONDS = Histogram(
    "extra_codeowners_work_attempt_seconds",
    "Wall-clock time spent on one durable worker attempt",
    ("kind", "work_class", "outcome"),
    buckets=(0.1, 0.5, 1, 2.5, 5, 10, 15, 30, 60, 120, 300, 600),
)
GITHUB_API_REQUESTS = Counter(
    "extra_codeowners_github_api_requests_total",
    "Logical GitHub API requests by fixed operation, authentication mode, and outcome",
    ("operation", "authentication", "outcome"),
)
GITHUB_API_REQUEST_SECONDS = Histogram(
    "extra_codeowners_github_api_request_seconds",
    "Wall-clock time for one logical GitHub API request",
    ("operation", "authentication", "outcome"),
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 30, 60),
)
GITHUB_RATE_LIMIT_EVENTS = Counter(
    "extra_codeowners_github_rate_limit_events_total",
    "GitHub API rate-limit responses observed by authentication scope",
    ("scope",),
)
GITHUB_API_PHASE_SECONDS = Histogram(
    "extra_codeowners_github_api_phase_seconds",
    "Time in a fixed phase of a GitHub attempt, including failed and cancelled phases",
    ("operation", "authentication", "work_class", "phase"),
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)
GITHUB_PHYSICAL_REQUESTS = Counter(
    "extra_codeowners_github_physical_requests_total",
    "Physical GitHub request attempts, including retries and pages",
    ("operation", "authentication", "work_class"),
)
GITHUB_RECOVERY_BUDGET_DEFERRALS = Counter(
    "extra_codeowners_github_recovery_budget_deferrals_total",
    "Recovery requests deferred to preserve installation REST core quota",
    ("operation",),
)
GITHUB_PAGINATION_ENDPOINT_MISMATCHES = Counter(
    "extra_codeowners_github_pagination_endpoint_mismatches_total",
    "Rejected GitHub pagination links whose endpoint did not match the request",
)
GITHUB_DISCOVERY_CACHE_LOOKUPS = Counter(
    "extra_codeowners_github_discovery_cache_lookups_total",
    "Local discovery representation lookups before authenticated HTTP revalidation",
    ("cache", "result"),
)
GITHUB_DISCOVERY_CACHE_BYTES = Gauge(
    "extra_codeowners_github_discovery_cache_bytes",
    "Accounted bytes retained by this process's GitHub discovery client",
    ("cache",),
)
GITHUB_DISCOVERY_CACHE_EVENTS = Counter(
    "extra_codeowners_github_discovery_cache_events_total",
    "Discovery cache retention, expiration, rejection, and capacity eviction decisions",
    ("cache", "event"),
)
GITHUB_DISCOVERY_CACHE_ENTRIES = Gauge(
    "extra_codeowners_github_discovery_cache_entries",
    "Representations retained by this process's GitHub discovery client",
    ("cache",),
)
QUEUE_DEPTH = Gauge("extra_codeowners_queue_depth", "Pending durable work items")
QUEUE_WORK_CLASS_DEPTH = Gauge(
    "extra_codeowners_queue_work_class_depth",
    "Pending durable work items by kind and scheduling class",
    ("kind", "work_class"),
)
QUEUE_WORK_CLASS_OLDEST_AGE_SECONDS = Gauge(
    "extra_codeowners_queue_work_class_oldest_age_seconds",
    "Age of the oldest pending durable work item by kind and scheduling class",
    ("kind", "work_class"),
)
QUEUE_WAIT_SECONDS = Histogram(
    "extra_codeowners_queue_wait_seconds",
    "Time a ready durable work attempt waits before a worker starts it",
    ("kind", "work_class"),
    buckets=(1, 2.5, 5, 10, 15, 30, 60, 120, 300, 600),
)
WEBHOOK_TO_CHECK_COMPLETION_SECONDS = Histogram(
    "extra_codeowners_webhook_to_check_completion_seconds",
    "Accepted work age when evaluation finishes without a retry",
    ("work_class",),
    buckets=(1, 2.5, 5, 10, 15, 30, 60, 120, 300, 600),
)
SHARED_HEAD_INVALIDATION_DEPTH = Gauge(
    "extra_codeowners_shared_head_invalidation_depth",
    "Exact commit generations awaiting durable Check Run invalidation",
)
SHARED_HEAD_INVALIDATIONS = Counter(
    "extra_codeowners_shared_head_invalidations_total",
    "Durable exact-head invalidation attempts",
    ("result",),
)
DEAD_JOBS = Gauge(
    "extra_codeowners_dead_jobs",
    "Legacy terminal rows that startup should automatically reactivate",
)
INSECURE_MODE = Gauge(
    "extra_codeowners_insecure_changes_enabled",
    "Whether built-in non-delegable paths are disabled",
)
RECONCILIATIONS = Counter(
    "extra_codeowners_reconciliations_total",
    "Open pull request reconciliation outcomes",
    ("result",),
)
RECONCILIATION_SECONDS = Histogram(
    "extra_codeowners_reconciliation_seconds",
    "Wall-clock time for one reconciliation attempt, including idle and not elected",
    ("outcome",),
    buckets=(1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800),
)
RECONCILIATION_LAST_SUCCESS = Gauge(
    "extra_codeowners_reconciliation_last_success_timestamp_seconds",
    "Unix timestamp of the latest complete open pull request reconciliation cycle",
)
RECONCILIATION_UNENROLLED_SKIPS = Counter(
    "extra_codeowners_reconciliation_unenrolled_skips_total",
    "PRs with missing policy and no managed check omitted from recovery",
)
RECONCILIATION_UNENROLLED_HITS = Counter(
    "extra_codeowners_reconciliation_unenrolled_hits_total",
    "Unchanged PRs skipped using bounded negative enrollment evidence",
)
RECONCILIATION_BATCH_CHECKS = Counter(
    "extra_codeowners_reconciliation_batch_checks_total",
    "Expired unenrolled heads revalidated by batch or sent to individual check lookup",
    ("result",),
)
AUTHORITY_PULL_LISTINGS = Counter(
    "extra_codeowners_authority_pull_listings_total",
    "Repository authority attempts by the pull request listing they chose",
    ("listing",),
)
TRACE_EXPORTS = Counter(
    "extra_codeowners_trace_exports_total",
    "OpenTelemetry trace export batches by result",
    ("outcome",),
)
