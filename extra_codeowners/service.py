"""GitHub evidence collection and policy evaluation orchestration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import secrets
import time
from collections import Counter, OrderedDict
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Mapping
from contextlib import aclosing, asynccontextmanager, suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from itertools import batched
from typing import Any, Final, Literal

import structlog
from opentelemetry.trace import get_current_span
from pydantic import ValidationError

from extra_codeowners.api_budget import (
    ProviderBackpressureActiveError,
    ProviderQuotaExhaustedError,
    RecoveryApiBudget,
    RecoveryBudgetDeferredError,
    request_lane,
)
from extra_codeowners.base_evidence import base_evidence_fingerprint
from extra_codeowners.codeowners import CodeownersDocument, CodeownersParseError, parse_codeowners
from extra_codeowners.database import (
    PERIODIC_RECONCILIATION_REASON,
    AuthorityRequest,
    CheckWriteGuard,
    ClaimedAuthorityJob,
    ClaimedJob,
    ClaimedSharedHeadInvalidation,
    JobRequest,
    QueueStore,
    WorkClass,
    authority_attempt_key,
    normalize_repository_full_name,
    validate_head_sha,
)
from extra_codeowners.evaluator import (
    evaluate,
    evaluate_resolved,
    invalid_codeowners_result,
    resolve_path_owners,
)
from extra_codeowners.github import (
    MAX_CHECK_PROBES,
    MAX_CODEOWNERS_BYTES,
    MAX_PULL_FILES,
    AuthorityPullPage,
    GitHubAPIError,
    GitHubBackpressureWriteError,
    GitHubClient,
    GitHubError,
    GitHubOperationStoppedError,
    GitHubRateLimitError,
    InstallationRepositoriesChangedError,
    PullRequestTooLargeError,
    RegularFileRead,
    authority_branch_filter_is_exact,
)
from extra_codeowners.merge_group_worker import MergeGroupWorker
from extra_codeowners.merge_queue import (
    MergeCandidateAssessment,
    MergeCandidateIdentity,
    MergeQueueEvidenceError,
    require_candidate_pull,
    require_reviewed_paths,
)
from extra_codeowners.merge_queue_paths import MergeTreeEvidenceError
from extra_codeowners.metrics import (
    AUTHORITY_PULL_LISTINGS,
    DEAD_JOBS,
    EVALUATION_SECONDS,
    EVALUATIONS,
    QUEUE_DEPTH,
    QUEUE_WAIT_SECONDS,
    QUEUE_WORK_CLASS_DEPTH,
    QUEUE_WORK_CLASS_OLDEST_AGE_SECONDS,
    RECONCILIATION_BATCH_CHECKS,
    RECONCILIATION_LAST_SUCCESS,
    RECONCILIATION_SECONDS,
    RECONCILIATION_UNENROLLED_HITS,
    RECONCILIATION_UNENROLLED_SKIPS,
    RECONCILIATIONS,
    SHARED_HEAD_INVALIDATION_DEPTH,
    SHARED_HEAD_INVALIDATIONS,
    WEBHOOK_TO_CHECK_COMPLETION_SECONDS,
    WORK_ATTEMPT_SECONDS,
    WORK_ATTEMPTS,
)
from extra_codeowners.models import (
    ActorKind,
    ChangedFile,
    ChangedFileStatus,
    EnrolledApplication,
    EvaluationConclusion,
    EvaluationInput,
    EvaluationMessage,
    EvaluationOptions,
    EvaluationResult,
    OrganizationPolicy,
    PullRequestAuthor,
    PullRequestReview,
    RepositoryPolicy,
    ReviewActor,
    ReviewState,
)
from extra_codeowners.ordered_prefetch import ordered_prefetch
from extra_codeowners.policy import BUILTIN_NON_DELEGABLE_PATHS
from extra_codeowners.queue_admission import QueueAdmissionTarget, bind_admission_target
from extra_codeowners.reconciliation_cadence import ReconciliationCadence
from extra_codeowners.reconciliation_sweep import ReconciliationSweeps
from extra_codeowners.settings import Settings
from extra_codeowners.trace_context import TrustedTraceContext
from extra_codeowners.tracing import Tracing

CODEOWNERS_LOCATIONS: Final = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
)
log = structlog.get_logger()
MAX_TEAM_MEMBERSHIP_LOOKUPS: Final = 250
MAX_PATH_MATCH_OPERATIONS: Final = 2_000_000
# One page of GitHub's pull request listing holds at most this many entries.
AUTHORITY_PAGE_SIZE: Final = 100


class EvidenceLimitError(GitHubError):
    """Trusted evidence exceeds a bounded evaluation budget."""


class AuthorityChangePendingError(RuntimeError):
    """An accepted authority change must fan out before evaluation can finish."""


class BaseRecheckChangedError(RuntimeError):
    """The same PR head needs another current-base observation before publication."""


@dataclass(frozen=True)
class _Assessment:
    result: EvaluationResult
    base_fingerprint: str | None = None


@dataclass(frozen=True, slots=True)
class _BaseRefreshCandidate:
    request: JobRequest
    expected: str
    pull: dict[str, Any]
    base_ref: str
    count: int


@dataclass(frozen=True, slots=True)
class _CheckPublication:
    head_sha: str
    base_ref: str
    external_id: str
    details_url: str | None
    queue_admission: QueueAdmissionTarget | None = None


@dataclass(frozen=True, slots=True)
class _CandidatePolicyScope:
    installation_id: int
    repository_full_name: str
    pull_number: int
    authority_generation: int


class SharedHeadLeaseLostError(RuntimeError):
    """An exact-head reset lost its generation or lease before completion."""


class SharedHeadInvalidationPendingError(RuntimeError):
    """A current evaluation must wait for its exact-head reset and fan-out."""


class OrganizationPolicyRepositoryUnavailableError(ValueError):
    """The installation cannot safely read its configured policy repository."""


@dataclass(frozen=True, slots=True)
class ReconciliationOutcome:
    """Result of one elected open-pull-request reconciliation."""

    queued: int
    failed_installations: int = 0
    lease_lost: bool = False
    stopped: bool = False
    deferred: bool = False
    cycle_complete: bool = True
    idle: bool = False
    installations_skipped: int = 0
    active_sweep_skips: int = 0
    installation_yields: int = 0
    retry_after_seconds: int | None = None

    @property
    def complete(self) -> bool:
        """Whether every current active installation completed this leader's cycle."""
        return (
            self.failed_installations == 0
            and not self.lease_lost
            and not self.stopped
            and not self.deferred
            and self.cycle_complete
            and not self.idle
        )


class _CombinedEvent(asyncio.Event):
    """An event whose state follows any of its source events."""

    def __init__(self, *sources: asyncio.Event) -> None:
        super().__init__()
        self._sources = sources

    def is_set(self) -> bool:
        """Return immediately when this event or any source event is set."""
        return super().is_set() or any(source.is_set() for source in self._sources)


@asynccontextmanager
async def _combine_events(*sources: asyncio.Event) -> AsyncIterator[asyncio.Event]:
    """Yield one event that wakes and reads as set when any source is set."""
    combined = _CombinedEvent(*sources)

    async def relay(source: asyncio.Event) -> None:
        await source.wait()
        combined.set()

    relays = [
        asyncio.create_task(relay(source), name=f"combined-event-{index}")
        for index, source in enumerate(sources)
    ]
    try:
        yield combined
    finally:
        for task in relays:
            task.cancel()
        await asyncio.gather(*relays, return_exceptions=True)


class _ReconciliationPayloadError(ValueError):
    """A GitHub reconciliation record failed local structural validation."""

    def __init__(
        self,
        reason: Literal[
            "invalid_installation_batch",
            "invalid_installation_record",
            "invalid_installation_id",
            "duplicate_installation_id",
            "invalid_installation_suspended_at",
            "invalid_repository_batch",
            "invalid_repository_record",
            "invalid_repository_id",
            "duplicate_repository_id",
            "invalid_repository_full_name",
            "duplicate_repository_full_name",
            "invalid_repository_archived",
            "invalid_pull_batch",
            "invalid_pull_record",
            "invalid_pull_number",
            "duplicate_pull_number",
            "invalid_pull_head",
        ],
    ) -> None:
        super().__init__(reason)
        self.reason = reason


def _reconciliation_installation_id(value: Any) -> int:
    """Return a valid GitHub installation ID without coercing untrusted data."""
    if type(value) is not int or value <= 0:
        raise _ReconciliationPayloadError("invalid_installation_id")
    return value


def _reconciliation_repository_full_name(value: Any) -> str:
    """Return a canonical GitHub repository identity for reconciliation."""
    if not isinstance(value, str):
        raise _ReconciliationPayloadError("invalid_repository_full_name")
    try:
        full_name = normalize_repository_full_name(value)
    except ValueError:
        raise _ReconciliationPayloadError("invalid_repository_full_name") from None
    if not full_name.isascii() or any(
        not (character.isalnum() or character in "._-/") for character in full_name
    ):
        raise _ReconciliationPayloadError("invalid_repository_full_name")
    return full_name


def _reconciliation_suspended(value: Any) -> bool:
    """Return whether a well-formed installation record is suspended."""
    if value is None:
        return False
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 64
        or "T" not in value
    ):
        raise _ReconciliationPayloadError("invalid_installation_suspended_at")
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        timestamp = datetime.fromisoformat(normalized)
    except ValueError:
        raise _ReconciliationPayloadError("invalid_installation_suspended_at") from None
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise _ReconciliationPayloadError("invalid_installation_suspended_at")
    return True


def _as_utc(timestamp: datetime) -> datetime:
    """Normalize SQLite's naive stored timestamps for elapsed-time metrics."""
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _reconciliation_installations(value: Any) -> tuple[tuple[int, bool], ...]:
    """Validate the complete top-level installation response before using it."""
    if not isinstance(value, list):
        raise _ReconciliationPayloadError("invalid_installation_batch")
    installations: list[tuple[int, bool]] = []
    seen_ids: set[int] = set()
    for record in value:
        if not isinstance(record, dict):
            raise _ReconciliationPayloadError("invalid_installation_record")
        if "suspended_at" not in record:
            raise _ReconciliationPayloadError("invalid_installation_suspended_at")
        installation_id = _reconciliation_installation_id(record.get("id"))
        if installation_id in seen_ids:
            raise _ReconciliationPayloadError("duplicate_installation_id")
        seen_ids.add(installation_id)
        installations.append(
            (
                installation_id,
                _reconciliation_suspended(record["suspended_at"]),
            )
        )
    return tuple(installations)


def _reconciliation_repository(value: Any) -> tuple[str, bool]:
    """Validate one repository record without coercing provider data."""
    if not isinstance(value, dict):
        raise _ReconciliationPayloadError("invalid_repository_record")
    archived = value.get("archived")
    if type(archived) is not bool:
        raise _ReconciliationPayloadError("invalid_repository_archived")
    return _reconciliation_repository_full_name(value.get("full_name")), archived


def _reconciliation_repositories(value: Any) -> tuple[tuple[str, bool], ...]:
    """Validate an installation's complete repository batch."""
    if not isinstance(value, list):
        raise _ReconciliationPayloadError("invalid_repository_batch")
    repositories: list[tuple[str, bool]] = []
    seen_names: set[str] = set()
    for record in value:
        repository = _reconciliation_repository(record)
        if repository[0] in seen_names:
            raise _ReconciliationPayloadError("duplicate_repository_full_name")
        seen_names.add(repository[0])
        repositories.append(repository)
    return tuple(repositories)


def _reconciliation_head_sha(value: Any) -> str:
    """Return a canonical full Git object ID from an open-pull record."""
    if (
        not isinstance(value, str)
        or len(value) not in {40, 64}
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise _ReconciliationPayloadError("invalid_pull_head")
    return value


def _reconciliation_pull(value: Any) -> tuple[int, str]:
    """Validate one open-pull record without accepting Python bools as integers."""
    if not isinstance(value, dict):
        raise _ReconciliationPayloadError("invalid_pull_record")
    number = value.get("number")
    if type(number) is not int or number <= 0:
        raise _ReconciliationPayloadError("invalid_pull_number")
    head = value.get("head")
    if not isinstance(head, dict):
        raise _ReconciliationPayloadError("invalid_pull_head")
    return number, _reconciliation_head_sha(head.get("sha"))


def _reconciliation_pulls(value: Any) -> tuple[tuple[int, str], ...]:
    """Validate one repository's complete open-pull batch."""
    if not isinstance(value, list):
        raise _ReconciliationPayloadError("invalid_pull_batch")
    pulls: list[tuple[int, str]] = []
    seen_numbers: set[int] = set()
    for record in value:
        pull = _reconciliation_pull(record)
        if pull[0] in seen_numbers:
            raise _ReconciliationPayloadError("duplicate_pull_number")
        seen_numbers.add(pull[0])
        pulls.append(pull)
    return tuple(pulls)


def _failure(code: str, message: str) -> EvaluationResult:
    return EvaluationResult(
        conclusion=EvaluationConclusion.FAILURE,
        summary="Extra CODEOWNERS could not evaluate safely; approval is denied.",
        errors=(EvaluationMessage(code=code, message=message),),
    )


def _required_object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        msg = f"GitHub response omitted {field}"
        raise GitHubError(msg)
    return value


def _required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        msg = f"GitHub response omitted {field}"
        raise GitHubError(msg)
    return value


def _open_on_listed_head(job: JobRequest, pull: dict[str, Any]) -> bool:
    """Return whether GitHub still reports this pull request open on the queued head."""
    head = _required_object(pull.get("head"), "pull_request.head")
    base = _required_object(pull.get("base"), "pull_request.base")
    repository = _required_object(base.get("repo"), "pull_request.base.repo")
    return (
        pull.get("state") == "open"
        and head.get("sha") == job.head_sha_hint
        and normalize_repository_full_name(
            _required_string(repository.get("full_name"), "base.repo.full_name")
        )
        == job.repository_full_name
    )


def _required_nonnegative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"GitHub response omitted {field}"
        raise GitHubError(msg)
    return int(value)


def _required_positive_int(value: Any, field: str) -> int:
    result = _required_nonnegative_int(value, field)
    if result == 0:
        raise GitHubError(f"GitHub response omitted {field}")
    return result


def _label_names(pull: dict[str, Any]) -> frozenset[str]:
    labels = pull.get("labels")
    if not isinstance(labels, list) or any(
        not isinstance(item, dict) or not isinstance(item.get("name"), str) for item in labels
    ):
        raise GitHubError("GitHub pull response omitted a valid labels list")
    return frozenset(str(item["name"]).lower() for item in labels)


def _associated_pull_identity(value: Any) -> tuple[int, str, str]:
    """Return a strictly validated commit-associated pull snapshot."""
    associated_pull = _required_object(value, "associated pull_request")
    state_value = _required_string(associated_pull.get("state"), "associated pull_request.state")
    if state_value not in {"open", "closed"}:
        raise GitHubError(f"GitHub returned unknown associated pull request state {state_value!r}")
    associated_head = _required_object(associated_pull.get("head"), "associated pull_request.head")
    raw_sha = _required_string(
        associated_head.get("sha"),
        "associated pull_request.head.sha",
    )
    try:
        associated_sha = validate_head_sha(raw_sha)
    except ValueError as error:
        raise GitHubError("GitHub returned malformed associated pull request head SHA") from error
    number_value = _required_positive_int(
        associated_pull.get("number"),
        "associated pull_request.number",
    )
    return number_value, state_value, associated_sha


class EvaluationService:
    """Collect trusted evidence, run the pure evaluator, and publish one check."""

    def __init__(self, settings: Settings, github: GitHubClient, store: QueueStore) -> None:
        self.settings = settings
        self.github = github
        self.store = store
        self._cleanup_tasks: set[asyncio.Task[None]] = set()

    async def _current_associated_pulls(
        self,
        installation_id: int,
        repository_full_name: str,
        head_sha: str,
        *,
        before_github_read: Callable[[], Awaitable[None]] | None = None,
    ) -> dict[int, tuple[str, str]]:
        """Return authoritative current state for every commit-associated PR."""
        if before_github_read is not None:
            await before_github_read()
        associated = await self.github.list_commit_pulls(
            installation_id,
            repository_full_name,
            head_sha,
        )
        observed: dict[int, tuple[str, str]] = {}
        for associated_pull in associated:
            number_value, state_value, associated_sha = _associated_pull_identity(associated_pull)
            identity = (state_value, associated_sha)
            previous = observed.setdefault(number_value, identity)
            if previous != identity:
                raise GitHubError("GitHub returned conflicting associated pull-request snapshots")

        current: dict[int, tuple[str, str]] = {}
        for number_value in sorted(observed):
            if before_github_read is not None:
                await before_github_read()
            current_pull = await self.github.get_pull(
                installation_id,
                repository_full_name,
                number_value,
            )
            current_number = _required_positive_int(
                current_pull.get("number"),
                "pull_request.number",
            )
            current_state = _required_string(current_pull.get("state"), "pull_request.state")
            if current_state not in {"open", "closed"}:
                raise GitHubError(f"GitHub returned unknown pull request state {current_state!r}")
            current_head = _required_object(current_pull.get("head"), "pull_request.head")
            try:
                current_sha = validate_head_sha(
                    _required_string(current_head.get("sha"), "pull_request.head.sha")
                )
            except ValueError as error:
                raise GitHubError("GitHub returned malformed pull request head SHA") from error
            current_base = _required_object(current_pull.get("base"), "pull_request.base")
            current_repository = _required_object(
                current_base.get("repo"),
                "pull_request.base.repo",
            )
            try:
                canonical_repository = normalize_repository_full_name(
                    _required_string(
                        current_repository.get("full_name"),
                        "pull_request.base.repo.full_name",
                    )
                )
            except ValueError as error:
                raise GitHubError("GitHub returned malformed base repository identity") from error
            if current_number != number_value:
                raise GitHubError("GitHub changed the associated pull request number")
            if canonical_repository != repository_full_name:
                raise GitHubError("GitHub changed the associated pull request repository")
            current[number_value] = (current_state, current_sha)
        return current

    @asynccontextmanager
    async def _check_write_guard(self, installation_id: int, head_sha: str) -> AsyncIterator[None]:
        """Serialize commit-scoped check writes across every service replica."""
        acquisition = asyncio.create_task(
            asyncio.to_thread(
                self.store.acquire_check_write_guard,
                f"installation:{installation_id}",
                head_sha,
                30.0,
            )
        )
        try:
            guard = await asyncio.shield(acquisition)
        except asyncio.CancelledError:
            # asyncio cannot cancel a running executor thread. Arrange to
            # release any guard it eventually returns instead of leaking a
            # PostgreSQL session advisory lock.
            cleanup = asyncio.create_task(self._release_abandoned_guard(acquisition))
            self._cleanup_tasks.add(cleanup)
            cleanup.add_done_callback(self._cleanup_tasks.discard)
            raise
        if guard is None:
            raise GitHubError("timed out waiting for the pull request check writer")
        try:
            yield
        finally:
            await asyncio.to_thread(self.store.release_check_write_guard, guard)

    @asynccontextmanager
    async def _authority_publish_guard(self, installation_id: int) -> AsyncIterator[None]:
        """Order final publications against accepted installation authority changes."""
        acquisition = asyncio.create_task(
            asyncio.to_thread(
                self.store.acquire_authority_guard,
                installation_id,
                shared=True,
                timeout_seconds=30.0,
            )
        )
        try:
            guard = await asyncio.shield(acquisition)
        except asyncio.CancelledError:
            cleanup = asyncio.create_task(self._release_abandoned_guard(acquisition))
            self._cleanup_tasks.add(cleanup)
            cleanup.add_done_callback(self._cleanup_tasks.discard)
            raise
        if guard is None:
            raise GitHubError("timed out waiting for the authority publication guard")
        try:
            yield
        finally:
            await asyncio.to_thread(self.store.release_check_write_guard, guard)

    async def _release_abandoned_guard(
        self, acquisition: asyncio.Task[CheckWriteGuard | None]
    ) -> None:
        try:
            guard = await acquisition
            if guard is not None:
                await asyncio.to_thread(self.store.release_check_write_guard, guard)
        except Exception:
            log.exception("abandoned_check_writer_cleanup_failed")

    async def _restore_blocking_after_uncertain_completion(
        self,
        job: ClaimedJob,
        head_sha: str,
        details_url: str | None,
        external_id: str,
        *,
        queue_target: QueueAdmissionTarget | None = None,
    ) -> bool:
        """Best-effort reset a completed check without releasing its writer guard.

        The caller holds the head writer guard. Shielding keeps cancellation
        from interrupting the GitHub request and exposing a completed result
        before that guard is released.
        """
        summary = (
            "Completed check publication could not be verified; approval is blocked "
            "pending re-evaluation."
        )

        async def block() -> None:
            if queue_target is not None:
                await self.github.write_queue_admission_check(
                    job.installation_id,
                    job.repository_full_name,
                    queue_target,
                    approved=False,
                    summary=summary,
                )
                return
            await self.github.upsert_check_run(
                job.installation_id,
                job.repository_full_name,
                head_sha,
                self.settings.check_name,
                status="in_progress",
                title="Re-evaluating CODEOWNER approvals",
                summary=summary,
                details_url=details_url,
                external_id=external_id,
            )

        # The reset uses the authority lane even when recovery started the evaluation.
        with request_lane("authority"):
            reset = asyncio.create_task(block(), name=f"restore-blocking-check-{job.id}")
        cancellation: asyncio.CancelledError | None = None
        while not reset.done():
            try:
                await asyncio.shield(reset)
            except asyncio.CancelledError as error:
                # Preserve shutdown, but finish this bounded GitHub request
                # while the advisory guard still orders every check writer.
                cancellation = error
            except Exception:
                # Read and log the task exception below.
                break
        succeeded = True
        try:
            reset.result()
        except asyncio.CancelledError:
            succeeded = False
            log.warning(
                "completed_check_blocking_reset_cancelled",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
                head_sha=head_sha,
            )
        except Exception as error:
            succeeded = False
            log.exception(
                "completed_check_blocking_reset_failed",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
                head_sha=head_sha,
                error_type=type(error).__name__,
            )
        if cancellation is not None:
            raise cancellation
        return succeeded

    async def _finish_closed_pull_check(
        self,
        job: ClaimedJob,
        head_sha: str,
        details_url: str | None,
    ) -> None:
        """Finish only a blocking check when no open pull request needs its commit.

        A Check Run belongs to a commit rather than a pull request. Before
        cancelling an unfinished evaluation, re-read every associated pull request
        while holding the same cross-replica writer guard used for normal check
        publication. This prevents a closed pull request from cancelling a
        shared commit's check while another pull request is still open. A
        completed evaluation result is historical evidence, so closing the last pull
        request never rewrites it.
        """
        async with self._check_write_guard(job.installation_id, head_sha):
            current_associated = await self._current_associated_pulls(
                job.installation_id,
                job.repository_full_name,
                head_sha,
            )
            if any(
                state_value == "open" and associated_sha == head_sha
                for state_value, associated_sha in current_associated.values()
            ):
                get_current_span().add_event("check.skipped.shared_open_head")
                return
            check_run_id = await self.github.existing_check_run_id(
                job.installation_id,
                job.repository_full_name,
                head_sha,
                self.settings.check_name,
            )
            if check_run_id is None:
                get_current_span().add_event("check.skipped.closed_missing")
                return
            if await self.github.check_run_is_completed(
                job.installation_id,
                job.repository_full_name,
                check_run_id,
            ):
                get_current_span().add_event("check.skipped.closed_completed")
                return
            await self.github.complete_check_run(
                job.installation_id,
                job.repository_full_name,
                check_run_id,
                self.settings.check_name,
                conclusion="cancelled",
                title="Pull request closed",
                summary=(
                    "The pull request closed before Extra CODEOWNERS finished evaluating approvals."
                ),
                details_url=details_url,
                external_id=f"{job.repository_full_name}#{job.pull_number}@{head_sha}",
            )
            get_current_span().add_event("check.cancelled")

    async def _find_codeowners(
        self,
        installation_id: int,
        repository: str,
        base_sha: str,
        read: RegularFileRead | None = None,
    ) -> tuple[str, str] | None:
        if read is None:
            read = partial(
                self.github.get_regular_file_text, installation_id, repository, ref=base_sha
            )
        for path in CODEOWNERS_LOCATIONS:
            content = await read(path, max_bytes=MAX_CODEOWNERS_BYTES)
            if content is not None:
                return path, content
        return None

    async def _load_organization_policy(
        self,
        installation_id: int,
        repository: str,
        authority_generation: int,
    ) -> OrganizationPolicy:
        owner = repository.split("/", 1)[0]
        organization_repository = f"{owner}/{self.settings.org_config_repository}"
        if not await self.github.installation_includes_repository(
            installation_id,
            organization_repository,
            authority_generation=authority_generation,
        ):
            raise OrganizationPolicyRepositoryUnavailableError(
                f"the configured organization policy repository {organization_repository} is not "
                "available to this GitHub App installation; confirm that it exists, add it to the "
                "installation's repository selection, and re-evaluate"
            )
        org_text = await self.github.get_regular_file_text(
            installation_id,
            organization_repository,
            self.settings.policy_path,
        )
        return OrganizationPolicy() if org_text is None else OrganizationPolicy.from_toml(org_text)

    async def _repository_policy_text(
        self,
        installation_id: int,
        repository: str,
        base_sha: str,
    ) -> str | None:
        return await self.github.get_regular_file_text(
            installation_id,
            repository,
            self.settings.policy_path,
            ref=base_sha,
        )

    @staticmethod
    def _changed_files(values: list[dict[str, Any]]) -> tuple[ChangedFile, ...]:
        files: list[ChangedFile] = []
        destinations: set[str] = set()
        for value in values:
            path = _required_string(value.get("filename"), "pull file filename")
            if path in destinations:
                raise ValueError("pull files response repeated a filename")
            destinations.add(path)
            status = _required_string(value.get("status"), "pull file status")
            previous = value.get("previous_filename")
            files.append(
                ChangedFile(
                    path=path,
                    status=ChangedFileStatus(status),
                    previous_path=previous if isinstance(previous, str) else None,
                )
            )
        return tuple(files)

    async def _verified_team_owners(
        self,
        installation_id: int,
        repository: str,
        repository_owner: str,
        team_owners: frozenset[str],
    ) -> frozenset[str]:
        """Resolve repository access once per relevant team in this assessment."""
        semaphore = asyncio.Semaphore(self.settings.authority_fanout_concurrency)

        async def eligible(owner: str) -> str | None:
            async with semaphore:
                can_own = await self.github.team_can_own_repository(
                    installation_id, repository_owner, owner.split("/", 1)[1], repository
                )
                return owner if can_own else None

        owners = await asyncio.gather(*(eligible(owner) for owner in sorted(team_owners)))
        return frozenset(owner for owner in owners if owner is not None)

    async def _human_team_aliases(
        self,
        installation_id: int,
        repository_owner: str,
        login: str,
        verified_teams: frozenset[str],
    ) -> frozenset[str]:
        semaphore = asyncio.Semaphore(self.settings.authority_fanout_concurrency)

        async def member_of(owner: str) -> str | None:
            async with semaphore:
                member = await self.github.team_member(
                    installation_id, repository_owner, owner.split("/", 1)[1], login
                )
                return owner if member else None

        aliases = await asyncio.gather(*(member_of(owner) for owner in sorted(verified_teams)))
        return frozenset(owner for owner in aliases if owner is not None)

    async def _human_owner_evidence(
        self,
        installation_id: int,
        repository: str,
        repository_owner: str,
        login: str,
        verified_teams: frozenset[str],
        direct_owners: frozenset[str],
    ) -> tuple[bool, frozenset[str]]:
        """Resolve direct and team CODEOWNER evidence for one GitHub user."""

        memberships = self._human_team_aliases(
            installation_id, repository_owner, login, verified_teams
        )
        if f"@{login.strip().lower()}" not in direct_owners:
            return False, await memberships

        return await asyncio.gather(
            self.github.user_can_own_repository(
                installation_id,
                repository,
                login,
            ),
            memberships,
        )

    async def _validated_apps(
        self,
        installation_id: int,
        organization: OrganizationPolicy,
        bot_user_ids: frozenset[int],
    ) -> dict[int, tuple[str, EnrolledApplication, int, str]]:
        """Bind configured bot users to GitHub's installation-visible bot identity."""
        validated: dict[int, tuple[str, EnrolledApplication, int, str]] = {}
        for alias, app in organization.apps.items():
            if app.bot_user_id not in bot_user_ids:
                continue
            expected_login = f"{app.slug}[bot]"
            metadata = await self.github.get_user(installation_id, expected_login)
            observed_id = metadata.get("id")
            observed_login = metadata.get("login")
            observed_type = metadata.get("type")
            if (
                observed_id != app.bot_user_id
                or not isinstance(observed_login, str)
                or observed_login.lower() != expected_login
                or observed_type != "Bot"
            ):
                log.warning(
                    "enrolled_app_bot_identity_mismatch",
                    alias=alias,
                    configured_bot_user_id=app.bot_user_id,
                    observed_bot_user_id=observed_id,
                    configured_login=expected_login,
                    observed_login=observed_login,
                    observed_type=observed_type,
                )
                continue
            validated[app.bot_user_id] = (alias, app, app.app_id, app.slug)
        return validated

    @staticmethod
    def _pull_request_author_identity(pull: dict[str, Any]) -> tuple[int, str] | None:
        """Return a human PR author identity, never treating a bot as human evidence."""

        user_value = pull.get("user")
        # GitHub returns ``null`` for a pull request whose author account was
        # deleted.  That author cannot establish evidence, but valid review or
        # App evidence must remain usable.
        if user_value is None:
            return None
        user = _required_object(user_value, "pull_request.user")
        actor_type = user.get("type")
        if actor_type == "Bot":
            return None
        if actor_type != "User":
            raise GitHubError(f"pull request author has unsupported actor type {actor_type!r}")
        return (
            _required_positive_int(user.get("id"), "pull_request.user.id"),
            _required_string(user.get("login"), "pull_request.user.login"),
        )

    async def _reviews(
        self,
        installation_id: int,
        repository: str,
        values: list[dict[str, Any]],
        organization: OrganizationPolicy,
        team_owners: frozenset[str],
        head_sha: str,
        *,
        direct_owners: frozenset[str],
        additional_human_identity_count: int = 0,
    ) -> tuple[tuple[PullRequestReview, ...], frozenset[str]]:
        reviews: list[PullRequestReview] = []
        repository_owner = repository.split("/", 1)[0]
        valid_states = {state.value for state in ReviewState}
        latest: dict[tuple[str, int], tuple[datetime, int, dict[str, Any]]] = {}
        for value in values:
            state_value = value.get("state")
            if state_value not in valid_states:
                msg = f"GitHub returned unknown review state {state_value!r}"
                raise GitHubError(msg)
            if state_value in {ReviewState.COMMENTED.value, ReviewState.PENDING.value}:
                continue
            user = value.get("user")
            if not isinstance(user, dict):
                raise GitHubError("opinionated review omitted its user")
            user_id = user.get("id")
            login = user.get("login")
            review_id = value.get("id")
            submitted_at = value.get("submitted_at")
            if (
                isinstance(user_id, bool)
                or not isinstance(user_id, int)
                or not isinstance(login, str)
                or isinstance(review_id, bool)
                or not isinstance(review_id, int)
                or not isinstance(submitted_at, str)
            ):
                raise GitHubError("opinionated review omitted actor, ID, or submission time")
            actor_type = user.get("type")
            if actor_type not in {"Bot", "User"}:
                msg = f"opinionated review has unsupported actor type {actor_type!r}"
                raise GitHubError(msg)
            try:
                submitted = datetime.fromisoformat(submitted_at.replace("Z", "+00:00"))
            except ValueError as error:
                raise GitHubError("opinionated review has an invalid submission time") from error
            key = (str(actor_type), user_id)
            previous = latest.get(key)
            if previous is None or (submitted, review_id) > (previous[0], previous[1]):
                latest[key] = (submitted, review_id, value)

        current = [
            value
            for _, _, value in latest.values()
            if value.get("state") == ReviewState.APPROVED.value
            and value.get("commit_id") == head_sha
        ]
        human_approvals = sum(
            1
            for value in current
            if isinstance(value.get("user"), dict) and value["user"].get("type") == "User"
        )
        human_count = human_approvals + additional_human_identity_count
        if human_count * len(team_owners) > MAX_TEAM_MEMBERSHIP_LOOKUPS:
            raise EvidenceLimitError(
                "current human evidence and CODEOWNERS teams exceed the membership lookup budget"
            )
        verified_teams = (
            await self._verified_team_owners(
                installation_id, repository, repository_owner, team_owners
            )
            if human_count
            else frozenset()
        )
        current_bot_ids = frozenset(
            int(value["user"]["id"])
            for value in current
            if isinstance(value.get("user"), dict) and value["user"].get("type") == "Bot"
        )
        validated_apps = (
            await self._validated_apps(installation_id, organization, current_bot_ids)
            if current_bot_ids
            else {}
        )
        for value in current:
            user = _required_object(value.get("user"), "opinionated review user")
            user_id = int(value["user"]["id"])
            login = str(user["login"])
            review_id = int(value["id"])
            submitted_at = str(value["submitted_at"])
            if user.get("type") == "Bot":
                enrolled = validated_apps.get(user_id)
                if enrolled is None:
                    continue
                _, app, observed_id, observed_slug = enrolled
                if login.lower() != f"{app.slug}[bot]":
                    log.warning(
                        "enrolled_app_bot_login_mismatch",
                        configured_slug=app.slug,
                        bot_user_id=user_id,
                        observed_login=login,
                    )
                    continue
                actor = ReviewActor(
                    kind=ActorKind.APPLICATION,
                    login=login,
                    user_id=user_id,
                    app_id=observed_id,
                    app_slug=observed_slug,
                )
            elif user.get("type") == "User":
                direct_owner_eligible, aliases = await self._human_owner_evidence(
                    installation_id,
                    repository,
                    repository_owner,
                    login,
                    verified_teams,
                    direct_owners,
                )
                actor = ReviewActor(
                    kind=ActorKind.HUMAN,
                    login=login,
                    user_id=user_id,
                    owner_aliases=aliases,
                    direct_owner_eligible=direct_owner_eligible,
                )
            reviews.append(
                PullRequestReview(
                    review_id=review_id,
                    actor=actor,
                    state=ReviewState.APPROVED,
                    commit_sha=head_sha,
                    submitted_at=datetime.fromisoformat(submitted_at.replace("Z", "+00:00")),
                )
            )
        return tuple(reviews), verified_teams

    async def _evaluate_current(
        self,
        job: ClaimedJob | _CandidatePolicyScope,
        pull: dict[str, Any],
        head_sha: str,
        policy_sha: str,
        expected_changed_files: int,
        repository_policy: RepositoryPolicy,
        *,
        candidate_paths: frozenset[str] | None = None,
        read_target: RegularFileRead | None = None,
        organization_read: asyncio.Task[OrganizationPolicy] | None = None,
    ) -> _Assessment:
        if not repository_policy.enabled:
            return _Assessment(
                evaluate(
                    EvaluationInput(
                        head_sha=head_sha,
                        codeowners_text="",
                        changed_files=(),
                        organization_policy=OrganizationPolicy(),
                        repository_policy=repository_policy,
                    )
                )
            )

        if expected_changed_files >= MAX_PULL_FILES:
            return _Assessment(
                _failure(
                    "pull_request_too_large",
                    f"pull request has at least GitHub's {MAX_PULL_FILES:,}-file API limit",
                )
            )

        # The target is already pinned. Read it concurrently, but report organization
        # policy failures first and never leave a sibling request running on return.
        owners_read = asyncio.create_task(
            self._find_codeowners(
                job.installation_id, job.repository_full_name, policy_sha, read_target
            )
        )
        try:
            if organization_read is None:
                organization = await self._load_organization_policy(
                    job.installation_id,
                    job.repository_full_name,
                    job.authority_generation,
                )
            else:
                organization = await organization_read
        except OrganizationPolicyRepositoryUnavailableError as error:
            return _Assessment(_failure("organization_policy_repository_unavailable", str(error)))
        except (ValidationError, ValueError) as error:
            return _Assessment(_failure("invalid_policy", str(error)))
        else:
            codeowners = await owners_read
        finally:
            owners_read.cancel()
            await asyncio.gather(owners_read, return_exceptions=True)
        if codeowners is None:
            return _Assessment(
                _failure(
                    "codeowners_missing",
                    "enabled repository has no CODEOWNERS file in .github/, the root, or docs/",
                )
            )
        _, codeowners_text = codeowners
        parse_failure = None
        try:
            document = parse_codeowners(codeowners_text)
        except CodeownersParseError as error:
            parse_failure = invalid_codeowners_result(error)
            document = CodeownersDocument(())

        changed_path_upper_bound = expected_changed_files * 2
        built_in_policy_path_count = int(
            not self.settings.allow_insecure_changes
            and not repository_policy.allow_delegation_for_policy_file
        )
        policy_pattern_count = (
            sum(len(delegation.paths) for delegation in repository_policy.delegations)
            + len(organization.guardrails.non_delegable_paths)
            + (0 if self.settings.allow_insecure_changes else len(BUILTIN_NON_DELEGABLE_PATHS))
            + built_in_policy_path_count
        )
        if (
            changed_path_upper_bound * (len(document.rules) + policy_pattern_count)
            > MAX_PATH_MATCH_OPERATIONS
        ):
            return _Assessment(
                _failure(
                    "evaluation_complexity_exceeded",
                    "changed paths and policy patterns exceed the bounded evaluation budget",
                )
            )

        reads = [
            asyncio.create_task(
                self.github.get_pull_files(
                    job.installation_id, job.repository_full_name, job.pull_number
                )
            ),
            asyncio.create_task(
                self.github.get_reviews(
                    job.installation_id, job.repository_full_name, job.pull_number
                )
            ),
            asyncio.create_task(
                self.github.get_codeowners_errors(
                    job.installation_id, job.repository_full_name, policy_sha
                )
            ),
        ]
        try:
            try:
                file_values, review_values, github_errors = await asyncio.gather(*reads)
            except (Exception, asyncio.CancelledError):
                for read in reads:
                    read.cancel()
                await asyncio.gather(*reads, return_exceptions=True)
                raise
        except PullRequestTooLargeError as error:
            return _Assessment(_failure("evidence_limit_exceeded", str(error)))
        if len(file_values) != expected_changed_files:
            return _Assessment(
                _failure(
                    "incomplete_changed_files",
                    "GitHub's pull files response did not match pull_request.changed_files",
                )
            )
        if github_errors:
            messages = []
            for item in github_errors:
                line = item.get("line")
                message = item.get("message", "invalid CODEOWNERS entry")
                prefix = f"line {line}: " if isinstance(line, int) else ""
                messages.append(prefix + str(message))
            return _Assessment(_failure("github_codeowners_error", "; ".join(messages)))

        try:
            changed_files = self._changed_files(file_values)
            if candidate_paths is not None:
                require_reviewed_paths(candidate_paths, changed_files)
            path_owners = resolve_path_owners(document, changed_files)
            repository_owner = job.repository_full_name.split("/", 1)[0]
            direct_owners = frozenset(
                owner for _, owners in path_owners for owner in owners if "/" not in owner
            )
            team_owners = frozenset(
                owner
                for _, owners in path_owners
                for owner in owners
                if "/" in owner and owner.split("/", 1)[0].lower() == f"@{repository_owner.lower()}"
            )
            author_identity = (
                self._pull_request_author_identity(pull)
                if repository_policy.allow_author_as_codeowner
                else None
            )
            reviews, verified_teams = await self._reviews(
                job.installation_id,
                job.repository_full_name,
                review_values,
                organization,
                team_owners,
                head_sha,
                direct_owners=direct_owners,
                additional_human_identity_count=int(author_identity is not None),
            )
            author = None
            if author_identity is not None:
                author_id, author_login = author_identity
                direct_owner_eligible, aliases = await self._human_owner_evidence(
                    job.installation_id,
                    job.repository_full_name,
                    repository_owner,
                    author_login,
                    verified_teams,
                    direct_owners,
                )
                author = PullRequestAuthor(
                    login=author_login,
                    user_id=author_id,
                    owner_aliases=aliases,
                    direct_owner_eligible=direct_owner_eligible,
                )
        except MergeQueueEvidenceError as error:
            return _Assessment(_failure("candidate_paths_not_covered", str(error)))
        except EvidenceLimitError as error:
            return _Assessment(_failure("evidence_limit_exceeded", str(error)))
        except (ValidationError, ValueError) as error:
            return _Assessment(_failure("malformed_github_evidence", str(error)))
        labels = _label_names(pull)
        if parse_failure is not None:
            return _Assessment(parse_failure)
        base_ref = _required_string(
            _required_object(pull.get("base"), "base").get("ref"), "base.ref"
        )
        result = evaluate_resolved(
            EvaluationInput(
                head_sha=head_sha,
                base_ref=base_ref,
                codeowners_text=codeowners_text,
                changed_files=changed_files,
                reviews=reviews,
                author=author,
                labels=labels,
                organization_policy=organization,
                repository_policy=repository_policy,
                options=EvaluationOptions(
                    exact_head_reviews=True,
                    allow_insecure_changes=self.settings.allow_insecure_changes,
                    repository_policy_path=self.settings.policy_path,
                ),
            ),
            path_owners,
        )
        fingerprint = None
        if result.conclusion is EvaluationConclusion.SUCCESS:
            fingerprint = base_evidence_fingerprint(
                head_sha=head_sha,
                base_ref=base_ref,
                repository_policy=repository_policy,
                codeowners_text=codeowners_text,
                changed_files=changed_files,
                labels=labels,
                author_identity=author_identity,
                allow_insecure_changes=self.settings.allow_insecure_changes,
                policy_path=self.settings.policy_path,
            )
        return _Assessment(result, fingerprint)

    async def assess_merge_candidate(
        self,
        identity: MergeCandidateIdentity,
        *,
        authority_generation: int,
        rechecking: bool = False,
    ) -> MergeCandidateAssessment:
        """Evaluate the worker's bound candidate without changing work, audits or checks.

        The result is a snapshot, not a publication permit. A worker still needs
        fresh evidence and the durable revocation and authority fences.
        """
        trigger = identity.trigger
        if self.settings.is_organization_config_repository(trigger.repository):
            raise GitHubError("the organization policy repository uses native enforcement")
        if type(authority_generation) is not int or authority_generation < 0:
            raise ValueError("authority_generation must be a nonnegative integer")

        queue_state = {"rechecking": True} if rechecking else {}
        scope = _CandidatePolicyScope(
            trigger.installation_id, trigger.repository, identity.pull_number, authority_generation
        )
        pull = await self.github.get_pull(
            scope.installation_id, scope.repository_full_name, scope.pull_number
        )
        require_candidate_pull(identity, pull)
        file_count = _required_nonnegative_int(
            pull.get("changed_files"), "pull_request.changed_files"
        )
        labels = _label_names(pull)
        repository_text = await self._repository_policy_text(
            trigger.installation_id, trigger.repository, trigger.base_sha
        )
        check_author = False
        author_identity = None
        try:
            policy = (
                RepositoryPolicy()
                if repository_text is None
                else RepositoryPolicy.from_toml(repository_text)
            )
        except (ValidationError, ValueError) as error:
            result = _failure("invalid_policy", str(error))
        else:
            check_author = policy.allow_author_as_codeowner
            if check_author:
                author_identity = self._pull_request_author_identity(pull)
            candidate_paths: frozenset[str] | None = None
            if policy.enabled and file_count < MAX_PULL_FILES:
                paths = await self.github.get_candidate_changed_paths(
                    trigger.installation_id,
                    trigger.repository,
                    target_ref=trigger.base_ref,
                    target_sha=trigger.base_sha,
                    candidate_sha=trigger.head_sha,
                )
                if paths.target_sha != trigger.base_sha or paths.candidate_sha != trigger.head_sha:
                    raise GitHubError("GitHub returned paths for a different merge candidate")
                candidate_paths = paths.paths
            result = (
                await self._evaluate_current(
                    scope,
                    pull,
                    identity.pull_head_sha,
                    trigger.base_sha,
                    file_count,
                    policy,
                    candidate_paths=candidate_paths,
                )
            ).result

        observed = await self.github.get_pull(
            scope.installation_id, scope.repository_full_name, scope.pull_number
        )
        require_candidate_pull(identity, observed)
        if (
            _required_nonnegative_int(observed.get("changed_files"), "pull_request.changed_files")
            != file_count
            or _label_names(observed) != labels
            or (check_author and self._pull_request_author_identity(observed) != author_identity)
            or await self.github.get_merge_candidate(trigger, **queue_state) != identity
        ):
            raise GitHubError("pull request or merge queue entry changed during evaluation")
        return MergeCandidateAssessment(identity, result)

    async def _base_refresh_candidate(self, job: JobRequest) -> _BaseRefreshCandidate | None:
        if job.reason != "push.repository_base":
            return None
        expected = await asyncio.to_thread(self.store.base_recheck_fingerprint, job)
        if expected is None:
            return None
        pull = await self.github.get_pull(
            job.installation_id, job.repository_full_name, job.pull_number
        )
        if not _open_on_listed_head(job, pull):
            return None
        base = _required_object(pull.get("base"), "pull_request.base")
        base_ref = _required_string(base.get("ref"), "base.ref")
        count = _required_nonnegative_int(pull.get("changed_files"), "changed_files")
        if count >= MAX_PULL_FILES:
            return None
        return _BaseRefreshCandidate(job, expected, pull, base_ref, count)

    async def _matches_base_refresh(
        self,
        candidate: _BaseRefreshCandidate,
        revision: str,
        sources: Callable[[str, str], Awaitable[tuple[str | None, str | None]]],
    ) -> bool:
        job, pull = candidate.request, candidate.pull
        base_ref, count = candidate.base_ref, candidate.count
        text, codeowners = await sources(base_ref, revision)
        if text is None or codeowners is None:
            return False
        try:
            policy = RepositoryPolicy.from_toml(text)
            files = await self.github.get_pull_files(
                job.installation_id, job.repository_full_name, job.pull_number
            )
            if len(files) != count:
                return False
            author_identity = (
                self._pull_request_author_identity(pull)
                if policy.allow_author_as_codeowner
                else None
            )
            fingerprint = base_evidence_fingerprint(
                head_sha=validate_head_sha(job.head_sha_hint or ""),
                base_ref=base_ref,
                repository_policy=policy,
                codeowners_text=codeowners,
                changed_files=self._changed_files(files),
                labels=_label_names(pull),
                author_identity=author_identity,
                allow_insecure_changes=self.settings.allow_insecure_changes,
                policy_path=self.settings.policy_path,
            )
            if fingerprint != candidate.expected:
                return False
            current = await self.github.get_pull(
                job.installation_id, job.repository_full_name, job.pull_number
            )
            current_base = _required_object(current.get("base"), "base")
            current_head = _required_object(current.get("head"), "head")
            current_repository = _required_object(current_base.get("repo"), "base.repo")
            return (
                current.get("state") == "open"
                and current_head.get("sha") == job.head_sha_hint
                and current_base.get("ref") == base_ref
                and current.get("changed_files") == count
                and current_repository.get("full_name") == pull["base"]["repo"]["full_name"]
                and _label_names(current) == _label_names(pull)
                and (
                    not policy.allow_author_as_codeowner
                    or self._pull_request_author_identity(current) == author_identity
                )
            )
        except (ValidationError, ValueError, PullRequestTooLargeError):
            return False

    async def base_refresh_fingerprints(
        self,
        requests: tuple[JobRequest, ...],
        sources: Callable[[str, str], Awaitable[tuple[str | None, str | None]]],
        slots: asyncio.Semaphore,
    ) -> list[str | None | BaseException]:
        """Bracket a bounded group of independent PR proofs with fresh branch reads.

        Group by the live base, never the listing hint. Neither observation
        survives this group. Keep errors in PR order for the authority cursor.
        """

        async def prepare(job: JobRequest) -> _BaseRefreshCandidate | None:
            async with slots:
                return await self._base_refresh_candidate(job)

        async def compare(item: _BaseRefreshCandidate, revision: str) -> bool:
            async with slots:
                return await self._matches_base_refresh(item, revision, sources)

        async def branch(key: tuple[int, str, str]) -> str:
            async with slots:
                return await self.github.get_branch_head(*key)

        candidates = await asyncio.gather(
            *(prepare(job) for job in requests), return_exceptions=True
        )
        groups: dict[tuple[int, str, str], list[tuple[int, _BaseRefreshCandidate]]] = {}
        results: list[str | None | BaseException] = [None] * len(requests)
        for index, candidate in enumerate(candidates):
            if isinstance(candidate, _BaseRefreshCandidate):
                job = candidate.request
                key = (job.installation_id, job.repository_full_name, candidate.base_ref)
                groups.setdefault(key, []).append((index, candidate))
            else:
                results[index] = candidate

        async def verify(
            key: tuple[int, str, str], group: list[tuple[int, _BaseRefreshCandidate]]
        ) -> None:
            revision = await branch(key)
            matches = await asyncio.gather(
                *(compare(item, revision) for _, item in group),
                return_exceptions=True,
            )
            confirmed = []
            for (index, item), match in zip(group, matches, strict=True):
                if isinstance(match, BaseException):
                    results[index] = match
                elif match:
                    confirmed.append((index, item.expected))
            if confirmed and await branch(key) == revision:
                for index, expected in confirmed:
                    results[index] = expected

        outcomes = await asyncio.gather(
            *(verify(key, group) for key, group in groups.items()), return_exceptions=True
        )
        for group, outcome in zip(groups.values(), outcomes, strict=True):
            if isinstance(outcome, BaseException):
                for index, _ in group:
                    if results[index] is None:
                        results[index] = outcome
        return results

    async def base_refresh_failure_published(self, job: JobRequest) -> bool:
        """Report whether a base update reached a head that already shows its failure.

        The audit is read first so only a recorded failure costs GitHub
        requests. The check itself is the evidence: a visible success or an
        interim failure must take the revoke-first path. So must a pull
        request that closed or moved off the listed head, because only that
        path fences the head GitHub now reports.
        """
        if not await asyncio.to_thread(self.store.base_recheck_failure_recorded, job):
            return False
        pull = await self.github.get_pull(
            job.installation_id, job.repository_full_name, job.pull_number
        )
        if not _open_on_listed_head(job, pull):
            return False
        return await self.github.has_published_failure(
            job.installation_id,
            job.repository_full_name,
            validate_head_sha(job.head_sha_hint or ""),
            self.settings.check_name,
        )

    async def authority_followup_required(
        self,
        job: JobRequest,
        *,
        policy_present: Callable[[str], Awaitable[bool]] | None = None,
    ) -> bool:
        """Skip duplicate evaluation only when fresh evidence proves no enrollment."""
        pull = await self.github.get_pull(
            job.installation_id, job.repository_full_name, job.pull_number
        )
        head = _required_object(pull.get("head"), "pull_request.head")
        base = _required_object(pull.get("base"), "pull_request.base")
        head_sha = validate_head_sha(_required_string(head.get("sha"), "pull_request.head.sha"))
        base_ref = _required_string(base.get("ref"), "pull_request.base.ref")
        base_repository = _required_object(base.get("repo"), "pull_request.base.repo")
        canonical_repository = normalize_repository_full_name(
            _required_string(base_repository.get("full_name"), "pull_request.base.repo.full_name")
        )
        # Closed PRs may need a pending check finished. A changed head or route
        # also needs the ordinary durable path, not an enrollment shortcut.
        if (
            pull.get("state") != "open"
            or head_sha != job.head_sha_hint
            or canonical_repository != job.repository_full_name
        ):
            return True
        if await self.github.has_reconciliation_check(
            job.installation_id, job.repository_full_name, head_sha, self.settings.check_name
        ):
            return True
        if policy_present is not None:
            return await policy_present(base_ref)
        policy_sha = await self.github.get_branch_head(
            job.installation_id, job.repository_full_name, base_ref
        )
        return (
            await self._repository_policy_text(
                job.installation_id, job.repository_full_name, policy_sha
            )
            is not None
        )

    async def invalidate_for_trigger(
        self,
        job: JobRequest,
        shared_head_generation: int | None = None,
        *,
        policy_present: Callable[[str], Awaitable[bool]] | None = None,
    ) -> bool:
        """Report whether the fast path reset a check or queued a newer live head."""
        if self.settings.is_organization_config_repository(job.repository_full_name):
            return False
        pull = await self.github.get_pull(
            job.installation_id,
            job.repository_full_name,
            job.pull_number,
        )
        head = _required_object(pull.get("head"), "pull_request.head")
        base = _required_object(pull.get("base"), "pull_request.base")
        head_sha = _required_string(head.get("sha"), "pull_request.head.sha")
        base_ref = _required_string(base.get("ref"), "pull_request.base.ref")
        pull_state = _required_string(pull.get("state"), "pull_request.state")
        if pull_state not in {"open", "closed"}:
            raise GitHubError(f"GitHub returned unknown pull request state {pull_state!r}")
        if pull_state == "closed":
            # The durable evaluation finishes a known blocking check if one
            # exists. Never create or reset a check for a closed pull request.
            return False

        live_head_queued = False
        if job.head_sha_hint is not None and job.head_sha_hint != head_sha:
            # The exact webhook head remains durable in its own invalidation
            # row. Independently fence the live head instead of replacing that
            # recovery with a latest-PR-only queue row.
            await asyncio.to_thread(
                self.store.enqueue_shared_head_trigger,
                JobRequest(
                    installation_id=job.installation_id,
                    repository_full_name=job.repository_full_name,
                    pull_number=job.pull_number,
                    reason="head_changed_before_fast_invalidation",
                    head_sha_hint=head_sha,
                    work_class=job.work_class,
                    base_ref_hint=base_ref if len(base_ref) <= 255 else None,
                ),
            )
            live_head_queued = True

        if shared_head_generation is not None:
            accepted_head = validate_head_sha(job.head_sha_hint or "")
            async with self._check_write_guard(job.installation_id, accepted_head):
                if not await asyncio.to_thread(
                    self.store.shared_head_invalidation_is_pending,
                    job.installation_id,
                    job.repository_full_name,
                    accepted_head,
                    shared_head_generation,
                ):
                    return live_head_queued
                check_run_id = await self.github.existing_check_run_id(
                    job.installation_id,
                    job.repository_full_name,
                    accepted_head,
                    self.settings.check_name,
                )
                if check_run_id is None:
                    if pull_state != "open" or head_sha != accepted_head:
                        return live_head_queued
                    if policy_present is not None:
                        enrolled = await policy_present(base_ref)
                    else:
                        policy_sha = await self.github.get_branch_head(
                            job.installation_id, job.repository_full_name, base_ref
                        )
                        enrolled = (
                            await self._repository_policy_text(
                                job.installation_id, job.repository_full_name, policy_sha
                            )
                            is not None
                        )
                    if not enrolled:
                        return live_head_queued
                # The GitHub lookup can outlive this delivery generation. Do
                # not let an old handler reset a newer completed result.
                if not await asyncio.to_thread(
                    self.store.shared_head_invalidation_is_pending,
                    job.installation_id,
                    job.repository_full_name,
                    accepted_head,
                    shared_head_generation,
                ):
                    return live_head_queued
                details_url = (
                    pull.get("html_url") if isinstance(pull.get("html_url"), str) else None
                )
                if check_run_id is None:
                    await self.github.upsert_check_run(
                        job.installation_id,
                        job.repository_full_name,
                        accepted_head,
                        self.settings.check_name,
                        status="in_progress",
                        title="Re-evaluating CODEOWNER approvals",
                        summary=(
                            "New review or pull-request evidence arrived; approval is "
                            "blocked pending re-evaluation."
                        ),
                        details_url=details_url,
                        external_id=f"{job.repository_full_name}@{accepted_head}",
                    )
                else:
                    await self.github.reset_check_run(
                        job.installation_id,
                        job.repository_full_name,
                        check_run_id,
                        self.settings.check_name,
                        title="Re-evaluating CODEOWNER approvals",
                        summary=(
                            "New review or pull-request evidence arrived; approval is "
                            "blocked pending re-evaluation."
                        ),
                        details_url=details_url,
                        external_id=f"{job.repository_full_name}@{accepted_head}",
                    )
            return True

        details_url = pull.get("html_url") if isinstance(pull.get("html_url"), str) else None
        external_id = f"{job.repository_full_name}#{job.pull_number}@{head_sha}"
        title = "Re-evaluating CODEOWNER approvals"
        summary = (
            "New review or pull-request evidence arrived; approval is blocked pending "
            "re-evaluation."
        )
        # Resolve the ID under the same guard as the reset. A managed head
        # needs only one check listing, even if its policy has disappeared.
        async with self._check_write_guard(job.installation_id, head_sha):
            check_run_id = await self.github.existing_check_run_id(
                job.installation_id, job.repository_full_name, head_sha, self.settings.check_name
            )
            if check_run_id is not None:
                await self.github.reset_check_run(
                    job.installation_id,
                    job.repository_full_name,
                    check_run_id,
                    self.settings.check_name,
                    title=title,
                    summary=summary,
                    details_url=details_url,
                    external_id=external_id,
                )
                return True

        # Probe enrollment outside the lock. The upsert must look again:
        # another worker could have created the check in the meantime.
        if policy_present is not None:
            enrolled = await policy_present(base_ref)
        else:
            policy_sha = await self.github.get_branch_head(
                job.installation_id, job.repository_full_name, base_ref
            )
            enrolled = (
                await self._repository_policy_text(
                    job.installation_id, job.repository_full_name, policy_sha
                )
                is not None
            )
        if not enrolled:
            return False

        async with self._check_write_guard(job.installation_id, head_sha):
            await self.github.upsert_check_run(
                job.installation_id,
                job.repository_full_name,
                head_sha,
                self.settings.check_name,
                status="in_progress",
                title=title,
                summary=summary,
                details_url=details_url,
                external_id=external_id,
            )
        return True

    async def invalidate_shared_head(
        self,
        job: ClaimedSharedHeadInvalidation,
        lease_lost: asyncio.Event,
    ) -> None:
        """Reset and fan out one exact durable commit generation."""

        async def require_current_claim() -> None:
            if lease_lost.is_set() or not await asyncio.to_thread(
                self.store.is_current_shared_head_invalidation,
                job,
            ):
                raise SharedHeadLeaseLostError(
                    "shared-head invalidation lease or generation is no longer current"
                )

        async with self._check_write_guard(job.installation_id, job.head_sha):
            await require_current_claim()
            check_run_id = await self.github.existing_check_run_id(
                job.installation_id,
                job.repository_full_name,
                job.head_sha,
                self.settings.check_name,
            )
            await require_current_claim()
            if check_run_id is None:
                # There is no result to revoke. Evaluations rebind stale
                # same-head work before attempting any publication.
                return
            current_associated = await self._current_associated_pulls(
                job.installation_id,
                job.repository_full_name,
                job.head_sha,
                before_github_read=require_current_claim,
            )
            has_open_associated_pull = any(
                state_value == "open" and associated_sha == job.head_sha
                for state_value, associated_sha in current_associated.values()
            )
            # Recheck after the GitHub read and immediately before the only
            # mutating request. An expired lease must never reset a result
            # published by its replacement.
            await require_current_claim()
            if has_open_associated_pull:
                await self.github.reset_check_run(
                    job.installation_id,
                    job.repository_full_name,
                    check_run_id,
                    self.settings.check_name,
                    title="Re-evaluating CODEOWNER approvals",
                    summary=(
                        "Accepted evidence for this commit is awaiting durable re-evaluation."
                    ),
                    external_id=f"{job.repository_full_name}@{job.head_sha}",
                )

        for number_value, (state_value, associated_sha) in current_associated.items():
            if state_value != "open" or associated_sha != job.head_sha:
                continue
            await require_current_claim()
            current = await asyncio.to_thread(
                self.store.enqueue_for_shared_head_generation,
                JobRequest(
                    installation_id=job.installation_id,
                    repository_full_name=job.repository_full_name,
                    pull_number=number_value,
                    reason="shared_head_invalidation",
                    head_sha_hint=job.head_sha,
                    work_class=job.work_class,
                ),
                job.generation,
            )
            if not current:
                raise SharedHeadLeaseLostError(
                    "shared-head generation changed during pull-request fan-out"
                )
        await require_current_claim()

    async def _head_is_unique_to_pull(self, job: ClaimedJob, head_sha: str) -> bool:
        current_associated = await self._current_associated_pulls(
            job.installation_id,
            job.repository_full_name,
            head_sha,
        )
        open_head_pulls = {
            number_value
            for number_value, (state_value, associated_sha) in current_associated.items()
            if state_value == "open" and associated_sha == head_sha
        }
        return open_head_pulls == {job.pull_number}

    async def evaluate_job(self, job: ClaimedJob) -> bool:
        """Return whether the job reached a result or a safe terminal skip."""
        if self.settings.is_organization_config_repository(job.repository_full_name):
            return True
        with EVALUATION_SECONDS.time():
            pull = await self.github.get_pull(
                job.installation_id, job.repository_full_name, job.pull_number
            )
            head = _required_object(pull.get("head"), "pull_request.head")
            base = _required_object(pull.get("base"), "pull_request.base")
            base_repository = _required_object(base.get("repo"), "pull_request.base.repo")
            canonical_repository = normalize_repository_full_name(
                _required_string(
                    base_repository.get("full_name"), "pull_request.base.repo.full_name"
                )
            )
            if canonical_repository != job.repository_full_name:
                log.info(
                    "stale_repository_alias_discarded",
                    queued_repository=job.repository_full_name,
                    canonical_repository=canonical_repository,
                    pull_number=job.pull_number,
                )
                get_current_span().add_event("check.skipped.repository_alias")
                return True
            head_sha = _required_string(head.get("sha"), "pull_request.head.sha")
            base_sha = _required_string(base.get("sha"), "pull_request.base.sha")
            base_ref = _required_string(base.get("ref"), "pull_request.base.ref")
            pull_state = _required_string(pull.get("state"), "pull_request.state")
            if pull_state not in {"open", "closed"}:
                raise GitHubError(f"GitHub returned unknown pull request state {pull_state!r}")
            if pull_state == "closed":
                check_head = validate_head_sha(job.head_sha_hint or head_sha)
                details_url = (
                    pull.get("html_url") if isinstance(pull.get("html_url"), str) else None
                )
                await self._finish_closed_pull_check(job, check_head, details_url)
                return True

            # This hint only schedules the fence covering this PR. Every
            # authorization/publication guard still uses fresh GitHub evidence.
            if not await asyncio.to_thread(self.store.observe_evaluation_base, job, base_ref):
                return False

            if job.head_sha_hint is not None and job.head_sha_hint != head_sha:
                await asyncio.to_thread(
                    self.store.enqueue_shared_head_trigger,
                    JobRequest(
                        installation_id=job.installation_id,
                        repository_full_name=job.repository_full_name,
                        pull_number=job.pull_number,
                        reason="head_changed_before_evaluation",
                        head_sha_hint=head_sha,
                        work_class=job.work_class,
                        base_ref_hint=base_ref if len(base_ref) <= 255 else None,
                    ),
                )
                return False
            bound_job = await asyncio.to_thread(self.store.bind_claim_to_head, job, head_sha)
            if bound_job is None:
                return False
            job = bound_job

            managed_check = await self.github.has_check_run(
                job.installation_id,
                job.repository_full_name,
                head_sha,
                self.settings.check_name,
            )
            policy_sha: str | None = None
            if not managed_check:
                policy_sha = await self.github.get_branch_head(
                    job.installation_id, job.repository_full_name, base_ref
                )
                # A negative probe only skips an unenrolled head with no check.
                # Even a positive probe is not policy evidence.
                if (
                    await self.github.get_file_text(
                        job.installation_id,
                        job.repository_full_name,
                        self.settings.policy_path,
                        ref=policy_sha,
                    )
                    is None
                ):
                    get_current_span().add_event("check.skipped.unenrolled")
                    return True
            details_url = pull.get("html_url") if isinstance(pull.get("html_url"), str) else None
            external_id = f"{job.repository_full_name}#{job.pull_number}@{head_sha}"
            scheduled_recheck = job.keeps_published_check

            # Revoke any previous success before collecting mutable review and
            # label evidence. A retry remains blocking instead of leaving a
            # stale success visible while GitHub or the database is unavailable.
            async with self._check_write_guard(job.installation_id, head_sha):
                if not await asyncio.to_thread(self.store.is_current_claim, job):
                    return False
                if not await asyncio.to_thread(
                    self.store.shared_head_generation_is_current,
                    job,
                    head_sha,
                ):
                    # Another PR may have advanced this head's generation
                    # without creating a check. Preserve this enrolled job
                    # instead of completing it without an evaluation.
                    current_generation = await asyncio.to_thread(
                        self.store.shared_head_generation,
                        job.installation_id,
                        job.repository_full_name,
                        head_sha,
                    )
                    rebound = await asyncio.to_thread(
                        self.store.enqueue_for_shared_head_generation,
                        JobRequest(
                            installation_id=job.installation_id,
                            repository_full_name=job.repository_full_name,
                            pull_number=job.pull_number,
                            reason="shared_head_generation_changed",
                            head_sha_hint=head_sha,
                            work_class=job.work_class,
                            base_ref_hint=base_ref if len(base_ref) <= 255 else None,
                        ),
                        current_generation,
                    )
                    if not rebound:
                        raise SharedHeadInvalidationPendingError(
                            "shared-head generation changed while rebinding evaluation"
                        )
                    return False
                if not scheduled_recheck:
                    await self.github.upsert_check_run(
                        job.installation_id,
                        job.repository_full_name,
                        head_sha,
                        self.settings.check_name,
                        status="in_progress",
                        title="Evaluating CODEOWNER approvals",
                        summary=(
                            "A current evaluation is in progress; approval is blocked until it "
                            "completes."
                        ),
                        details_url=details_url,
                        external_id=external_id,
                    )
            if job.last_delivery_id is not None:
                await asyncio.to_thread(self.store.mark_delivery_invalidated, job.last_delivery_id)
            if not await asyncio.to_thread(
                self.store.shared_head_generation_is_publishable,
                job,
                head_sha,
            ):
                raise SharedHeadInvalidationPendingError(
                    "exact-head invalidation must complete before evaluation"
                )
            if await asyncio.to_thread(self.store.has_blocking_authority, job, base_ref):
                raise AuthorityChangePendingError(
                    "accepted authority change is still awaiting durable fan-out"
                )

            expected_changed_files = _required_nonnegative_int(
                pull.get("changed_files"), "pull_request.changed_files"
            )
            labels = _label_names(pull)
            # Only speculate for an interactive refresh of an existing check.
            # The repository decision still takes precedence over either read error.
            organization_read = None
            if (
                managed_check
                and job.work_class == "interactive"
                and not scheduled_recheck
                and expected_changed_files < MAX_PULL_FILES
            ):
                organization_read = asyncio.create_task(
                    self._load_organization_policy(
                        job.installation_id, job.repository_full_name, job.authority_generation
                    )
                )
            try:
                if policy_sha is None:
                    # Preserving rechecks retain the result while reading policy.
                    # Invalid content publishes failure; unavailable content makes
                    # the failed recheck revoke-first before its retry.
                    policy_sha = await self.github.get_branch_head(
                        job.installation_id, job.repository_full_name, base_ref
                    )
                read_target = self.github.regular_files_at(
                    job.installation_id,
                    canonical_repository,
                    policy_sha,
                    retain=CODEOWNERS_LOCATIONS,
                )
                repository_text = await read_target(self.settings.policy_path)
                try:
                    repository_policy = (
                        RepositoryPolicy()
                        if repository_text is None
                        else RepositoryPolicy.from_toml(repository_text)
                    )
                except (ValidationError, ValueError) as error:
                    assessment = _Assessment(_failure("invalid_policy", str(error)))
                else:
                    assessment = await self._evaluate_current(
                        job,
                        pull,
                        head_sha,
                        policy_sha,
                        expected_changed_files,
                        repository_policy,
                        read_target=read_target,
                        organization_read=organization_read,
                    )
            finally:
                if organization_read is not None:
                    organization_read.cancel()
                    await asyncio.gather(organization_read, return_exceptions=True)

            # Close the check-after-race window: evidence collected for an old
            # head or base is never published as current.
            current = await self.github.get_pull(
                job.installation_id, job.repository_full_name, job.pull_number
            )
            current_head = _required_object(current.get("head"), "pull_request.head")
            current_base = _required_object(current.get("base"), "pull_request.base")
            current_head_sha = _required_string(current_head.get("sha"), "pull_request.head.sha")
            current_base_sha = _required_string(current_base.get("sha"), "pull_request.base.sha")
            current_base_ref = _required_string(current_base.get("ref"), "pull_request.base.ref")
            current_state = _required_string(current.get("state"), "pull_request.state")
            if current_state not in {"open", "closed"}:
                raise GitHubError(f"GitHub returned unknown pull request state {current_state!r}")
            if current_state == "closed":
                await self._finish_closed_pull_check(job, head_sha, details_url)
                return True
            pull_changed = (
                current_head_sha != head_sha
                or current_base_sha != base_sha
                or current_base_ref != base_ref
                or _required_nonnegative_int(
                    current.get("changed_files"), "pull_request.changed_files"
                )
                != expected_changed_files
                or _label_names(current) != labels
            )
            current_policy_sha = (
                policy_sha
                if pull_changed
                else await self.github.get_branch_head(
                    job.installation_id, job.repository_full_name, base_ref
                )
            )
            if pull_changed or current_policy_sha != policy_sha:
                if (
                    scheduled_recheck
                    and current_head_sha == head_sha
                    and current_base_ref == base_ref
                    and _label_names(current) == labels
                    and (current_base_sha != base_sha or current_policy_sha != policy_sha)
                ):
                    raise BaseRecheckChangedError("target branch advanced during recheck")
                await asyncio.to_thread(
                    self.store.enqueue_shared_head_trigger,
                    JobRequest(
                        installation_id=job.installation_id,
                        repository_full_name=job.repository_full_name,
                        pull_number=job.pull_number,
                        reason="pull_request_changed_during_evaluation",
                        head_sha_hint=current_head_sha,
                        work_class=job.work_class,
                        base_ref_hint=(current_base_ref if len(current_base_ref) <= 255 else None),
                    ),
                )
                return False

            queue_admission = await self._queue_admission_target(
                job, current, base_ref=base_ref, base_sha=policy_sha, head_sha=head_sha
            )
            return await self._publish_assessment(
                job,
                _CheckPublication(head_sha, base_ref, external_id, details_url, queue_admission),
                assessment,
            )

    async def _queue_admission_target(
        self,
        job: ClaimedJob,
        pull: dict[str, Any],
        *,
        base_ref: str,
        base_sha: str,
        head_sha: str,
    ) -> QueueAdmissionTarget | None:
        if job.repository_full_name != self.settings.experimental_merge_queue_repository:
            return None
        repository_id = self.settings.experimental_merge_queue_repository_id
        assert repository_id is not None
        merge_ref_sha = (
            await self.github.get_pull_merge_ref(
                job.installation_id, job.repository_full_name, job.pull_number
            )
            if pull.get("mergeable") is True and pull.get("draft") is not True
            else None
        )
        try:
            target = bind_admission_target(
                pull,
                repository=job.repository_full_name,
                repository_id=repository_id,
                pull_number=job.pull_number,
                base_ref=base_ref,
                base_sha=base_sha,
                pull_head_sha=head_sha,
                merge_ref_sha=merge_ref_sha,
            )
        except MergeTreeEvidenceError as error:
            raise GitHubError(str(error)) from error
        if target is not None and await self.github.prove_queue_admission(
            job.installation_id, job.repository_full_name, target
        ):
            return target
        return None

    async def _publish_queue_admission(
        self, job: ClaimedJob, publication: _CheckPublication, result: EvaluationResult
    ) -> bool:
        """Publish only the test-merge status under the reviewed head's guard."""
        target = publication.queue_admission
        assert target is not None
        approved = result.conclusion is EvaluationConclusion.SUCCESS

        async def reset() -> None:
            await self._restore_blocking_after_uncertain_completion(
                job,
                publication.head_sha,
                publication.details_url,
                publication.external_id,
                queue_target=target,
            )

        try:
            await self.github.write_queue_admission_check(
                job.installation_id,
                job.repository_full_name,
                target,
                approved=approved,
                summary=result.summary,
            )
            current = await asyncio.to_thread(self.store.is_current_claim, job)
            publishable = await asyncio.to_thread(
                self.store.shared_head_generation_is_publishable, job, publication.head_sha
            )
        except (Exception, asyncio.CancelledError):
            if approved:
                await reset()
            raise
        if current and publishable:
            return True
        if approved:
            await reset()
        return False

    async def _publish_assessment(
        self, job: ClaimedJob, publication: _CheckPublication, assessment: _Assessment
    ) -> bool:
        """Publish stable evidence under the existing authority and check-write fences."""
        head_sha = publication.head_sha
        base_ref = publication.base_ref
        details_url = publication.details_url
        external_id = publication.external_id
        result = assessment.result
        # A review, label, or policy trigger can arrive without changing
        # either SHA. Never publish evidence collected before that trigger.
        title = {
            EvaluationConclusion.SUCCESS: "CODEOWNER approval requirement satisfied",
            EvaluationConclusion.FAILURE: "CODEOWNER approval required",
        }[result.conclusion]
        warning = ""
        if self.settings.allow_insecure_changes:
            warning = (
                "\n\n> **Warning:** `EXTRA_CODEOWNERS_ALLOW_INSECURE_CHANGES=true` "
                "disabled built-in non-delegable paths. Organization guardrails still apply."
            )
        # A shared installation authority guard lets normal evaluations
        # publish concurrently while ordering every final result against
        # the exclusive guard used by authority webhook acceptance.
        async with self._authority_publish_guard(job.installation_id):
            async with self._check_write_guard(job.installation_id, head_sha):
                # Check the generation while holding the same cross-process
                # writer lock used by webhook revocation. If a trigger arrived
                # before this lock, stale evidence is never published. If it
                # arrives while this lock is held, its revocation PATCH is
                # ordered after this completion, even if this process dies.
                if not await asyncio.to_thread(self.store.is_current_claim, job):
                    return False
                if not await asyncio.to_thread(
                    self.store.shared_head_generation_is_publishable,
                    job,
                    head_sha,
                ):
                    return False
                if await asyncio.to_thread(self.store.has_blocking_authority, job, base_ref):
                    raise AuthorityChangePendingError(
                        "accepted authority change arrived during evaluation"
                    )
                if (
                    result.conclusion is EvaluationConclusion.SUCCESS
                    and not await self._head_is_unique_to_pull(job, head_sha)
                ):
                    result = _failure(
                        "shared_head_commit",
                        "the head commit is shared by multiple open pull requests; push a "
                        "distinct commit before approval",
                    )
                    title = "CODEOWNER approval required"
                if not await asyncio.to_thread(
                    self.store.shared_head_generation_is_publishable,
                    job,
                    head_sha,
                ):
                    return False
                # Authoritative shared-head discovery may require many
                # GitHub reads. Fence a lease owner that expired or was
                # replaced while those reads were in flight.
                if not await asyncio.to_thread(self.store.is_current_claim, job):
                    return False
                try:
                    await self.github.upsert_check_run(
                        job.installation_id,
                        job.repository_full_name,
                        head_sha,
                        self.settings.check_name,
                        status="completed",
                        conclusion=result.conclusion.value,
                        title=title,
                        summary=result.summary + warning,
                        text=result.check_output(),
                        details_url=details_url,
                        external_id=external_id,
                        include_re_evaluate_action=True,
                        skip_if_unchanged=job.keeps_published_check,
                    )
                except asyncio.CancelledError:
                    await self._restore_blocking_after_uncertain_completion(
                        job,
                        head_sha,
                        details_url,
                        external_id,
                    )
                    raise
                except Exception:
                    await self._restore_blocking_after_uncertain_completion(
                        job,
                        head_sha,
                        details_url,
                        external_id,
                    )
                    raise
                try:
                    claim_current = await asyncio.to_thread(
                        self.store.is_current_claim,
                        job,
                    )
                    shared_head_current = await asyncio.to_thread(
                        self.store.shared_head_generation_is_publishable,
                        job,
                        head_sha,
                    )
                except asyncio.CancelledError:
                    await self._restore_blocking_after_uncertain_completion(
                        job,
                        head_sha,
                        details_url,
                        external_id,
                    )
                    raise
                except Exception:
                    await self._restore_blocking_after_uncertain_completion(
                        job,
                        head_sha,
                        details_url,
                        external_id,
                    )
                    raise
                if not claim_current or not shared_head_current:
                    # A different pull request can accept a direct trigger
                    # for this commit, or this evaluation's lease can be
                    # replaced, while the GitHub request is in flight.
                    # Restore a blocking result before releasing the shared
                    # head writer.
                    await self._restore_blocking_after_uncertain_completion(
                        job,
                        head_sha,
                        details_url,
                        external_id,
                    )
                    return False
                if (
                    publication.queue_admission is not None
                    and not await self._publish_queue_admission(job, publication, result)
                ):
                    await self._restore_blocking_after_uncertain_completion(
                        job, head_sha, details_url, external_id
                    )
                    return False

            # If a trigger committed while the completion request was in
            # flight, restore a blocking state ourselves. The shared writer
            # guard prevents this reset from overwriting a newer generation
            # that has already completed and removed its queue row.
            superseded = await asyncio.to_thread(self.store.has_superseding_job, job)
            authority_pending = await asyncio.to_thread(
                self.store.has_blocking_authority, job, base_ref
            )
            if superseded or authority_pending:
                async with self._check_write_guard(job.installation_id, head_sha):
                    superseded = await asyncio.to_thread(self.store.has_superseding_job, job)
                    authority_pending = await asyncio.to_thread(
                        self.store.has_blocking_authority, job, base_ref
                    )
                    if superseded or authority_pending:
                        if (
                            publication.queue_admission is not None
                            and result.conclusion is EvaluationConclusion.SUCCESS
                        ):
                            await self._restore_blocking_after_uncertain_completion(
                                job,
                                head_sha,
                                details_url,
                                external_id,
                                queue_target=publication.queue_admission,
                            )
                        await self.github.upsert_check_run(
                            job.installation_id,
                            job.repository_full_name,
                            head_sha,
                            self.settings.check_name,
                            status="in_progress",
                            title="Re-evaluating CODEOWNER approvals",
                            summary=(
                                "New review, pull-request, or authority evidence arrived; "
                                "approval is blocked pending re-evaluation."
                            ),
                            details_url=details_url,
                            external_id=external_id,
                        )
                        if authority_pending:
                            raise AuthorityChangePendingError(
                                "accepted authority change arrived during check publication"
                            )
                        return False

        await asyncio.to_thread(
            self.store.record_audit,
            job.repository_full_name,
            job.pull_number,
            head_sha,
            result.conclusion.value,
            {
                **result.model_dump(mode="json"),
                "base_evidence_fingerprint": assessment.base_fingerprint,
                "trigger": {
                    "reason": job.reason,
                    "delivery_id": job.last_delivery_id,
                },
            },
        )
        EVALUATIONS.labels(result.conclusion.value).inc()
        return True


def _unavailable_head_reason(job: ClaimedSharedHeadInvalidation, error: Exception) -> str | None:
    if not isinstance(error, GitHubAPIError):
        return None
    if (
        error.status_code == 404
        and error.method == "POST"
        and error.path == f"/app/installations/{job.installation_id}/access_tokens"
    ):
        return "installation_unavailable"
    if (
        error.status_code == 422
        and error.method == "GET"
        and error.path == f"/repos/{job.repository_full_name}/commits/{job.head_sha}/check-runs"
        and error.message.startswith("No commit found for SHA")
    ):
        return "commit_unavailable"
    return None


class Worker:
    """Lease and execute durable jobs until stopped."""

    def __init__(
        self,
        settings: Settings,
        store: QueueStore,
        evaluator: EvaluationService,
        owner: str,
        *,
        tracing: Tracing | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.evaluator = evaluator
        self.owner = owner
        self.tracing = tracing or Tracing(enabled=False)
        self._active_evaluations = 0

    def _slot_owner(self, lane: str, slot: int) -> str:
        """Return a distinct durable lease owner for one logical consumer."""
        # Lease owners are stored in a 128-character column. Keep enough
        # room for the lane suffix even when a caller supplied a long base.
        return f"{self.owner[:96]}:{lane}:{slot}"

    async def _run_work_attempt(
        self,
        *,
        kind: Literal["authority", "evaluation", "invalidation"],
        work_class: str,
        private_attributes: dict[str, int | str],
        operation: Callable[[], Awaitable[str]],
        producer_trace_context: TrustedTraceContext | None = None,
        authority_key: str = "",
    ) -> str:
        """Trace and measure one durable attempt without high-cardinality metrics.

        The durable queue remains the coordination point across replicas. The
        private trace attributes make one sampled attempt diagnosable, while
        Prometheus receives only fixed class and outcome labels.
        """
        started = time.perf_counter()
        outcome = "failed"
        with (
            request_lane(work_class),
            self.tracing.span(
                f"worker.{kind}",
                attributes={
                    "queue.kind": kind,
                    "queue.work_class": work_class,
                    "queue.producer_trace_linked": producer_trace_context is not None,
                    **({"queue.authority_attempt": authority_key} if authority_key else {}),
                },
                private_attributes=private_attributes,
                links=(producer_trace_context,) if producer_trace_context is not None else (),
                root=True,
            ) as attempt_span,
        ):
            if kind == "evaluation":
                self._active_evaluations += 1
            try:
                outcome = await operation()
                return outcome
            except asyncio.CancelledError:
                outcome = "cancelled"
                raise
            finally:
                if kind == "evaluation":
                    self._active_evaluations -= 1
                attempt_span.set_attribute("queue.outcome", outcome)
                WORK_ATTEMPTS.labels(kind, work_class, outcome).inc()
                WORK_ATTEMPT_SECONDS.labels(kind, work_class, outcome).observe(
                    time.perf_counter() - started
                )

    async def _renew_shared_head_lease(
        self,
        job: ClaimedSharedHeadInvalidation,
        done: asyncio.Event,
        lost: asyncio.Event,
    ) -> None:
        """Keep exact-head work owned without reviving an expired lease."""
        interval = max(1.0, self.settings.worker_lease_seconds / 3)
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), interval)
                return
            except TimeoutError:
                pass
            try:
                renewed = await asyncio.to_thread(
                    self.store.renew_shared_head_invalidation,
                    job,
                    self.settings.worker_lease_seconds,
                )
            except Exception:
                log.exception(
                    "shared_head_invalidation_lease_renewal_failed",
                    installation_id=job.installation_id,
                    repository=job.repository_full_name,
                )
                lost.set()
                return
            if not renewed:
                log.warning(
                    "shared_head_invalidation_lease_lost",
                    installation_id=job.installation_id,
                    repository=job.repository_full_name,
                    generation=job.generation,
                )
                lost.set()
                return

    async def _process_shared_head(
        self,
        job: ClaimedSharedHeadInvalidation,
    ) -> str:
        # Measure time spent ready for this attempt, not age since the
        # generation was first accepted. Retries retain requested_at, so using
        # it here would turn one delayed job into repeated, misleading SLO
        # samples.
        QUEUE_WAIT_SECONDS.labels("invalidation", job.work_class).observe(
            max(0.0, (datetime.now(UTC) - _as_utc(job.available_at)).total_seconds())
        )
        done = asyncio.Event()
        lost = asyncio.Event()
        heartbeat = asyncio.create_task(
            self._renew_shared_head_lease(job, done, lost),
            name=(f"shared-head-lease-{job.installation_id}-{job.head_sha[:12]}-{job.generation}"),
        )
        try:
            await self.evaluator.invalidate_shared_head(job, lost)
        except SharedHeadLeaseLostError:
            SHARED_HEAD_INVALIDATIONS.labels("superseded").inc()
            log.info(
                "shared_head_invalidation_superseded",
                installation_id=job.installation_id,
                repository=job.repository_full_name,
                generation=job.generation,
            )
            return "superseded"
        except RecoveryBudgetDeferredError as error:
            updated = await asyncio.to_thread(
                self.store.defer_shared_head_invalidation,
                job,
                str(error),
                error.retry_after_seconds,
            )
            outcome = "budget_deferred" if updated else "superseded"
            SHARED_HEAD_INVALIDATIONS.labels(outcome).inc()
            return outcome
        except GitHubRateLimitError as error:
            await error.persist_backpressure(self.store, job.installation_id)
            updated = await asyncio.to_thread(
                self.store.defer_shared_head_invalidation,
                job,
                str(error),
                error.retry_after_seconds,
            )
            outcome = "rate_limited" if updated else "superseded"
            SHARED_HEAD_INVALIDATIONS.labels(outcome).inc()
            return outcome
        except asyncio.CancelledError:
            raise
        except Exception as error:
            reason = _unavailable_head_reason(job, error)
            retry_max = self.settings.worker_retry_max_seconds
            if reason:
                # Same exponential ramp, but repeated missing targets can sleep longer.
                # Advancing the generation clears both the delay and the attempt count.
                retry_max = max(retry_max, self.settings.authority_inaccessible_retry_max_seconds)
                log.warning(
                    "shared_head_invalidation_unavailable",
                    reason=reason,
                    installation_id=job.installation_id,
                    repository=job.repository_full_name,
                    generation=job.generation,
                    attempt=job.attempts,
                    retry_max_seconds=retry_max,
                )
            else:
                log.exception(
                    "shared_head_invalidation_failed",
                    installation_id=job.installation_id,
                    repository=job.repository_full_name,
                    generation=job.generation,
                    attempt=job.attempts,
                )
            updated = await asyncio.to_thread(
                self.store.fail_shared_head_invalidation,
                job,
                str(error),
                retry_max,
            )
            outcome = "failed" if updated else "superseded"
            SHARED_HEAD_INVALIDATIONS.labels(outcome).inc()
            return outcome
        else:
            completed = False
            if not lost.is_set():
                completed = await asyncio.to_thread(
                    self.store.complete_shared_head_invalidation,
                    job,
                )
            outcome = "completed" if completed else "superseded"
            SHARED_HEAD_INVALIDATIONS.labels(outcome).inc()
            if completed:
                log.info(
                    "shared_head_invalidation_completed",
                    installation_id=job.installation_id,
                    repository=job.repository_full_name,
                    generation=job.generation,
                )
            return outcome
        finally:
            done.set()
            await asyncio.gather(heartbeat)

    async def _renew_lease(self, job: ClaimedJob, done: asyncio.Event) -> None:
        """Keep a live evaluation fenced to this worker until it finishes."""
        interval = max(1.0, self.settings.worker_lease_seconds / 3)
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), interval)
                return
            except TimeoutError:
                pass
            try:
                renewed = await asyncio.to_thread(
                    self.store.renew_claim,
                    job,
                    self.settings.worker_lease_seconds,
                )
            except Exception:
                log.exception(
                    "evaluation_lease_renewal_failed",
                    repository=job.repository_full_name,
                    pull_number=job.pull_number,
                )
                return
            if not renewed:
                log.warning(
                    "evaluation_lease_lost",
                    repository=job.repository_full_name,
                    pull_number=job.pull_number,
                    generation=job.generation,
                )
                return

    async def _process(
        self,
        job: ClaimedJob,
        owner: str | None = None,
        slot: int | None = None,
    ) -> str:
        owner = self.owner if owner is None else owner
        # See _process_shared_head: this histogram represents queue scheduling
        # for each ready attempt rather than accumulated retry backoff.
        QUEUE_WAIT_SECONDS.labels("evaluation", job.work_class).observe(
            max(0.0, (datetime.now(UTC) - _as_utc(job.available_at)).total_seconds())
        )
        if job.received_at is not None:
            span = get_current_span()
            now = datetime.now(UTC)
            span.set_attribute(
                "queue.delivery_age_seconds",
                max(0.0, (now - _as_utc(job.received_at)).total_seconds()),
            )
            span.set_attribute(
                "queue.available_age_seconds",
                max(0.0, (now - _as_utc(job.available_at)).total_seconds()),
            )
            span.set_attribute("queue.attempt", job.attempts)
        log.info(
            "evaluation_started",
            slot=slot,
            work_class=job.work_class,
            job_id=job.id,
            repository=job.repository_full_name,
            pull_number=job.pull_number,
            head_sha=job.head_sha_hint,
            generation=job.generation,
            last_delivery_id=job.last_delivery_id,
            reason=job.reason,
        )
        done = asyncio.Event()
        heartbeat = asyncio.create_task(self._renew_lease(job, done), name=f"job-lease-{job.id}")
        try:
            terminal = await self.evaluator.evaluate_job(job)
        except RecoveryBudgetDeferredError as error:
            await asyncio.to_thread(
                self.store.defer,
                job,
                owner,
                str(error),
                error.retry_after_seconds,
                scheduled_recheck_limit_seconds=self.settings.reconcile_recheck_seconds,
            )
            return "budget_deferred"
        except GitHubRateLimitError as error:
            await error.persist_backpressure(self.store, job.installation_id)
            log.warning(
                "evaluation_rate_limited",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
                retry_after_seconds=error.retry_after_seconds,
            )
            await asyncio.to_thread(
                self.store.defer,
                job,
                owner,
                str(error),
                error.retry_after_seconds,
                scheduled_recheck_limit_seconds=self.settings.reconcile_recheck_seconds,
            )
            return "rate_limited"
        except (AuthorityChangePendingError, BaseRecheckChangedError) as error:
            log.info(
                "evaluation_deferred_for_authority",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
            )
            await asyncio.to_thread(
                self.store.defer,
                job,
                owner,
                str(error),
                max(5, int(self.settings.worker_poll_seconds * 10)),
                # Base-push discovery may retain the result. Don't let a
                # repeatedly deferred recheck extend its original deadline.
                scheduled_recheck_limit_seconds=self.settings.reconcile_recheck_seconds,
            )
            return "authority_deferred"
        except SharedHeadInvalidationPendingError as error:
            log.info(
                "evaluation_deferred_for_shared_head_invalidation",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
            )
            await asyncio.to_thread(
                self.store.defer,
                job,
                owner,
                str(error),
                max(1, int(self.settings.worker_poll_seconds * 2)),
                # A pending exact-head invalidation already resets the check.
                scheduled_recheck_limit_seconds=None,
            )
            return "invalidation_deferred"
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.exception(
                "evaluation_failed",
                repository=job.repository_full_name,
                pull_number=job.pull_number,
                attempt=job.attempts,
                delivery_id=job.last_delivery_id,
            )
            await asyncio.to_thread(
                self.store.fail,
                job,
                owner,
                str(error),
                self.settings.worker_retry_max_seconds,
            )
            return "failed"
        else:
            try:
                completed = terminal and await asyncio.to_thread(self.store.complete, job, owner)
            except Exception:
                # A Check Run can be correct while a database outage prevents
                # the durable acknowledgment. Do not claim completion in logs
                # or metrics: a later lease holder must retry the work.
                log.exception(
                    "evaluation_completion_persistence_failed",
                    job_id=job.id,
                    work_class=job.work_class,
                    repository=job.repository_full_name,
                    pull_number=job.pull_number,
                    generation=job.generation,
                )
                raise
            if not completed:
                log.info(
                    "evaluation_completion_superseded",
                    job_id=job.id,
                    work_class=job.work_class,
                    repository=job.repository_full_name,
                    pull_number=job.pull_number,
                    generation=job.generation,
                )
                return "superseded"
            completed_at = datetime.now(UTC)
            accepted_age_seconds = max(
                0.0, (completed_at - _as_utc(job.requested_at)).total_seconds()
            )
            WEBHOOK_TO_CHECK_COMPLETION_SECONDS.labels(job.work_class).observe(accepted_age_seconds)
            log.info(
                "evaluation_completed",
                job_id=job.id,
                work_class=job.work_class,
                repository=job.repository_full_name,
                pull_number=job.pull_number,
                head_sha=job.head_sha_hint,
                generation=job.generation,
                last_delivery_id=job.last_delivery_id,
                accepted_age_seconds=accepted_age_seconds,
            )
            return "completed"
        finally:
            done.set()
            await asyncio.gather(heartbeat)

    async def _renew_authority_lease(self, job: ClaimedAuthorityJob, done: asyncio.Event) -> None:
        interval = max(1.0, self.settings.worker_lease_seconds / 3)
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), interval)
                return
            except TimeoutError:
                pass
            renewed = await asyncio.to_thread(
                self.store.renew_authority_claim,
                job,
                self.settings.worker_lease_seconds,
            )
            if not renewed:
                log.warning(
                    "authority_lease_lost",
                    installation_id=job.installation_id,
                    scope=job.repository_full_name or "installation",
                )
                return

    async def _authority_repository_absent(self, job: ClaimedAuthorityJob) -> bool:
        if job.repository_full_name is None:
            raise GitHubError("repository membership check requires a repository scope")
        next_page = job.membership_next_page
        expected_total = job.membership_expected_total
        while next_page:
            try:
                page = await self.evaluator.github.list_installation_repository_page(
                    job.installation_id, page=next_page, expected_total=expected_total
                )
            except InstallationRepositoriesChangedError:
                await asyncio.to_thread(
                    self.store.advance_authority_membership_page,
                    job,
                    next_page=1,
                    expected_total=None,
                )
                raise
            repositories = _reconciliation_repositories(page.repositories)
            if any(name == job.repository_full_name for name, _archived in repositories):
                return False
            if not await asyncio.to_thread(
                self.store.advance_authority_membership_page,
                job,
                next_page=page.next_page,
                expected_total=page.total_count,
            ):
                raise GitHubError("repository membership corroboration claim was superseded")
            next_page = page.next_page
            expected_total = page.total_count
        if await self.evaluator.github.installation_includes_repository(
            job.installation_id, job.repository_full_name, refresh=True
        ):
            return False
        log.info(
            "authority_repository_no_longer_installed",
            installation_id=job.installation_id,
            repository=job.repository_full_name,
            generation=job.generation,
            reason=job.reason,
        )
        return True

    async def _execute_authority(self, job: ClaimedAuthorityJob) -> None:
        # A fence blocking a direct event or promoted revocation retry may use
        # the reserve. Recheck the durable queue on every attempt and replica.
        direct = await asyncio.to_thread(self.store.authority_has_direct_waiter, job)
        with request_lane("authority" if direct else "recovery", direct_discovery=direct):
            await self._discover_authority(job)

    async def _discover_authority(self, job: ClaimedAuthorityJob) -> None:
        if job.repository_full_name is None:
            next_page = job.listing_next_page
            expected_total = job.listing_expected_total
            while next_page:
                try:
                    installation_page = (
                        await self.evaluator.github.list_installation_repository_page(
                            job.installation_id, page=next_page, expected_total=expected_total
                        )
                    )
                except InstallationRepositoriesChangedError:
                    # A changed population needs a new enumeration, not a
                    # permanent retry against an obsolete total. Existing child
                    # fences remain blocking and retain their own progress.
                    await asyncio.to_thread(
                        self.store.advance_installation_authority_page,
                        job,
                        [],
                        next_page=1,
                        expected_total=None,
                    )
                    raise
                children = [
                    AuthorityRequest(job.installation_id, full_name, None, job.reason)
                    for full_name, archived in _reconciliation_repositories(
                        installation_page.repositories
                    )
                    if not archived
                    and not self.settings.is_organization_config_repository(full_name)
                ]
                # Children and parent progress commit together. A crash can
                # replay the HTTP page, but cannot replay its committed children.
                current = await asyncio.to_thread(
                    self.store.advance_installation_authority_page,
                    job,
                    children,
                    next_page=installation_page.next_page,
                    expected_total=installation_page.total_count,
                )
                if not current:
                    return
                next_page = installation_page.next_page
                expected_total = installation_page.total_count
            return

        full_name = job.repository_full_name
        try:
            # Public repositories can remain readable outside the installation.
            # Check current membership before queuing any authority follow-up.
            if not await self.evaluator.github.installation_includes_repository(
                job.installation_id, full_name, refresh=True
            ):
                if await self._authority_repository_absent(job):
                    return
                raise GitHubError("repository authority membership evidence is inconsistent")
            if job.reason == "installation_repositories.added":
                current_name, archived = _reconciliation_repository(
                    await self.evaluator.github.get_repository(job.installation_id, full_name)
                )
                if current_name != full_name:
                    raise GitHubError("repository addition metadata changed its full name")
                if archived:
                    log.info(
                        "authority_addition_archived",
                        installation_id=job.installation_id,
                        repository=full_name,
                        generation=job.generation,
                    )
                    return
        except GitHubAPIError as error:
            if error.status_code not in {301, 308, 404, 410}:
                raise
            # Organization events can name repositories outside the selected
            # installation, and queued routes can outlive access or a rename.
            # An error alone is not proof of absence: require complete current
            # membership before retiring this authority generation.
            if not await self._authority_repository_absent(job):
                raise
            return
        handled = dict(job.handled_pull_fingerprints)
        target_base_refs = dict(job.target_base_refs)

        semaphore = asyncio.Semaphore(self.settings.authority_fanout_concurrency)
        policies: dict[str, bool] = {}
        policy_errors: dict[str, Exception] = {}
        policy_locks: dict[str, asyncio.Lock] = {}
        base_sources: OrderedDict[tuple[str, str], tuple[str | None, str | None] | Exception] = (
            OrderedDict()
        )
        source_lock = asyncio.Lock()

        async def preserving_sources(base_ref: str, revision: str) -> tuple[str | None, str | None]:
            key = (base_ref, revision)
            async with source_lock:
                if key not in base_sources:
                    try:
                        text, owners, errors = await asyncio.gather(
                            self.evaluator._repository_policy_text(
                                job.installation_id, full_name, revision
                            ),
                            self.evaluator._find_codeowners(
                                job.installation_id, full_name, revision
                            ),
                            self.evaluator.github.get_codeowners_errors(
                                job.installation_id, full_name, revision
                            ),
                        )
                        base_sources[key] = (text, None if owners is None or errors else owners[1])
                    except Exception as error:
                        base_sources[key] = error
                    if len(base_sources) > 4:
                        base_sources.popitem(last=False)
                base_sources.move_to_end(key)
                value = base_sources[key]
                if isinstance(value, Exception):
                    raise value.with_traceback(None)
                return value

        async def policy_present(base_ref: str) -> bool:
            # Share one current branch/policy observation only within this
            # attempt. A retry or later event must observe the branch again.
            async with policy_locks.setdefault(base_ref, asyncio.Lock()):
                if base_ref in policy_errors:
                    # Reusing the exception must not accumulate one traceback
                    # per PR and make formatting the shared failure quadratic.
                    raise policy_errors[base_ref].with_traceback(None)
                if base_ref not in policies:
                    try:
                        sha = await self.evaluator.github.get_branch_head(
                            job.installation_id, full_name, base_ref
                        )
                        policies[base_ref] = (
                            await self.evaluator._repository_policy_text(
                                job.installation_id, full_name, sha
                            )
                            is not None
                        )
                    except Exception as error:
                        policy_errors[base_ref] = error
                        raise
                return policies[base_ref]

        async def revoke(request: JobRequest, proof: str | None | BaseException = None) -> None:
            async with semaphore:
                try:
                    fingerprint = None
                    failure_published = False
                    if request.reason == "push.repository_base":
                        try:
                            if isinstance(proof, BaseException):
                                raise proof.with_traceback(None)
                            fingerprint = proof
                            if fingerprint is None:
                                failure_published = (
                                    await self.evaluator.base_refresh_failure_published(request)
                                )
                        except (GitHubRateLimitError, RecoveryBudgetDeferredError):
                            raise
                        except (GitHubError, ValueError):
                            # Failed preflight is not permission to retain a
                            # result. Still try the normal fast revocation.
                            pass
                    # A matching fingerprint required a fresh policy, and a
                    # published failure required a fresh managed check. Either
                    # proves enrollment without repeating pull and check reads.
                    if (
                        fingerprint is None
                        and not failure_published
                        and not await self.evaluator.authority_followup_required(
                            request, policy_present=policy_present
                        )
                    ):
                        log.debug(
                            "authority_unenrolled_skipped",
                            repository=request.repository_full_name,
                            pull_number=request.pull_number,
                        )
                        return
                    # Queue before revocation, which may discover a newer head.
                    if request.reason == "push.repository_base":
                        if await asyncio.to_thread(
                            self.store.enqueue_base_recheck,
                            request,
                            self.settings.reconcile_recheck_seconds,
                            fingerprint=fingerprint,
                            failure_published=failure_published,
                        ):
                            return
                    else:
                        await asyncio.to_thread(self.store.enqueue, request)
                    with request_lane("authority"):
                        await self.evaluator.invalidate_for_trigger(
                            replace(request, work_class="interactive"),
                            policy_present=policy_present,
                        )
                except RecoveryBudgetDeferredError:
                    # The repository fence is the retry record. A local pause
                    # is not evidence of failed revocation or provider backoff.
                    raise
                except GitHubRateLimitError:
                    try:
                        await asyncio.to_thread(
                            self.store.enqueue, replace(request, work_class="interactive")
                        )
                    except Exception:
                        log.exception(
                            "authority_rate_limited_promotion_failed",
                            repository=request.repository_full_name,
                            pull_number=request.pull_number,
                        )
                    raise
                except Exception:
                    # A failed revocation must not wait for the recovery
                    # reserve. Promote its durable retry; successful fan-out
                    # evaluations stay in the bounded background lane.
                    await asyncio.to_thread(
                        self.store.enqueue, replace(request, work_class="interactive")
                    )
                    log.exception(
                        "authority_fast_revocation_deferred",
                        repository=request.repository_full_name,
                        pull_number=request.pull_number,
                        reason=job.reason,
                    )

        async def refresh(wave: tuple[JobRequest, ...]) -> list[None | BaseException]:
            proofs = await self.evaluator.base_refresh_fingerprints(
                wave, preserving_sources, semaphore
            )
            return await asyncio.gather(
                *(revoke(req, proof) for req, proof in zip(wave, proofs, strict=True)),
                return_exceptions=True,
            )

        next_page = job.listing_next_page
        last_number = job.listing_last_number
        completed_number = job.pull_cursor_number
        branch_pulls = await self._authority_branch_pulls(job, full_name, target_base_refs)
        while next_page:
            if branch_pulls is not None:
                # The branch listings stand in for the repository listing as
                # its only page, so the checkpoints below treat them that way.
                page = AuthorityPullPage(branch_pulls, next_page=0, last_number=last_number)
            else:
                try:
                    page = await self.evaluator.github.list_authority_pull_page(
                        job.installation_id, full_name, page=next_page, after_number=last_number
                    )
                except GitHubAPIError as error:
                    if error.status_code not in {301, 308, 404, 410}:
                        raise
                    if not await self._authority_repository_absent(job):
                        raise
                    return

            requests: list[JobRequest] = []
            observations: dict[int, str] = {}
            for pull in page.pulls:
                number = pull.get("number")
                head = pull.get("head")
                base = pull.get("base")
                if not isinstance(number, int) or isinstance(number, bool):
                    raise GitHubError("open pull response omitted its number")
                if not isinstance(head, dict) or not isinstance(head.get("sha"), str):
                    raise GitHubError("open pull response omitted its head SHA")
                if job.base_ref is not None or target_base_refs:
                    if not isinstance(base, dict) or not isinstance(base.get("ref"), str):
                        raise GitHubError("open pull response omitted its base ref")
                    if job.base_ref is not None and base["ref"] != job.base_ref:
                        continue
                    if target_base_refs and base["ref"] not in target_base_refs:
                        continue
                observations[number] = hashlib.sha256(
                    json.dumps(
                        [
                            number,
                            head["sha"],
                            base.get("ref") if isinstance(base, dict) else None,
                            pull.get("updated_at"),
                        ],
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest()
                if handled.get(str(number)) == observations[number]:
                    continue
                requests.append(
                    JobRequest(
                        installation_id=job.installation_id,
                        repository_full_name=full_name,
                        pull_number=number,
                        reason=(
                            target_base_refs.get(base["ref"], job.reason)
                            if target_base_refs and isinstance(base, dict)
                            else job.reason
                        ),
                        head_sha_hint=str(head["sha"]),
                        work_class="recovery",
                        base_ref_hint=(
                            base["ref"]
                            if isinstance(base, dict)
                            and isinstance(base.get("ref"), str)
                            and 0 < len(base["ref"]) <= 255
                            else None
                        ),
                    )
                )
            observed_keys = {str(number) for number in observations}
            handled = {key: value for key, value in handled.items() if key in observed_keys}
            batch = sorted(requests, key=lambda request: request.pull_number)
            outcomes: list[None | BaseException] = []
            if any(request.reason == "push.repository_base" for request in batch):
                # Pipeline a few groups so one slow proof doesn't idle other
                # slots. All phases share the same per-pass concurrency bound.
                waves = batched(batch, self.settings.authority_fanout_concurrency)
                for window in batched(waves, 3):
                    for result in await asyncio.gather(*(refresh(wave) for wave in window)):
                        outcomes.extend(result)
                    if any(isinstance(outcome, BaseException) for outcome in outcomes):
                        break
            else:
                outcomes = await asyncio.gather(
                    *(revoke(request) for request in batch), return_exceptions=True
                )
            # Only checkpoint the successful contiguous prefix: later tasks
            # can finish first, but must never hide an earlier deferred PR.
            prefix_number = 0
            for request, outcome in zip(batch, outcomes, strict=True):
                if isinstance(outcome, BaseException):
                    break
                prefix_number = request.pull_number
                handled[str(request.pull_number)] = observations[request.pull_number]
            if prefix_number and not await asyncio.to_thread(
                self.store.advance_authority_cursor, job, prefix_number, handled
            ):
                raise GitHubError("authority discovery lost its claim before checkpointing")
            rate_limits = [
                outcome for outcome in outcomes if isinstance(outcome, GitHubRateLimitError)
            ]
            if rate_limits:
                global_limits = [error for error in rate_limits if error.global_scope]
                if global_limits:
                    global_error = max(
                        global_limits,
                        key=lambda error: error.retry_after_seconds,
                    )
                    # The job's own retry can use the longest observed delay,
                    # but a shorter App-wide secondary limit must still stop
                    # other installations and pods immediately.
                    await global_error.persist_backpressure(self.store, None)
                raise max(rate_limits, key=lambda error: error.retry_after_seconds)
            for outcome in outcomes:
                if isinstance(outcome, BaseException):
                    raise outcome

            completed_number = max(completed_number, prefix_number)
            # Every record on this page was validated before any work ran, and
            # all required work is now handled or durably handed off. Even an
            # all-closed page must checkpoint so history can span quota windows.
            if not await asyncio.to_thread(
                self.store.advance_authority_cursor,
                job,
                completed_number,
                {},
                listing_next_page=page.next_page,
                listing_last_number=page.last_number,
            ):
                raise GitHubError("authority discovery lost its claim before page checkpointing")
            handled.clear()
            next_page = page.next_page
            last_number = page.last_number

    async def _authority_branch_pulls(
        self,
        job: ClaimedAuthorityJob,
        full_name: str,
        target_base_refs: Mapping[str, str],
    ) -> list[dict[str, Any]] | None:
        """Read a targeted pass's open pull requests with one request per branch.

        ``None`` selects the repository listing, or reads nothing when the
        listing is already finished. A failed or incomplete branch listing is
        never read as "no pull requests". Rate limits propagate, so the pass is
        deferred instead of spending a repository listing.
        """
        if not job.listing_next_page:
            return None
        if (
            not target_base_refs
            or job.base_ref is not None
            or len(target_base_refs) > self.settings.authority_branch_listing_max_branches
            or job.listing_next_page != 1
            or job.listing_last_number != 0
            # After any failed attempt, read the listing that has no new
            # failure modes, so a fault in branch listings alone can't hold
            # the fence. A deferral doesn't count as a failed attempt.
            or job.attempts > 1
            or not all(authority_branch_filter_is_exact(ref) for ref in target_base_refs)
        ):
            AUTHORITY_PULL_LISTINGS.labels("repository").inc()
            return None
        pulls: list[dict[str, Any]] = []
        usable = True
        try:
            for base_ref in sorted(target_base_refs):
                branch = await self.evaluator.github.list_authority_branch_pulls(
                    job.installation_id, full_name, base_ref
                )
                # Together the branch listings stand in for one page, so they
                # hold no more pull requests than a page does.
                if branch is None or len(pulls) + len(branch) > AUTHORITY_PAGE_SIZE:
                    usable = False
                    break
                pulls.extend(branch)
        except GitHubError as error:
            status_code = error.status_code if isinstance(error, GitHubAPIError) else None
            if (
                isinstance(error, (GitHubRateLimitError, GitHubBackpressureWriteError))
                or status_code in {401, 403, 429}
                or (status_code is not None and status_code >= 500)
            ):
                # The repository listing would spend more of the same limit or
                # meet the same refusal or outage. Let the attempt end as it
                # would have.
                raise
            log.warning(
                "authority_branch_listing_failed",
                installation_id=job.installation_id,
                repository=full_name,
                branches=len(target_base_refs),
                error_type=type(error).__name__,
                status_code=status_code,
            )
            usable = False
        # A pull request in two branch listings was retargeted between them.
        if not usable or len({pull["number"] for pull in pulls}) != len(pulls):
            AUTHORITY_PULL_LISTINGS.labels("repository_fallback").inc()
            return None
        AUTHORITY_PULL_LISTINGS.labels("branch").inc()
        return pulls

    async def _process_authority(
        self,
        job: ClaimedAuthorityJob,
        owner: str | None = None,
    ) -> str:
        owner = self.owner if owner is None else owner
        done = asyncio.Event()
        heartbeat = asyncio.create_task(
            self._renew_authority_lease(job, done),
            name=f"authority-lease-{job.id}",
        )
        try:
            await self._execute_authority(job)
        except RecoveryBudgetDeferredError as error:
            await asyncio.to_thread(
                self.store.defer_authority,
                job,
                owner,
                str(error),
                error.retry_after_seconds,
                # A waiter can lift a background pause, but not the floor
                # that already applies to discovery on behalf of that waiter.
                preserve_direct_wakeup=not isinstance(error, ProviderQuotaExhaustedError)
                and error.reason != "interactive_reserve",
            )
            log.info(
                "authority_discovery_deferred_for_recovery_budget",
                installation_id=job.installation_id,
                scope=job.repository_full_name or "installation",
                retry_after_seconds=error.retry_after_seconds,
                budget_deferred_reason=error.reason,
                provider_quota_exhausted=isinstance(error, ProviderQuotaExhaustedError),
            )
            return "budget_deferred"
        except GitHubRateLimitError as error:
            await error.persist_backpressure(self.store, job.installation_id)
            await asyncio.to_thread(
                self.store.defer_authority,
                job,
                owner,
                str(error),
                error.retry_after_seconds,
            )
            log.info(
                "authority_discovery_deferred_for_provider_rate_limit",
                installation_id=job.installation_id,
                scope=job.repository_full_name or "installation",
                retry_after_seconds=error.retry_after_seconds,
                global_scope=error.global_scope,
                provider_quota_exhausted=isinstance(error.__cause__, ProviderQuotaExhaustedError),
            )
            return "rate_limited"
        except asyncio.CancelledError:
            raise
        except GitHubAPIError as error:
            # An inaccessible repository remains fenced unless complete
            # membership evidence proves it is outside the installation.
            # Retry unresolved cases on an hours-scale cadence; a new event
            # still wakes the same row immediately.
            retry_max = (
                self.settings.authority_inaccessible_retry_max_seconds
                if error.status_code in {404, 410}
                else self.settings.worker_retry_max_seconds
            )
            log.warning(
                "authority_fanout_api_failure",
                installation_id=job.installation_id,
                scope=job.repository_full_name or "installation",
                status_code=error.status_code,
                retry_max_seconds=retry_max,
            )
            await asyncio.to_thread(
                self.store.fail_authority,
                job,
                owner,
                str(error),
                retry_max,
                300 if error.status_code in {404, 410} else 1,
            )
            return "inaccessible" if error.status_code in {404, 410} else "failed"
        except Exception as error:
            log.exception(
                "authority_fanout_failed",
                installation_id=job.installation_id,
                scope=job.repository_full_name or "installation",
                reason=job.reason,
            )
            await asyncio.to_thread(
                self.store.fail_authority,
                job,
                owner,
                str(error),
                self.settings.worker_retry_max_seconds,
            )
            return "failed"
        else:
            try:
                completed = await asyncio.to_thread(self.store.complete_authority, job, owner)
            except Exception:
                log.exception(
                    "authority_completion_persistence_failed",
                    authority_job_id=job.id,
                    installation_id=job.installation_id,
                    scope=job.repository_full_name or "installation",
                    generation=job.generation,
                )
                raise
            if not completed:
                log.info(
                    "authority_completion_superseded",
                    authority_job_id=job.id,
                    installation_id=job.installation_id,
                    scope=job.repository_full_name or "installation",
                    generation=job.generation,
                )
                return "superseded"
            log.info(
                "authority_fanout_completed",
                authority_job_id=job.id,
                installation_id=job.installation_id,
                scope=job.repository_full_name or "installation",
                generation=job.generation,
            )
            return "completed"
        finally:
            done.set()
            await asyncio.gather(heartbeat)

    async def _wait_for_work(self, stop: asyncio.Event, changed: asyncio.Event) -> None:
        """Sleep between empty durable claims without delaying shutdown."""
        if stop.is_set() or changed.is_set():
            return
        waits = [asyncio.create_task(event.wait()) for event in (stop, changed)]
        try:
            await asyncio.wait(
                waits,
                timeout=self.settings.worker_poll_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for wait in waits:
                wait.cancel()
            await asyncio.gather(*waits, return_exceptions=True)

    async def _run_invalidation_slot(
        self,
        stop: asyncio.Event,
        slot: int,
        *,
        recovery_first: bool,
    ) -> None:
        """Run one exact-head lane with guaranteed capacity for its first class."""
        owner = self._slot_owner("invalidation", slot)
        classes: tuple[WorkClass, WorkClass] = (
            ("recovery", "interactive") if recovery_first else ("interactive", "recovery")
        )
        while not stop.is_set():
            changed = self.store.wakeups.snapshot("invalidation")
            try:
                job = None
                for work_class in classes:
                    job = await asyncio.to_thread(
                        self.store.claim_shared_head_invalidation,
                        owner,
                        self.settings.worker_lease_seconds,
                        work_class,
                    )
                    if job is not None:
                        break
                if job is not None:
                    log.info(
                        "shared_head_invalidation_started",
                        slot=slot,
                        work_class=job.work_class,
                        repository=job.repository_full_name,
                        head_sha=job.head_sha,
                        generation=job.generation,
                    )
                    await self._run_work_attempt(
                        kind="invalidation",
                        work_class=job.work_class,
                        private_attributes={
                            "queue.installation_id": job.installation_id,
                            "queue.repository": job.repository_full_name,
                            "queue.head_sha": job.head_sha,
                            "queue.generation": job.generation,
                        },
                        operation=partial(self._process_shared_head, job),
                    )
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("shared_head_invalidation_slot_failed", slot=slot)
            await self._wait_for_work(stop, changed)

    async def _run_foreground_slot(self, stop: asyncio.Event, slot: int) -> None:
        """Run webhook-triggered evaluations without consuming recovery capacity."""
        owner = self._slot_owner("foreground", slot)
        while not stop.is_set():
            changed = self.store.wakeups.snapshot("evaluation")
            try:
                job = await asyncio.to_thread(
                    self.store.claim,
                    owner,
                    self.settings.worker_lease_seconds,
                    "interactive",
                    require_shared_head_ready=True,
                )
                if job is not None:
                    await self._run_work_attempt(
                        kind="evaluation",
                        work_class=job.work_class,
                        private_attributes={
                            "queue.job_id": job.id,
                            "queue.installation_id": job.installation_id,
                            "queue.repository": job.repository_full_name,
                            "queue.pull_number": job.pull_number,
                            "queue.generation": job.generation,
                        },
                        operation=partial(self._process, job, owner, slot),
                        producer_trace_context=job.webhook_trace_context,
                    )
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("foreground_evaluation_slot_failed", slot=slot)
            await self._wait_for_work(stop, changed)

    async def _run_recovery_slot(self, stop: asyncio.Event, slot: int) -> None:
        """Keep missed-webhook recovery moving, borrowing foreground work when idle."""
        owner = self._slot_owner("recovery", slot)
        while not stop.is_set():
            changed = self.store.wakeups.snapshot("evaluation")
            try:
                job = await asyncio.to_thread(
                    self.store.claim,
                    owner,
                    self.settings.worker_lease_seconds,
                    "recovery",
                    require_shared_head_ready=True,
                )
                if job is None:
                    job = await asyncio.to_thread(
                        self.store.claim,
                        owner,
                        self.settings.worker_lease_seconds,
                        "interactive",
                        require_shared_head_ready=True,
                    )
                if job is not None:
                    await self._run_work_attempt(
                        kind="evaluation",
                        work_class=job.work_class,
                        private_attributes={
                            "queue.job_id": job.id,
                            "queue.installation_id": job.installation_id,
                            "queue.repository": job.repository_full_name,
                            "queue.pull_number": job.pull_number,
                            "queue.generation": job.generation,
                        },
                        operation=partial(self._process, job, owner, slot),
                        producer_trace_context=job.webhook_trace_context,
                    )
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("recovery_evaluation_slot_failed", slot=slot)
            await self._wait_for_work(stop, changed)

    async def _run_authority_slot(self, stop: asyncio.Event, slot: int) -> None:
        """Run coalesced authority fan-out independently from PR evaluation."""
        slot_owner = self._slot_owner("authority", slot)
        claim_sequence = 0
        while not stop.is_set():
            changed = self.store.wakeups.snapshot("authority")
            try:
                # Deferrals reuse generation and attempt counters. Persist a
                # fresh nonce in the existing 128-character lease owner.
                owner = f"{slot_owner[:95]}:{secrets.token_hex(16)}"
                job = await asyncio.to_thread(
                    self.store.claim_authority,
                    owner,
                    self.settings.worker_lease_seconds,
                    prioritize_interactive=claim_sequence != 3,
                )
                if job is not None:
                    # Give older background fences every fourth claim even
                    # when new PR events keep arriving. Database leases still
                    # coordinate all replicas; this only chooses claim order.
                    claim_sequence = (claim_sequence + 1) % 4
                    log.info(
                        "authority_fanout_started",
                        slot=slot,
                        installation_id=job.installation_id,
                        scope=job.repository_full_name or "installation",
                        generation=job.generation,
                    )
                    await self._run_work_attempt(
                        kind="authority",
                        work_class="authority",
                        private_attributes={
                            "queue.authority_job_id": job.id,
                            "queue.installation_id": job.installation_id,
                            "queue.scope": job.repository_full_name or "installation",
                            "queue.generation": job.generation,
                        },
                        operation=partial(self._process_authority, job, owner),
                        authority_key=authority_attempt_key(
                            job.id, job.generation, job.attempts, owner
                        ),
                    )
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("authority_fanout_slot_failed", slot=slot)
            await self._wait_for_work(stop, changed)

    async def _observe_waits(
        self, previous: set[tuple[str, str, str]]
    ) -> set[tuple[str, str, str]]:
        """Emit transitions, not a span per poll. Each replica observes independently."""
        observed = set()
        for producer, received, state, blocker in await asyncio.to_thread(
            self.store.observed_waits
        ):
            key = (producer.trace_id, state, blocker)
            observed.add(key)
            if key in previous:
                continue
            with self.tracing.span("queue.observation", links=(producer,), root=True) as span:
                span.set_attribute("queue.state", state)
                span.set_attribute("queue.local_active_evaluations", self._active_evaluations)
                span.set_attribute(
                    "queue.local_evaluation_slots",
                    self.settings.worker_foreground_concurrency
                    + self.settings.worker_recovery_concurrency,
                )
                span.set_attribute(
                    "queue.delivery_age_seconds",
                    max(0.0, (datetime.now(UTC) - _as_utc(received)).total_seconds()),
                )
                if blocker:
                    span.set_attribute("queue.authority_attempt", blocker)
        return observed

    async def _sample_metrics(self, stop: asyncio.Event) -> None:
        """Publish cheap queue gauges once per process instead of per worker slot."""
        interval = max(1.0, self.settings.worker_poll_seconds * 10)
        previous: set[tuple[str, str, str]] = set()
        while not stop.is_set():
            try:
                QUEUE_DEPTH.set(await asyncio.to_thread(self.store.pending_count))
                DEAD_JOBS.set(await asyncio.to_thread(self.store.dead_count))
                SHARED_HEAD_INVALIDATION_DEPTH.set(
                    await asyncio.to_thread(self.store.pending_shared_head_invalidation_count)
                )
                snapshot = await asyncio.to_thread(self.store.pending_work_class_snapshot)
                now = datetime.now(UTC)
                for kind, work_class in (
                    ("evaluation", "interactive"),
                    ("evaluation", "recovery"),
                    ("invalidation", "interactive"),
                    ("invalidation", "recovery"),
                    ("authority", "authority"),
                    ("candidate", "event"),
                    ("candidate", "recheck"),
                    ("candidate", "withdrawal"),
                ):
                    count, oldest = snapshot.get((kind, work_class), (0, None))
                    QUEUE_WORK_CLASS_DEPTH.labels(kind, work_class).set(count)
                    age = 0.0 if oldest is None else max(0.0, (now - oldest).total_seconds())
                    QUEUE_WORK_CLASS_OLDEST_AGE_SECONDS.labels(kind, work_class).set(age)
                if self.tracing.enabled:
                    previous = await self._observe_waits(previous)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("worker_metrics_sample_failed")
            with suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), interval)

    async def run(self, stop: asyncio.Event) -> None:
        """Run bounded, replica-safe async worker lanes until stopped.

        Every lane claims durable rows through the same database lease and
        generation checks. More than one pod may run this method; PostgreSQL
        ``SKIP LOCKED`` and the conditional claim update ensure a row still
        belongs to only one active consumer.
        """
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self._sample_metrics(stop), name="worker-metrics")
            queue_repo = self.settings.experimental_merge_queue_repository
            queue_repo_id = self.settings.experimental_merge_queue_repository_id
            if queue_repo is not None and queue_repo_id is not None:
                candidate_worker = MergeGroupWorker(
                    self.evaluator, self._slot_owner("merge", 0), (queue_repo, queue_repo_id)
                )
                tasks.create_task(candidate_worker.run(stop), name="merge-group-worker")
            for slot in range(self.settings.worker_invalidation_concurrency):
                tasks.create_task(
                    self._run_invalidation_slot(stop, slot, recovery_first=slot == 0),
                    name=(
                        f"shared-head-recovery-worker-{slot}"
                        if slot == 0
                        else f"shared-head-foreground-worker-{slot}"
                    ),
                )
            for slot in range(self.settings.worker_foreground_concurrency):
                tasks.create_task(
                    self._run_foreground_slot(stop, slot),
                    name=f"foreground-evaluation-worker-{slot}",
                )
            for slot in range(self.settings.worker_recovery_concurrency):
                tasks.create_task(
                    self._run_recovery_slot(stop, slot),
                    name=f"recovery-evaluation-worker-{slot}",
                )
            for slot in range(self.settings.worker_authority_concurrency):
                tasks.create_task(
                    self._run_authority_slot(stop, slot),
                    name=f"authority-worker-{slot}",
                )
            await stop.wait()


@dataclass(frozen=True, slots=True)
class _DiscoveredPull:
    number: int
    head_sha: str
    base_ref: str | None
    observed_at: datetime
    unenrolled: bool


class _ObservedDiscoveryRateLimitError(RuntimeError):
    """A prefetched provider limit already persisted by its observing reader."""

    def __init__(self, error: GitHubRateLimitError, retry_at: float) -> None:
        super().__init__(str(error))
        self.error = error
        self.retry_at = retry_at


class _DiscoveryBackpressureObservationError(RuntimeError):
    """A provider limit could not be persisted; the scan must not continue."""


class Reconciler:
    """Periodically enqueue every open pull request to recover missed webhooks."""

    def __init__(
        self,
        settings: Settings,
        github: GitHubClient,
        store: QueueStore,
        owner: str,
        *,
        tracing: Tracing | None = None,
    ) -> None:
        self.settings = settings
        self.github = github
        self.store = store
        self.owner = owner
        self.tracing = tracing or Tracing(enabled=False)
        self._cadence = ReconciliationCadence()
        self._sweeps = ReconciliationSweeps()
        self._absent: OrderedDict[tuple[int, str, int], tuple[int, str, str, str, float]] = (
            OrderedDict()
        )
        self._work_clock = time.monotonic

    def _reset_advisory_state(self) -> None:
        self._cadence.reset()
        self._sweeps.reset()
        self._absent.clear()

    @asynccontextmanager
    async def _provider_observation_guard(self) -> AsyncIterator[list[Exception]]:
        failures: list[Exception] = []
        try:
            yield failures
        finally:
            # The prefetch context exits first, draining every reader before
            # this guard checks for a failed provider-limit transaction.
            if failures:
                raise _DiscoveryBackpressureObservationError(
                    "provider backoff observation failed; aborting discovery"
                ) from failures[0]

    async def _discover_repository(
        self,
        installation_id: int,
        full_name: str,
        partial_repository: str,
        partial_number: int,
        stop: asyncio.Event,
        *,
        observation_failures: list[Exception],
        identities: dict[str, int],
    ) -> AsyncGenerator[_DiscoveredPull, None]:
        """Observe provider limits even if the ordered consumer discards this reader."""
        try:
            async with aclosing(
                self._read_repository(
                    installation_id,
                    full_name,
                    partial_repository,
                    partial_number,
                    stop,
                    repository_id=identities.get(full_name.lower()),
                )
            ) as stream:
                async for pull in stream:
                    yield pull
        except GitHubBackpressureWriteError as failure:
            observation_failures.append(failure)
            stop.set()
            raise
        except GitHubRateLimitError as error:
            retry_at = self._work_clock() + error.retry_after_seconds
            if not error.backpressure_recorded:
                observed = asyncio.create_task(
                    error.persist_backpressure(self.store, installation_id)
                )
                try:
                    try:
                        await asyncio.shield(observed)
                    except asyncio.CancelledError:
                        # An observed limit is not disposable read-ahead.
                        await observed
                        raise
                except Exception as failure:
                    observation_failures.append(failure)
                    stop.set()
                    raise
            log.info(
                "reconciliation_provider_backoff_observed",
                installation_id=installation_id,
                retry_after_seconds=error.retry_after_seconds,
                global_scope=error.global_scope,
            )
            raise _ObservedDiscoveryRateLimitError(error, retry_at) from error

    async def _read_repository(
        self,
        installation_id: int,
        full_name: str,
        partial_repository: str,
        partial_number: int,
        stop: asyncio.Event,
        *,
        repository_id: int | None,
    ) -> AsyncGenerator[_DiscoveredPull, None]:
        """Fetch discovery evidence without mutating queue or cursor state."""
        observed_at = datetime.now(UTC)
        records = await self.github.list_open_pulls(installation_id, full_name, stop=stop)
        pulls = _reconciliation_pulls(records)
        duplicates = Counter(head for _, head in pulls)
        revisions: dict[str, str] = {}
        policies: dict[str, bool] = {}
        ordered = sorted(zip(pulls, records, strict=True), key=lambda item: item[0][0])
        probed: dict[str, tuple[float, bool]] = {}
        ttl = min(900, self.settings.reconcile_recheck_seconds)
        for index, ((number, head_sha), record) in enumerate(ordered):
            if stop.is_set():
                raise GitHubOperationStoppedError("discovery interrupted")
            if full_name.lower() == partial_repository and number <= partial_number:
                continue
            base = record.get("base")
            base_ref = base.get("ref") if isinstance(base, dict) else None
            unenrolled = False
            key = (installation_id, full_name.lower(), number)
            prior = self._absent.pop(key, None)
            # Missing discovery fields cannot establish absence of policy.
            if isinstance(base_ref, str) and base_ref:
                if base_ref not in revisions:
                    try:
                        revisions[base_ref] = await self.github.get_branch_head(
                            installation_id, full_name, base_ref, stop=stop
                        )
                    except (GitHubRateLimitError, GitHubOperationStoppedError):
                        raise
                    except GitHubError:
                        revisions[base_ref] = ""
                revision = revisions[base_ref]
                now = self._work_clock()
                cacheable = (
                    repository_id is not None and duplicates[head_sha] == 1 and bool(revision)
                )
                unchanged = bool(
                    cacheable
                    and prior
                    and prior[:4] == (repository_id, base_ref, revision, head_sha)
                )
                if unchanged and prior and now < prior[4] and not policies.get(base_ref, False):
                    self._absent[key] = prior
                    RECONCILIATION_UNENROLLED_HITS.inc()
                    unenrolled = True
                elif revision and base_ref not in policies:
                    try:
                        policies[base_ref] = (
                            await self.github.get_file_text(
                                installation_id, full_name, self.settings.policy_path, ref=revision
                            )
                            is not None
                        )
                    except (GitHubRateLimitError, GitHubOperationStoppedError):
                        raise
                    except GitHubError:
                        policies[base_ref] = True
                if not unenrolled and not policies.get(base_ref, True):
                    # Expired matches select work to group, never evidence to trust.
                    # Limit lookahead and keep publishing discoveries in PR order.
                    if unchanged and repository_id is not None and head_sha not in probed:
                        heads = [head_sha]
                        for (other, sha), candidate in ordered[
                            index + 1 : index + MAX_CHECK_PROBES
                        ]:
                            target = candidate.get("base")
                            old = self._absent.get((installation_id, key[1], other))
                            if (
                                isinstance(target, dict)
                                and target.get("ref") == base_ref
                                and duplicates[sha] == 1
                                and sha not in probed
                                and old
                                and old[:4] == (repository_id, base_ref, revision, sha)
                                and now >= old[4]
                            ):
                                heads.append(sha)
                        if len(heads) > 1:
                            empty = await self.github.heads_without_app_suites(
                                installation_id, full_name, repository_id, tuple(heads)
                            )
                            probed.update({sha: (now, sha in empty) for sha in heads})
                    result = probed.pop(head_sha, None)
                    if result and result[1] and self._work_clock() < result[0] + ttl:
                        now = result[0]
                        unenrolled = True
                        RECONCILIATION_BATCH_CHECKS.labels("empty").inc()
                    else:
                        if result:
                            RECONCILIATION_BATCH_CHECKS.labels("fallback").inc()
                        unenrolled = not await self.github.has_reconciliation_check(
                            installation_id,
                            full_name,
                            head_sha,
                            self.settings.check_name,
                            stop=stop,
                        )
                    if unenrolled and cacheable and repository_id is not None:
                        self._absent[key] = (
                            repository_id,
                            base_ref,
                            revision,
                            head_sha,
                            now + ttl,
                        )
                        if len(self._absent) > 16384:
                            self._absent.popitem(last=False)
            yield _DiscoveredPull(
                number,
                head_sha,
                base_ref if isinstance(base_ref, str) and 0 < len(base_ref) <= 255 else None,
                observed_at,
                unenrolled,
            )

    async def _renew_lease(
        self,
        done: asyncio.Event,
        lost: asyncio.Event,
        lease_seconds: int,
    ) -> None:
        interval = max(1.0, lease_seconds / 3)
        while not done.is_set():
            try:
                await asyncio.wait_for(done.wait(), interval)
                return
            except TimeoutError:
                pass
            try:
                renewed = await asyncio.to_thread(
                    self.store.acquire_service_lease,
                    "open-pr-reconciler",
                    self.owner,
                    lease_seconds,
                )
            except Exception:
                log.exception("reconciliation_lease_renewal_failed")
                lost.set()
                return
            if not renewed:
                log.warning("reconciliation_lease_lost")
                lost.set()
                return

    async def reconcile_once(
        self,
        stop: asyncio.Event | None = None,
    ) -> ReconciliationOutcome | None:
        """Discover open pull requests, or return ``None`` when another process is elected."""
        stop_event = stop or asyncio.Event()
        if stop_event.is_set():
            self._reset_advisory_state()
            return None
        lease_seconds = max(300, self.settings.reconcile_interval_seconds * 2)
        acquired = await asyncio.to_thread(
            self.store.acquire_service_lease, "open-pr-reconciler", self.owner, lease_seconds
        )
        if not acquired:
            self._reset_advisory_state()
            return None
        if stop_event.is_set():
            self._reset_advisory_state()
            await asyncio.to_thread(
                self.store.release_service_lease,
                "open-pr-reconciler",
                self.owner,
            )
            return None
        done = asyncio.Event()
        lost = asyncio.Event()
        heartbeat = asyncio.create_task(
            self._renew_lease(done, lost, lease_seconds),
            name="reconciler-lease",
        )
        try:
            outcome = await self._reconcile_owned(lost, stop_event)
        except BaseException:
            self._reset_advisory_state()
            raise
        finally:
            done.set()
            await asyncio.gather(heartbeat)
        if lost.is_set() and not outcome.lease_lost:
            outcome = replace(outcome, lease_lost=True)
        if stop_event.is_set() and not outcome.stopped:
            outcome = replace(outcome, stopped=True)
        if outcome.lease_lost or outcome.stopped:
            self._reset_advisory_state()
            outcome = replace(outcome, cycle_complete=False, idle=False, retry_after_seconds=None)
        return outcome

    async def _reconcile_owned(
        self,
        lost: asyncio.Event,
        stop: asyncio.Event | None = None,
    ) -> ReconciliationOutcome:
        """Perform one reconciliation while the heartbeat owns the lease."""
        stop_event = stop or asyncio.Event()
        with request_lane("recovery"):
            async with _combine_events(lost, stop_event) as request_stop:
                return await self._reconcile_owned_scan(lost, stop_event, request_stop)

    async def _reconcile_owned_scan(
        self,
        lost: asyncio.Event,
        stop_event: asyncio.Event,
        request_stop: asyncio.Event,
    ) -> ReconciliationOutcome:
        """Perform the elected scan with one request-level interruption signal."""
        queued = 0
        failed_installations = 0
        budget_deferred = False
        installations_skipped = 0
        active_sweep_skips = 0
        installation_yields = 0
        attempted_installations = 0
        budget = RecoveryApiBudget(self.store, self.settings.github_recovery_reserve_percent)

        def interrupted() -> bool:
            return lost.is_set() or stop_event.is_set()

        def interruption_outcome(*, operation_stopped: bool = False) -> ReconciliationOutcome:
            return ReconciliationOutcome(
                queued=queued,
                failed_installations=failed_installations,
                lease_lost=lost.is_set(),
                stopped=stop_event.is_set() or operation_stopped,
                cycle_complete=False,
                installations_skipped=installations_skipped,
                active_sweep_skips=active_sweep_skips,
                installation_yields=installation_yields,
            )

        if interrupted():
            return interruption_outcome()
        now = datetime.now(UTC)
        retention_boundary = now - timedelta(days=self.settings.webhook_delivery_retention_days)
        # A fingerprint must outlive both a full scan interval and the
        # recheck interval. Otherwise a slow daily scan can prune state before
        # it sees the same pull request again and refill the recovery queue.
        state_retention_seconds = max(
            self.settings.webhook_delivery_retention_days * 86_400,
            self.settings.reconcile_interval_seconds + self.settings.reconcile_recheck_seconds,
        )
        state_retention_boundary = now - timedelta(seconds=state_retention_seconds)
        pruned = await asyncio.to_thread(self.store.prune_deliveries, retention_boundary)
        if pruned:
            log.info("webhook_deliveries_pruned", deliveries=pruned)
        if interrupted():
            return interruption_outcome()
        pruned_epochs = await asyncio.to_thread(
            self.store.prune_shared_head_epochs,
            retention_boundary,
        )
        if pruned_epochs:
            log.info("shared_head_epochs_pruned", epochs=pruned_epochs)
        if interrupted():
            return interruption_outcome()
        pruned_states = await asyncio.to_thread(
            self.store.prune_reconciliation_states,
            state_retention_boundary,
        )
        if pruned_states:
            log.info("reconciliation_states_pruned", states=pruned_states)
        if interrupted():
            return interruption_outcome()
        if await asyncio.to_thread(self.store.provider_is_backpressured, None):
            log.info("reconciliation_deferred_for_provider_backpressure", scope="global")
            return ReconciliationOutcome(
                queued=queued,
                failed_installations=failed_installations,
                lease_lost=lost.is_set(),
                stopped=stop_event.is_set(),
                deferred=True,
                cycle_complete=False,
            )
        try:
            installation_records = await self.github.list_installations(stop=request_stop)
        except GitHubOperationStoppedError:
            return interruption_outcome(operation_stopped=not interrupted())
        except ProviderBackpressureActiveError as error:
            log.info("reconciliation_deferred_for_provider_backpressure", scope="global")
            return ReconciliationOutcome(
                queued=queued,
                deferred=True,
                cycle_complete=False,
                retry_after_seconds=min(
                    self.settings.reconcile_interval_seconds, error.retry_after_seconds
                ),
            )
        except GitHubRateLimitError as error:
            await error.persist_backpressure(self.store, None)
            log.warning(
                "reconciliation_rate_limited",
                scope="global",
                retry_after_seconds=error.retry_after_seconds,
            )
            return ReconciliationOutcome(
                queued=queued,
                failed_installations=1,
                lease_lost=lost.is_set(),
                stopped=stop_event.is_set(),
                cycle_complete=False,
            )
        if interrupted():
            return interruption_outcome()
        installations = _reconciliation_installations(installation_records)
        active = {item for item, suspended in installations if not suspended}
        for key in tuple(self._absent):
            if key[0] not in active:
                del self._absent[key]
        due = self._cadence.begin(
            installation_id for installation_id, suspended in installations if not suspended
        )
        self._sweeps.retain(
            installation_id for installation_id, suspended in installations if not suspended
        )
        for installation_id, suspended in installations:
            if interrupted():
                return interruption_outcome()
            if suspended:
                await asyncio.to_thread(budget.clear_pull_cursor, installation_id, self.owner)
                continue
            if installation_id not in due:
                installations_skipped += 1
                continue
            attempted_installations += 1
            if await asyncio.to_thread(self.store.provider_is_backpressured, installation_id):
                failed_installations += 1
                self._cadence.record(
                    installation_id, self.settings.reconcile_interval_seconds, complete=False
                )
                log.info(
                    "reconciliation_deferred_for_provider_backpressure",
                    installation_id=installation_id,
                )
                continue
            retry_after = self.settings.reconcile_interval_seconds
            installation_complete = False
            try:
                repository_records = await self.github.list_installation_repositories(
                    installation_id,
                    stop=request_stop,
                )
                if interrupted():
                    return interruption_outcome()
                repositories = sorted(_reconciliation_repositories(repository_records))
                # Older/malformed discovery without an immutable ID cannot
                # suppress a repository read. Validate supplied IDs as one
                # batch before consulting advisory progress.
                identities: dict[str, int] = {}
                seen_ids: set[int] = set()
                for record in repository_records:
                    repository_id = record.get("id")
                    if repository_id is None:
                        continue
                    if type(repository_id) is not int or repository_id <= 0:
                        raise _ReconciliationPayloadError("invalid_repository_id")
                    if repository_id in seen_ids:
                        raise _ReconciliationPayloadError("duplicate_repository_id")
                    seen_ids.add(repository_id)
                    if not record[
                        "archived"
                    ] and not self.settings.is_organization_config_repository(record["full_name"]):
                        identities[record["full_name"].lower()] = repository_id
                for key in tuple(self._absent):
                    if key[0] == installation_id and identities.get(key[1]) != self._absent[key][0]:
                        del self._absent[key]
                completed_routes = self._sweeps.begin(
                    installation_id,
                    identities,
                    lifetime_seconds=max(
                        self.settings.reconcile_interval_seconds,
                        self.settings.reconcile_recheck_seconds,
                    ),
                )
                active_sweep_skips += len(completed_routes)
                cursor = await asyncio.to_thread(budget.repository_cursor, installation_id)
                repositories = [item for item in repositories if item[0].lower() > cursor] + [
                    item for item in repositories if item[0].lower() <= cursor
                ]
                partial_repository, partial_number = await asyncio.to_thread(
                    budget.pull_cursor, installation_id
                )
                if partial_repository and not any(
                    name.lower() == partial_repository
                    and not archived
                    and not self.settings.is_organization_config_repository(name)
                    for name, archived in repositories
                ):
                    await asyncio.to_thread(budget.clear_pull_cursor, installation_id, self.owner)
                    partial_repository, partial_number = "", 0
                # Finish the interrupted repository before newly added names
                # can displace its progress. Membership still comes from GitHub.
                repositories.sort(key=lambda item: item[0].lower() != partial_repository)
                pending = [
                    name
                    for name, archived in repositories
                    if not archived
                    and not self.settings.is_organization_config_repository(name)
                    and name.lower() not in completed_routes
                ]
                deadline = self._work_clock() + self.settings.reconcile_interval_seconds
                can_yield = all(name.lower() in identities for name in pending)
                slots = max(1, min(4, self.settings.github_max_in_flight_requests // 2))
                async with (
                    self._provider_observation_guard() as observation_failures,
                    ordered_prefetch(
                        pending,
                        partial(
                            self._discover_repository,
                            installation_id,
                            partial_repository=partial_repository,
                            partial_number=partial_number,
                            stop=request_stop,
                            observation_failures=observation_failures,
                            identities=identities,
                        ),
                        slots=slots,
                    ) as discoveries,
                ):
                    completed_count = 0
                    async for full_name, pulls in discoveries:
                        async for pull in pulls:
                            if interrupted():
                                return interruption_outcome()
                            if pull.unenrolled:
                                RECONCILIATION_UNENROLLED_SKIPS.inc()
                            else:
                                added = await asyncio.to_thread(
                                    self.store.enqueue_reconciliation_if_due,
                                    JobRequest(
                                        installation_id=installation_id,
                                        repository_full_name=full_name,
                                        pull_number=pull.number,
                                        reason=PERIODIC_RECONCILIATION_REASON,
                                        head_sha_hint=pull.head_sha,
                                        work_class="recovery",
                                        observed_at=pull.observed_at,
                                        base_ref_hint=pull.base_ref,
                                    ),
                                    self.settings.reconcile_recheck_seconds,
                                )
                                queued += int(added)
                                if added:
                                    log.info(
                                        "reconciliation_work_enqueued",
                                        installation_id=installation_id,
                                        repository=full_name,
                                        pull_number=pull.number,
                                        head_sha=pull.head_sha,
                                        discovery_reason=PERIODIC_RECONCILIATION_REASON,
                                        work_class="recovery",
                                    )
                            await asyncio.to_thread(
                                budget.advance_pull,
                                installation_id,
                                full_name,
                                pull.number,
                                self.owner,
                            )
                        if interrupted():
                            return interruption_outcome()
                        await asyncio.to_thread(
                            budget.advance_repository, installation_id, full_name, self.owner
                        )
                        if (repository_id := identities.get(full_name.lower())) is not None:
                            self._sweeps.complete_repository(
                                installation_id, full_name, repository_id
                            )
                        completed_count += 1
                        if can_yield and self._sweeps.covered(installation_id):
                            installation_complete = True
                            self._sweeps.finish(installation_id)
                            break
                        if (
                            can_yield
                            and completed_count < len(pending)
                            and self._work_clock() >= deadline
                        ):
                            retry_after = 1
                            installation_yields += 1
                            log.info(
                                "reconciliation_installation_yielded",
                                installation_id=installation_id,
                                completed_repositories=completed_count,
                                pending_repositories=len(pending) - completed_count,
                            )
                            break
                    else:
                        installation_complete = True
                        self._sweeps.finish(installation_id)
            except _DiscoveryBackpressureObservationError:
                raise
            except GitHubOperationStoppedError:
                return interruption_outcome(operation_stopped=not interrupted())
            except RecoveryBudgetDeferredError as error:
                budget_deferred = True
                retry_after = error.retry_after_seconds
                log.info(
                    "reconciliation_deferred_for_recovery_budget",
                    installation_id=installation_id,
                    retry_after_seconds=error.retry_after_seconds,
                    budget_deferred_reason=error.reason,
                )
            except _ObservedDiscoveryRateLimitError as observed_limit:
                failed_installations += 1
                retry_after = max(1, math.ceil(observed_limit.retry_at - self._work_clock()))
                log.warning(
                    "reconciliation_rate_limited",
                    installation_id=installation_id,
                    retry_after_seconds=retry_after,
                )
            except GitHubRateLimitError as error:
                failed_installations += 1
                retry_after = error.retry_after_seconds
                await error.persist_backpressure(self.store, installation_id)
                log.warning(
                    "reconciliation_rate_limited",
                    installation_id=installation_id,
                    retry_after_seconds=error.retry_after_seconds,
                )
            except _ReconciliationPayloadError as error:
                failed_installations += 1
                log.warning(
                    "installation_reconciliation_payload_invalid",
                    installation_id=installation_id,
                    reason=error.reason,
                )
            except Exception:
                failed_installations += 1
                log.exception("installation_reconciliation_failed", installation_id=installation_id)
            if interrupted():
                return interruption_outcome()
            self._cadence.record(installation_id, retry_after, complete=installation_complete)
        if interrupted():
            return interruption_outcome()
        cycle_complete = self._cadence.finish()
        next_delay = self._cadence.delay(self.settings.reconcile_interval_seconds)
        return ReconciliationOutcome(
            queued=queued,
            failed_installations=failed_installations,
            lease_lost=lost.is_set(),
            stopped=stop_event.is_set(),
            deferred=budget_deferred,
            cycle_complete=cycle_complete,
            idle=not cycle_complete and attempted_installations == 0,
            installations_skipped=installations_skipped,
            active_sweep_skips=active_sweep_skips,
            installation_yields=installation_yields,
            retry_after_seconds=(
                next_delay if next_delay < self.settings.reconcile_interval_seconds else None
            ),
        )

    async def run_iteration(
        self, stop: asyncio.Event | None = None
    ) -> ReconciliationOutcome | None:
        """Run and report one scheduled reconciliation attempt."""
        started = time.perf_counter()
        result = "failure"
        try:
            with self.tracing.reconciliation_span() as span:
                try:
                    outcome = await self.reconcile_once(stop)
                except Exception as error:
                    self._reset_advisory_state()
                    result = "failure"
                    span.set_attribute("reconciliation.outcome", result)
                    self.tracing.mark_error(span, type(error).__name__)
                    RECONCILIATIONS.labels(result).inc()
                    log.exception("reconciliation_failed")
                    return None
                if outcome is None:
                    result = "not_elected"
                    span.set_attribute("reconciliation.outcome", result)
                    return None
                span.set_attributes(
                    {
                        "reconciliation.queued": outcome.queued,
                        "reconciliation.failed_installations": outcome.failed_installations,
                        "reconciliation.lease_lost": outcome.lease_lost,
                        "reconciliation.stopped": outcome.stopped,
                        "reconciliation.deferred": outcome.deferred,
                        "reconciliation.cycle_complete": outcome.cycle_complete,
                        "reconciliation.installations_skipped": outcome.installations_skipped,
                        "reconciliation.active_sweep_skips": outcome.active_sweep_skips,
                        "reconciliation.installation_yields": outcome.installation_yields,
                    }
                )
                if outcome.retry_after_seconds is not None:
                    span.set_attribute(
                        "reconciliation.retry_after_seconds", outcome.retry_after_seconds
                    )
                if outcome.idle:
                    result = "idle"
                    span.set_attribute("reconciliation.outcome", result)
                    RECONCILIATIONS.labels(result).inc()
                    log.info(
                        "reconciliation_waiting",
                        installations_skipped=outcome.installations_skipped,
                        active_sweep_skips=outcome.active_sweep_skips,
                        installation_yields=outcome.installation_yields,
                        retry_after_seconds=outcome.retry_after_seconds,
                    )
                    return outcome
                if not outcome.complete:
                    result = "partial"
                    span.set_attribute("reconciliation.outcome", result)
                    RECONCILIATIONS.labels(result).inc()
                    log.warning(
                        "reconciliation_partial",
                        pull_requests_queued=outcome.queued,
                        failed_installations=outcome.failed_installations,
                        lease_lost=outcome.lease_lost,
                        stopped=outcome.stopped,
                        deferred=outcome.deferred,
                        installations_skipped=outcome.installations_skipped,
                        active_sweep_skips=outcome.active_sweep_skips,
                        installation_yields=outcome.installation_yields,
                        cycle_complete=outcome.cycle_complete,
                        retry_after_seconds=outcome.retry_after_seconds,
                    )
                    return outcome
                result = "success"
                span.set_attribute("reconciliation.outcome", result)
                RECONCILIATIONS.labels(result).inc()
                RECONCILIATION_LAST_SUCCESS.set_to_current_time()
                log.info(
                    "reconciliation_complete",
                    pull_requests_queued=outcome.queued,
                    installations_skipped=outcome.installations_skipped,
                    active_sweep_skips=outcome.active_sweep_skips,
                    installation_yields=outcome.installation_yields,
                    cycle_complete=outcome.cycle_complete,
                    retry_after_seconds=outcome.retry_after_seconds,
                )
                return outcome
        finally:
            # A non-elected replica is intentionally a distinct, low-cost
            # outcome rather than a failed scan. This finally also preserves
            # the duration sample when shutdown interrupts an in-flight scan.
            RECONCILIATION_SECONDS.labels(result).observe(time.perf_counter() - started)

    async def run(self, stop: asyncio.Event) -> None:
        """Poll due installations without replaying healthy scopes on an early retry."""
        try:
            while not stop.is_set():
                outcome = await self.run_iteration(stop)
                delay = self.settings.reconcile_interval_seconds
                if outcome is not None and outcome.retry_after_seconds is not None:
                    delay = min(delay, max(1, outcome.retry_after_seconds))
                with suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), delay)
        finally:
            self._reset_advisory_state()
        # Only cooperative exit reaches here. A cancelled election/renewal may
        # still commit in its worker thread; leave that case to lease expiry.
        # Normal attempts retain the lease so continuations keep their advisory
        # progress. The scan and heartbeat have both drained before this delete.
        release = asyncio.create_task(
            asyncio.to_thread(self.store.release_service_lease, "open-pr-reconciler", self.owner)
        )
        try:
            await asyncio.shield(release)
        except asyncio.CancelledError:
            try:
                await asyncio.gather(release)
            except Exception as error:
                log.warning(
                    "reconciliation_shutdown_lease_release_failed", error_type=type(error).__name__
                )
            raise
        except Exception as error:
            log.warning(
                "reconciliation_shutdown_lease_release_failed", error_type=type(error).__name__
            )
