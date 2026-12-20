"""Least-privilege asynchronous GitHub REST and GraphQL API client."""

from __future__ import annotations

import asyncio
import json as json_module
import math
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any, Final, Literal, NoReturn, Protocol
from urllib.parse import parse_qsl, quote, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from opentelemetry.trace import Span, get_current_span

from extra_codeowners.api_budget import (
    REQUEST_LANE,
    BudgetReceipt,
    CoreQuota,
    ProviderQuotaExhaustedError,
    RecoveryApiBudget,
    RecoveryBudgetDeferredError,
)
from extra_codeowners.dco import (
    MAX_COMMIT_MESSAGE_BYTES,
    MAX_PULL_COMMITS,
    CommitEvidence,
    PullCommit,
    PullCommitComparison,
    PullRequestSnapshot,
    RepositoryIdentity,
)
from extra_codeowners.discovery_cache import CacheEntry, CacheLookupStatus, DiscoveryCache
from extra_codeowners.merge_queue import (
    MAX_MERGE_QUEUE_BRANCH_RULES,
    MAX_MERGE_QUEUE_ENTRIES,
    MERGE_CANDIDATE_CHECK_NAME,
    QUEUE_CANDIDATE_QUERY,
    MergeCandidateIdentity,
    MergeGroupTrigger,
    MergeQueueEvidenceError,
    bind_candidate,
    candidate_ref_was_replaced,
    require_serial_queue_rule,
)
from extra_codeowners.merge_queue_paths import (
    CANDIDATE_ANCESTRY_QUERY,
    CandidateChangedPaths,
    MergeTreeEvidenceError,
    changed_paths,
    commit_tree_id,
    first_candidate_parent,
    immediate_tree_entries,
    require_candidate_ancestry,
    require_commit_parents,
    require_object_id,
)
from extra_codeowners.metrics import (
    GITHUB_API_REQUEST_SECONDS,
    GITHUB_API_REQUESTS,
    GITHUB_DISCOVERY_CACHE_BYTES,
    GITHUB_DISCOVERY_CACHE_ENTRIES,
    GITHUB_DISCOVERY_CACHE_EVENTS,
    GITHUB_DISCOVERY_CACHE_LOOKUPS,
    GITHUB_PAGINATION_ENDPOINT_MISMATCHES,
    GITHUB_PHYSICAL_REQUESTS,
    GITHUB_RATE_LIMIT_EVENTS,
    GITHUB_RECOVERY_BUDGET_DEFERRALS,
)
from extra_codeowners.queue_admission import QueueAdmissionTarget
from extra_codeowners.request_timing import RequestTiming
from extra_codeowners.tracing import Tracing

if TYPE_CHECKING:
    from extra_codeowners.database import QueueStore

MAX_PULL_FILES: Final = 3000
MAX_PULL_REVIEWS: Final = 1000
MAX_DCO_COMMIT_LIST_RESPONSE_BYTES: Final = 256 * 1024
MAX_DCO_COMMIT_DETAIL_RESPONSE_BYTES: Final = 8 * 1024 * 1024
MAX_DCO_AGGREGATE_MESSAGE_BYTES: Final = 16 * 1024 * 1024
MAX_DCO_DETAIL_CONCURRENCY: Final = 2
MAX_MERGE_COMMIT_RESPONSE_BYTES: Final = 2 * 1024 * 1024
MAX_MERGE_TREE_RESPONSE_BYTES: Final = 8 * 1024 * 1024
MAX_MERGE_QUEUE_RESPONSE_BYTES: Final = 64 * 1024
MAX_JSON_RESPONSE_DEPTH: Final = 64
PENDING_CHECK_EXTERNAL_ID_PREFIX: Final = "extra-codeowners:pending:"
_SHARED_BACKPRESSURE_RECORDED: Final = "extra_codeowners.shared_backpressure_recorded"
MAX_CONFIG_BYTES: Final = 1_000_000
MAX_CODEOWNERS_BYTES: Final = 3 * 1024 * 1024
# Repository-installation membership is an App-authenticated lookup, so it
# consumes the App-wide quota rather than an installation-specific budget.
# Bound a missed lifecycle-delivery repair window without putting that lookup
# on every enabled pull-request evaluation.
REPOSITORY_INSTALLATION_MEMBERSHIP_CACHE_TTL: Final = timedelta(minutes=15)

_REPOSITORY_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_LINK_PARAMETER_RE = re.compile(
    r""";\s*([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s*=\s*"""
    r"""(?:"((?:\\.|[^"\\])*)"|([^;,\s]+))\s*"""
)


_NAMED_REPOSITORY_ENDPOINT_RE = re.compile(
    r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?P<suffix>/.*)$"
)
_ID_REPOSITORY_ENDPOINT_RE = re.compile(r"^/repositories/[1-9][0-9]*(?P<suffix>/.*)$")


_EXACT_BRANCH_FILTER_RE = re.compile(r"[A-Za-z0-9._/-]+")


def authority_branch_filter_is_exact(base_ref: str) -> bool:
    """Return whether discovery trusts GitHub's ``base`` filter for this branch name.

    GitHub reads ``refs/heads/x`` as the branch ``x``, so a branch whose own
    name starts with ``refs/`` could be answered for a different branch. Other
    names must use only ASCII letters, digits, ``.``, ``_``, ``/`` and ``-``.
    The set is deliberately narrow; any other name reads the repository listing.
    """
    return _EXACT_BRANCH_FILTER_RE.fullmatch(base_ref) is not None and not base_ref.startswith(
        "refs/"
    )


def _request_operation(method: str, path: str) -> str:
    """Return a fixed, non-sensitive name for a GitHub API operation.

    Repository names, pull numbers, file paths, and GraphQL arguments are
    deliberately excluded from trace and metric labels. This narrow taxonomy
    is enough to identify a slow API family without turning telemetry into an
    inventory of customer repositories.
    """
    if path == "/graphql":
        return "graphql"
    if path == "/app":
        return "app.identity"
    if path == "/app/installations":
        return "app.installations"
    if re.fullmatch(r"/app/installations/\d+/access_tokens", path):
        return "installation.token"
    if path == "/installation/repositories":
        return "installation.repositories"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/installation", path):
        return "repository.installation"
    if re.fullmatch(r"/repos/[^/]+/[^/]+", path):
        return "repository.get"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls", path):
        return "pull.list"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/git/ref/heads/.+", path):
        return "repository.ref"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/git/commits/[0-9a-f]{40}", path):
        return "commit.tree"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/git/trees/[0-9a-f]{40}", path):
        return "tree.read"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/\d+/files", path):
        return "pull.files"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/\d+/reviews", path):
        return "pull.reviews"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/\d+", path):
        return "pull.get"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/\d+/commits", path):
        return "pull.commits"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/commits/[^/]+/pulls", path):
        return "commit.pulls"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/commits/[^/]+/check-runs", path):
        return "check.list"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/check-runs/\d+", path):
        return "check.update"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/check-runs", path):
        return "check.create"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/contents/.+", path):
        return "content.get"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/codeowners/errors", path):
        return "codeowners.errors"
    if re.fullmatch(r"/repos/[^/]+/[^/]+/collaborators/[^/]+/permission", path):
        return "repository.permission"
    if re.fullmatch(r"/orgs/[^/]+/teams/[^/]+/memberships/[^/]+", path):
        return "team.membership"
    if re.fullmatch(r"/orgs/[^/]+/teams/[^/]+/repos/[^/]+/[^/]+", path):
        return "team.repository"
    if re.fullmatch(r"/orgs/[^/]+/teams/[^/]+", path):
        return "team.get"
    if re.fullmatch(r"/users/[^/]+", path):
        return "user.get"
    return f"{method.lower()}.other"


def _request_outcome(response: httpx.Response, *, allow_not_found: bool) -> str:
    """Classify one final HTTP response with bounded metric cardinality."""
    if response.is_success:
        return "success"
    if response.status_code == 304:
        return "not_modified"
    if allow_not_found and response.status_code == 404:
        return "not_found"
    if response.status_code == 429:
        return "rate_limited"
    if 400 <= response.status_code < 500:
        return "client_error"
    if 500 <= response.status_code < 600:
        return "server_error"
    return "unexpected_status"


_POLICY_ROOT_QUERY: Final = """\
query PolicyRoot($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    defaultBranchRef {
      prefix
      name
      target {
        __typename
        oid
        ... on Commit { tree { oid } }
      }
    }
  }
}
"""

_DCO_PULL_COMMITS_QUERY: Final = """\
query DcoPullCommits(
  $owner: String!
  $name: String!
  $number: Int!
  $cursor: String
) {
  repository(owner: $owner, name: $name) {
    databaseId
    nameWithOwner
    pullRequest(number: $number) {
      number
      state
      baseRefName
      baseRefOid
      baseRepository { databaseId nameWithOwner }
      headRefName
      headRefOid
      headRepository { databaseId nameWithOwner }
      commits(first: 100, after: $cursor) {
        totalCount
        nodes { id commit { oid } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""

_DCO_COMMIT_QUERY: Final = """\
query DcoCommit($id: ID!) {
  node(id: $id) {
    __typename
    ... on PullRequestCommit {
      id
      pullRequest {
        number
        state
        baseRefName
        baseRefOid
        baseRepository { databaseId nameWithOwner }
        headRefName
        headRefOid
        headRepository { databaseId nameWithOwner }
        repository { databaseId nameWithOwner }
      }
      commit {
        oid
        parents(first: 65) {
          totalCount
          nodes { oid }
          pageInfo { hasNextPage endCursor }
        }
        message
        author { name email user { login databaseId } }
        committer { name email }
        signature {
          isValid
          state
          verifiedAt
          wasSignedByGitHub
          signer { login databaseId }
        }
      }
    }
  }
}
"""


def _check_run_matches(run: dict[str, Any], payload: dict[str, Any]) -> bool:
    """Return whether an existing check already shows a completed payload.

    GitHub's check-run responses omit ``actions``, so a matching check written
    without the Re-evaluate action keeps that gap until its result changes.
    """
    output = run.get("output")
    if not isinstance(output, dict):
        return False
    requested = payload["output"]
    return (
        run.get("status") == "completed"
        and run.get("conclusion") == payload["conclusion"]
        and run.get("external_id") == payload["external_id"]
        and output.get("title") == requested["title"]
        and output.get("summary") == requested["summary"]
        # GitHub reports an empty text body as null.
        and (output.get("text") or "") == requested["text"]
        and ("details_url" not in payload or run.get("details_url") == payload["details_url"])
    )


def _is_interim_failure(run: dict[str, Any]) -> bool:
    """Return whether a check's failure only blocks until an evaluation finishes."""
    external_id = run.get("external_id")
    return (
        run.get("conclusion") == "failure"
        and isinstance(external_id, str)
        and external_id.startswith(PENDING_CHECK_EXTERNAL_ID_PREFIX)
    )


def _dco_repository_path(repository: str) -> str:
    """Validate an exact repository name before using it in a DCO REST path."""
    if (
        not isinstance(repository, str)
        or not repository.isascii()
        or len(repository) > 512
        or not _REPOSITORY_FULL_NAME_RE.fullmatch(repository)
        or any(component in {".", ".."} for component in repository.split("/"))
    ):
        raise ValueError("repository must be a GitHub-safe ASCII owner/repository name")
    return repository


def _is_github_repository_id_alias(request_path: str, next_path: str) -> bool:
    """Whether GitHub's repository-ID route names the requested resource."""
    request_match = _NAMED_REPOSITORY_ENDPOINT_RE.fullmatch(request_path)
    next_match = _ID_REPOSITORY_ENDPOINT_RE.fullmatch(next_path)
    return (
        request_match is not None
        and next_match is not None
        and request_match.group("suffix") == next_match.group("suffix")
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build one JSON object while rejecting ambiguous duplicate names."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object contains a duplicate key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> NoReturn:
    """Reject non-standard numeric constants accepted by Python's JSON parser."""
    raise ValueError(f"JSON response contains the non-standard constant {value}")


def _validate_json_nesting(value: str) -> None:
    """Enforce a parser-independent bound on JSON container nesting."""
    depth = 0
    in_string = False
    escaped = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_RESPONSE_DEPTH:
                raise ValueError("JSON response exceeds the nesting-depth limit")
        elif character in "]}":
            depth = max(0, depth - 1)


class GitHubError(RuntimeError):
    """Base class for GitHub API failures."""


class InstallationRepositoriesChangedError(GitHubError):
    """The installation membership count changed between durable listing pages."""


class GitHubOperationStoppedError(GitHubError):
    """The caller requested a stop between GitHub API operations."""


class GitHubAPIError(GitHubError):
    """A non-success GitHub API response."""

    def __init__(self, status_code: int, method: str, path: str, message: str) -> None:
        super().__init__(f"GitHub API {method} {path} returned {status_code}: {message}")
        self.status_code = status_code
        self.method = method
        self.path = path
        self.message = message


class GitHubRateLimitError(GitHubAPIError):
    """GitHub asked the caller to wait before retrying."""

    def __init__(
        self,
        status_code: int,
        method: str,
        path: str,
        message: str,
        retry_after_seconds: int,
        *,
        global_scope: bool = False,
        backpressure_recorded: bool = False,
    ) -> None:
        super().__init__(status_code, method, path, message)
        self.retry_after_seconds = retry_after_seconds
        # Primary installation-token exhaustion is scoped to that
        # installation. A Retry-After/429 response is treated as a shared
        # secondary limit so every pod pauses conservatively.
        self.global_scope = global_scope
        self.backpressure_recorded = backpressure_recorded
        self._fallback_backpressure: tuple[QueueStore, int | None] | None = None

    async def persist_backpressure(self, store: QueueStore, installation_id: int | None) -> None:
        """Record limits not already recorded by the shared REST client."""
        scope = None if self.global_scope else installation_id
        if self.backpressure_recorded or self._fallback_backpressure == (store, scope):
            return
        await asyncio.to_thread(
            store.record_provider_backpressure,
            scope,
            "GitHub API rate limit",
            self.retry_after_seconds,
        )
        self._fallback_backpressure = (store, scope)


class GitHubListingFilterError(GitHubError):
    """A filtered listing held an entry that its filter excludes."""


class GitHubBackpressureWriteError(GitHubError):
    """The client observed a provider pause but could not persist it."""


class PullRequestTooLargeError(GitHubError):
    """A pull request exceeds a supported API completeness bound."""


class MergeCandidateReplacedError(GitHubError):
    """GitHub proved the candidate ref now contains a different queue entry."""


@dataclass(frozen=True, slots=True)
class InstallationToken:
    """Cached installation token and conservative expiry."""

    value: str = field(repr=False)
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class _QueueCheck:
    installation_id: int
    repository: str
    sha: str
    name: str
    external_id: str


@dataclass(frozen=True, slots=True)
class _RepositoryInstallationMembership:
    """One generation-bound policy-repository membership observation."""

    authority_generation: int
    included: bool
    checked_at: datetime


@dataclass(frozen=True, slots=True)
class _BoundedJsonResponse:
    """Parsed JSON plus the bounded retry metadata needed after HTTP 200."""

    payload: Any
    status_code: int
    retry_after: str | None
    rate_limit_remaining: str | None
    rate_limit_reset: str | None
    has_link: bool = False


@dataclass(frozen=True, slots=True)
class AuthorityPullPage:
    """One validated page of pull requests for authority discovery."""

    pulls: list[dict[str, Any]]
    next_page: int
    last_number: int


@dataclass(frozen=True, slots=True)
class InstallationRepositoryPage:
    """One validated page of repositories accessible to an installation."""

    repositories: list[dict[str, Any]]
    total_count: int
    next_page: int


@dataclass(slots=True)
class _RequestState:
    timing: RequestTiming
    outcome: str = "exception"


class RegularFileRead(Protocol):
    async def __call__(self, path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> str | None:
        raise NotImplementedError


class _PinnedFiles:
    """Prove file types for one installation, repository and immutable commit."""

    def __init__(
        self, client: GitHubClient, installation: int, repo: str, ref: str, paths: tuple[str, ...]
    ) -> None:
        self.client = client
        self.installation = installation
        self.repo = repo
        self.ref = ref
        self.root: str | None = None
        self.wanted: dict[str, set[str]] = {}
        self.children: dict[tuple[str, str], dict[str, tuple[str, str] | None]] = {}
        for path in paths:
            parent = ""
            for name in path.split("/"):
                self.wanted.setdefault(parent, set()).add(name)
                parent += name + "/"

    async def read(self, path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> str | None:
        try:
            if self.root is None:
                require_object_id(self.ref)
                commit = await self.client._get_bounded_json(
                    f"/repos/{self.repo}/git/commits/{self.ref}",
                    self.installation,
                    max_bytes=MAX_MERGE_COMMIT_RESPONSE_BYTES,
                )
                self.root = commit_tree_id(commit, self.ref)
            tree_id = self.root
            parent = ""
            parts = path.split("/")
            for index, name in enumerate(parts):
                key = (parent, tree_id)
                saved = self.children.get(key, {})
                if name in saved:
                    entry = saved[name]
                else:
                    tree = await self.client._get_bounded_json(
                        f"/repos/{self.repo}/git/trees/{tree_id}",
                        self.installation,
                        max_bytes=MAX_MERGE_TREE_RESPONSE_BYTES,
                    )
                    entries = immediate_tree_entries(tree, tree_id)
                    if wanted := self.wanted.get(parent):
                        self.children[key] = {child: entries.get(child) for child in wanted}
                    entry = entries.get(name)
                if entry is None:
                    return None
                mode, tree_id = entry
                allowed_modes = {"100644", "100755"} if index == len(parts) - 1 else {"040000"}
                if mode not in allowed_modes:
                    raise GitHubError("policy paths must name regular files in regular directories")
                parent += name + "/"
        except MergeTreeEvidenceError as error:
            raise GitHubError("GitHub did not prove the policy file's Git object type") from error
        content = await self.client.get_file_text(
            self.installation, self.repo, path, ref=self.ref, max_bytes=max_bytes
        )
        if content is None:
            raise GitHubError("GitHub could not read the regular policy file found in the tree")
        return content


MAX_CHECK_PROBES: Final = 20


def _complete_nodes(connection: object) -> list[Any] | None:
    if not isinstance(connection, dict):
        return None
    nodes = connection.get("nodes")
    page = connection.get("pageInfo")
    if (
        not isinstance(nodes, list)
        or type(connection.get("totalCount")) is not int
        or connection["totalCount"] != len(nodes)
        or not isinstance(page, dict)
        or page.get("hasNextPage") is not False
    ):
        return None
    return nodes


def _no_app_runs(value: object, sha: str) -> bool:
    if not isinstance(value, dict) or value.get("oid") != sha:
        return False
    suites = _complete_nodes(value.get("checkSuites"))
    if suites == []:
        return True
    # GitHub can create a suite even when the App never publishes a run.
    # Don't infer absence from a truncated suite or just the latest runs.
    return (
        suites is not None
        and len(suites) == 1
        and isinstance(suites[0], dict)
        and isinstance(suites[0].get("id"), str)
        and bool(suites[0]["id"])
        and _complete_nodes(suites[0].get("checkRuns")) == []
    )


class GitHubClient:
    """GitHub App and installation API client.

    The caller supplies only an App ID and PEM key. Installation tokens are
    cached in memory and never logged or persisted.
    """

    def __init__(
        self,
        app_id: int,
        private_key: str,
        *,
        api_url: str = "https://api.github.com",
        api_version: str = "2026-03-10",
        timeout_seconds: float = 20,
        max_in_flight_requests: int = 8,
        transport: httpx.AsyncBaseTransport | None = None,
        tracing: Tracing | None = None,
        recovery_budget: RecoveryApiBudget | None = None,
    ) -> None:
        self.app_id = app_id
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a finite positive number")
        if (
            not isinstance(max_in_flight_requests, int)
            or isinstance(max_in_flight_requests, bool)
            or not 1 <= max_in_flight_requests <= 64
        ):
            raise ValueError("max_in_flight_requests must be an integer from 1 through 64")
        self._request_deadline_seconds = timeout_seconds
        self._request_semaphore = asyncio.Semaphore(max_in_flight_requests)
        self._tracing = tracing or Tracing(enabled=False)
        self._recovery_budget = recovery_budget
        self._suite_probe_resume: dict[int, float] = {}
        # Large PR pages must not evict the small reference/check responses
        # that save one primary-quota charge per unchanged unenrolled head.
        # The combined accounted-byte bound remains 32 MiB.
        self._discovery_cache = DiscoveryCache(
            max_bytes=24 * 1024 * 1024,
            compress=True,
            observer=lambda event: GITHUB_DISCOVERY_CACHE_EVENTS.labels("pages", event).inc(),
        )
        self._compact_discovery_cache = DiscoveryCache(
            max_bytes=8 * 1024 * 1024,
            max_entry_bytes=64 * 1024,
            max_entries=8192,
            observer=lambda event: GITHUB_DISCOVERY_CACHE_EVENTS.labels("compact", event).inc(),
        )
        self._observe_discovery_cache("pages", self._discovery_cache)
        self._observe_discovery_cache("compact", self._compact_discovery_cache)
        try:
            loaded_key = serialization.load_pem_private_key(private_key.encode(), password=None)
        except (TypeError, ValueError) as error:
            msg = "GitHub App private key is not a valid unencrypted PEM private key"
            raise ValueError(msg) from error
        if not isinstance(loaded_key, RSAPrivateKey):
            msg = "GitHub App private key must be an RSA private key"
            raise ValueError(msg)
        self._private_key = loaded_key
        self._tokens: dict[tuple[int, bool], InstallationToken] = {}
        self._token_locks: dict[tuple[int, bool], asyncio.Lock] = {}
        # ``authority_generation`` comes from the durable PostgreSQL fence on
        # each claimed job. A repository-selection or identity webhook bumps
        # that generation, so every replica naturally bypasses its local cache
        # for the new generation. The short TTL repairs a missed delivery
        # without charging the App-wide quota for every evaluation.
        self._repository_installation_memberships: dict[
            tuple[int, str], _RepositoryInstallationMembership
        ] = {}
        self._repository_installation_membership_locks: dict[tuple[int, str], asyncio.Lock] = {}
        self._http = httpx.AsyncClient(
            base_url=api_url.rstrip("/"),
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "extra-codeowners",
                "X-GitHub-Api-Version": api_version,
            },
        )

    async def close(self) -> None:
        """Close pooled HTTP connections."""
        await self._http.aclose()

    def _app_jwt(self) -> str:
        now = datetime.now(UTC)
        payload = {
            "iat": int((now - timedelta(seconds=60)).timestamp()),
            "exp": int((now + timedelta(minutes=9)).timestamp()),
            "iss": str(self.app_id),
        }
        return str(jwt.encode(payload, self._private_key, algorithm="RS256"))

    async def verify_app_identity(
        self,
        *,
        stop: asyncio.Event | None = None,
    ) -> None:
        """Verify that these credentials authenticate as the configured App ID."""
        response = await self._request(
            "GET",
            "/app",
            app_authenticated=True,
            stop=stop,
        )
        authenticated_app_id = response.get("id")
        if (
            isinstance(authenticated_app_id, bool)
            or not isinstance(authenticated_app_id, int)
            or authenticated_app_id != self.app_id
        ):
            raise GitHubError(
                "authenticated GitHub App identity does not match the configured App ID"
            )

    async def _installation_token(
        self,
        installation_id: int,
        *,
        stop: asyncio.Event | None = None,
        queue_read: bool = False,
    ) -> str:
        key = (installation_id, queue_read)
        self._raise_if_stopped(stop)
        cached = self._tokens.get(key)
        now = datetime.now(UTC)
        if cached is not None and cached.expires_at > now + timedelta(minutes=5):
            return cached.value

        lock = self._token_locks.setdefault(key, asyncio.Lock())
        async with lock:
            self._raise_if_stopped(stop)
            cached = self._tokens.get(key)
            if cached is not None and cached.expires_at > now + timedelta(minutes=5):
                return cached.value
            response = await self._request(
                "POST",
                f"/app/installations/{installation_id}/access_tokens",
                app_authenticated=True,
                json={
                    "permissions": (
                        {"contents": "read", "pull_requests": "read", "merge_queues": "read"}
                        if queue_read
                        else {
                            "checks": "write",
                            "contents": "read",
                            "members": "read",
                            "pull_requests": "read",
                        }
                    )
                },
                stop=stop,
            )
            self._raise_if_stopped(stop)
            token = response.get("token")
            expires_at = response.get("expires_at")
            if not isinstance(token, str) or not isinstance(expires_at, str):
                msg = "installation-token response omitted token or expiry"
                raise GitHubError(msg)
            parsed_expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            self._tokens[key] = InstallationToken(token, parsed_expiry)
            return token

    async def _request(
        self,
        method: str,
        path: str,
        *,
        installation_id: int | None = None,
        app_authenticated: bool = False,
        unauthenticated: bool = False,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_not_found: bool = False,
        stop: asyncio.Event | None = None,
    ) -> dict[str, Any]:
        if int(app_authenticated) + int(installation_id is not None) + int(unauthenticated) != 1:
            msg = "request must use exactly one authentication mode"
            raise ValueError(msg)
        response = await self._api_response(
            method,
            path,
            installation_id=installation_id,
            app_authenticated=app_authenticated,
            unauthenticated=unauthenticated,
            params=params,
            json=json,
            headers=headers,
            allow_not_found=allow_not_found,
            stop=stop,
        )
        if allow_not_found and response.status_code == 404:
            return {}
        if response.is_success:
            if response.status_code == 204 or not response.content:
                return {}
            value = response.json()
            if not isinstance(value, dict):
                msg = f"expected object response from {method} {path}"
                raise GitHubError(msg)
            return value
        self._raise_api_error(
            response,
            method,
            path,
            app_authenticated=app_authenticated,
        )
        raise AssertionError("unreachable")  # pragma: no cover

    async def _admit_request(
        self, installation_id: int | None, method: str, path: str, span: Span
    ) -> BudgetReceipt | None:
        if self._recovery_budget is not None:
            try:
                # A different reader or replica may have observed a limit
                # after this job began. Check before every physical attempt,
                # including App-authenticated, streamed and GraphQL requests.
                await asyncio.to_thread(
                    self._recovery_budget.check_provider_backpressure, installation_id
                )
                if installation_id is None or path == "/graphql":
                    return None
                return await asyncio.to_thread(
                    self._recovery_budget.admit,
                    installation_id,
                    recovery=REQUEST_LANE.get() == "recovery",
                )
            except RecoveryBudgetDeferredError as error:
                # Record while the request span is still open, before the
                # exhausted-quota path becomes a provider-style error.
                span.set_attribute("github.quota.deferred_reason", error.reason)
                if not isinstance(error, ProviderQuotaExhaustedError):
                    raise
                raise GitHubRateLimitError(
                    403,
                    method,
                    path,
                    "installation REST core quota is exhausted",
                    error.retry_after_seconds,
                ) from error
        return None

    async def _observe_quota(
        self,
        installation_id: int | None,
        response: httpx.Response,
        span: Span,
        *,
        not_modified_receipt: BudgetReceipt | None = None,
    ) -> None:
        # A rejected token may expose the unauthenticated/IP quota. The
        # attempt stays charged, but its headers cannot replace this budget.
        if response.status_code == 401:
            span.set_attribute("github.quota.core_headers_valid", False)
            span.set_attribute("github.quota.ignored_rejected_token", True)
            span.set_attribute("github.quota.observation", "rejected_token")
            return
        quota, issue = CoreQuota.inspect_headers(response.headers)
        span.set_attribute("github.quota.core_headers_valid", quota is not None)
        # A logical span can contain multiple HTTP attempts. Always replace
        # this state, including on success after an earlier rejected response.
        span.set_attribute("github.quota.observation", issue or "accepted")
        if quota is None:
            return
        span.set_attribute("github.quota.limit", quota.limit)
        span.set_attribute("github.quota.remaining", quota.remaining)
        span.set_attribute("github.quota.reset_at", int(quota.reset_at.timestamp()))
        if installation_id is not None and self._recovery_budget is not None:
            if not_modified_receipt is None:
                await asyncio.to_thread(self._recovery_budget.observe, installation_id, quota)
                return
            await asyncio.to_thread(
                self._recovery_budget.observe,
                installation_id,
                quota,
                not_modified_receipt=not_modified_receipt,
            )

    @asynccontextmanager
    async def _request_scope(
        self,
        method: str,
        path: str,
        authentication: str,
        *,
        streaming: bool = False,
        stop: asyncio.Event | None = None,
    ) -> AsyncIterator[_RequestState]:
        operation = _request_operation(method, path)
        work_class = REQUEST_LANE.get()
        outcome = "exception"
        started = time.perf_counter()
        try:
            with self._tracing.span(
                "github.stream_request" if streaming else "github.request",
                attributes={
                    "github.operation": operation,
                    "github.authentication": authentication,
                    "queue.work_class": work_class,
                    "http.request.method": method,
                },
                private_attributes={"github.path": path},
                reconciliation_request=True,
            ) as span:
                state = _RequestState(RequestTiming(span, operation, authentication, work_class))
                # Token exchange, permit acquisition, retries, and the streamed
                # response lifetime all draw from one wall-clock budget.
                async with asyncio.timeout(self._request_deadline_seconds):
                    yield state
                outcome = state.outcome
        except RecoveryBudgetDeferredError:
            outcome = "budget_deferred"
            GITHUB_RECOVERY_BUDGET_DEFERRALS.labels(operation).inc()
            raise
        except (TimeoutError, httpx.TimeoutException) as error:
            outcome = "timeout"
            if stop is not None and stop.is_set():
                outcome = "stopped"
                raise GitHubOperationStoppedError(
                    "GitHub operation stopped during a request"
                ) from error
            if isinstance(error, TimeoutError):
                raise GitHubError("GitHub API request exceeded its wall-clock deadline") from error
            raise
        except httpx.HTTPError:
            outcome = "transport_error"
            raise
        except GitHubOperationStoppedError:
            outcome = "stopped"
            raise
        finally:
            GITHUB_API_REQUESTS.labels(operation, authentication, outcome).inc()
            GITHUB_API_REQUEST_SECONDS.labels(operation, authentication, outcome).observe(
                time.perf_counter() - started
            )

    @asynccontextmanager
    async def _physical_request(
        self,
        timing: RequestTiming,
        installation_id: int | None,
        method: str,
        path: str,
        *,
        attempt: int,
        conditional: bool,
    ) -> AsyncIterator[BudgetReceipt | None]:
        async with timing.slot(self._request_semaphore):
            with timing.phase("quota_admission"):
                receipt = await self._admit_request(installation_id, method, path, timing.span)
            GITHUB_PHYSICAL_REQUESTS.labels(*timing.labels).inc()
            timing.span.set_attribute("github.retry_count", attempt)
            timing.span.set_attribute("github.request.conditional", conditional)
            yield receipt

    async def _account_for_response(
        self,
        timing: RequestTiming,
        installation_id: int | None,
        response: httpx.Response,
        *,
        not_modified_receipt: BudgetReceipt | None = None,
    ) -> None:
        try:
            with timing.phase("quota_accounting"):
                await self._observe_quota(
                    installation_id,
                    response,
                    timing.span,
                    not_modified_receipt=not_modified_receipt,
                )
        except BaseException:
            await response.aclose()
            raise

    async def _observe_rest_rate_limit(
        self,
        response: httpx.Response,
        installation_id: int | None,
        *,
        app_authenticated: bool,
    ) -> None:
        """Persist an observed response even when its caller discards the read."""
        if self._recovery_budget is None or response.status_code not in {403, 429}:
            return
        if installation_id is None and not app_authenticated:
            return
        message = self._response_message(response)
        delay = self._retry_delay(response, message)
        if delay is None:
            return
        global_scope = self._is_global_rate_limit(response, app_authenticated=app_authenticated)
        GITHUB_RATE_LIMIT_EVENTS.labels("global" if global_scope else "installation").inc()
        recorded = asyncio.create_task(
            asyncio.to_thread(
                self._recovery_budget.store.record_provider_backpressure,
                None if global_scope else installation_id,
                "GitHub REST rate limit",
                delay,
            )
        )
        try:
            try:
                await asyncio.shield(recorded)
            except asyncio.CancelledError:
                await recorded
                raise
        except Exception as error:
            raise GitHubBackpressureWriteError(
                "could not persist GitHub REST rate limit"
            ) from error
        response.extensions[_SHARED_BACKPRESSURE_RECORDED] = True

    def _evict_rejected_token(self, installation_id: int, queue_read: bool, token: str) -> None:
        key = (installation_id, queue_read)
        cached = self._tokens.get(key)
        if cached is not None and cached.value == token:
            self._tokens.pop(key, None)

    def _request_response_outcome(
        self,
        state: _RequestState,
        response: httpx.Response,
        *,
        allow_not_found: bool,
        allow_not_modified: bool = True,
    ) -> None:
        state.outcome = _request_outcome(response, allow_not_found=allow_not_found)
        span = state.timing.span
        span.set_attribute("http.response.status_code", response.status_code)
        if state.outcome not in {"success", "not_found"} and not (
            allow_not_modified and state.outcome == "not_modified"
        ):
            self._tracing.mark_error(span, f"HTTP {response.status_code}")

    async def _api_response(
        self,
        method: str,
        path: str,
        *,
        installation_id: int | None = None,
        app_authenticated: bool = False,
        unauthenticated: bool = False,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_not_found: bool = False,
        stop: asyncio.Event | None = None,
        conditional_discovery: bool = False,
        discovery_cache_status: CacheLookupStatus | None = None,
    ) -> httpx.Response:
        """Send a public, App, or installation request with bounded retries."""
        retry_discovery = (
            method == "GET"
            and installation_id is not None
            and not app_authenticated
            and not unauthenticated
            and discovery_cache_status is not None
        )
        attempts = 3 if retry_discovery else (1 if app_authenticated or unauthenticated else 2)
        refreshed_token = False
        retried_transient = False
        authentication = (
            "public" if unauthenticated else "app" if app_authenticated else "installation"
        )
        async with self._request_scope(method, path, authentication, stop=stop) as state:
            timing = state.timing
            span = timing.span
            if discovery_cache_status is not None:
                span.set_attribute("github.discovery.cache", self._discovery_cache_for(path)[0])
                span.set_attribute("github.discovery.lookup", discovery_cache_status)
            for attempt in range(attempts):
                self._raise_if_stopped(stop)
                token: str | None = None
                request_headers = headers or {}
                if attempt:
                    # A retry must fetch a fresh representation, including
                    # after a transient discovery failure.
                    request_headers = {
                        key: value
                        for key, value in request_headers.items()
                        if key.lower() not in {"if-none-match", "if-modified-since"}
                    }
                with timing.phase("authentication"):
                    if unauthenticated:
                        pass
                    elif app_authenticated:
                        token = self._app_jwt()
                        request_headers = {
                            **request_headers,
                            "Authorization": f"Bearer {token}",
                        }
                    else:
                        assert installation_id is not None
                        token = await self._installation_token(installation_id, stop=stop)
                        request_headers = {
                            **request_headers,
                            "Authorization": f"Bearer {token}",
                        }
                self._raise_if_stopped(stop)
                budget_installation = installation_id if authentication == "installation" else None
                async with self._physical_request(
                    timing,
                    budget_installation,
                    method,
                    path,
                    attempt=attempt,
                    conditional=any(key.lower() == "if-none-match" for key in request_headers),
                ) as receipt:
                    response: httpx.Response | None
                    try:
                        with timing.phase("http"):
                            response = await self._http.request(
                                method,
                                path,
                                params=params,
                                json=json,
                                headers=request_headers,
                            )
                    except httpx.RemoteProtocolError:
                        if not retry_discovery or retried_transient or attempt + 1 >= attempts:
                            raise
                        # The request may have reached GitHub. Keep its
                        # quota reservation; there is no response to observe.
                        response = None
                    if response is not None:
                        # Catch limits before another await can discard the response.
                        await self._observe_rest_rate_limit(
                            response, budget_installation, app_authenticated=app_authenticated
                        )
                        refundable = (
                            conditional_discovery
                            and authentication == "installation"
                            and method == "GET"
                            and response.status_code == 304
                            and bool(request_headers.get("If-None-Match"))
                            and (stop is None or not stop.is_set())
                        )
                        await self._account_for_response(
                            timing,
                            budget_installation,
                            response,
                            not_modified_receipt=receipt if refundable else None,
                        )
                self._raise_if_stopped(stop)
                if (
                    response is not None
                    and response.status_code == 401
                    and not app_authenticated
                    and not unauthenticated
                    and not refreshed_token
                ):
                    assert installation_id is not None
                    assert token is not None
                    self._evict_rejected_token(installation_id, False, token)
                    refreshed_token = True
                    continue
                if response is None or (
                    retry_discovery
                    and not retried_transient
                    and response.status_code in {500, 502, 503, 504}
                    and "retry-after" not in response.headers
                    and attempt + 1 < attempts
                ):
                    retried_transient = True
                    if response is None:
                        span.set_attribute(
                            "github.discovery.transient_retry_error", "remote_protocol"
                        )
                    else:
                        span.set_attribute(
                            "github.discovery.transient_retry_status_code",
                            response.status_code,
                        )
                        await response.aclose()
                    # No permit or database transaction is held while
                    # waiting. The original operation deadline still applies.
                    with timing.phase("retry_wait"):
                        if stop is None:
                            await asyncio.sleep(1)
                        else:
                            with suppress(TimeoutError):
                                await asyncio.wait_for(stop.wait(), timeout=1)
                    self._raise_if_stopped(stop)
                    continue
                self._request_response_outcome(state, response, allow_not_found=allow_not_found)
                return response
        raise AssertionError("unreachable")  # pragma: no cover

    @asynccontextmanager
    async def _authenticated_streaming_response(
        self,
        method: str,
        path: str,
        installation_id: int,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_not_found: bool = False,
        queue_read: bool = False,
    ) -> AsyncIterator[httpx.Response]:
        """Return an open streamed response, refreshing a rejected token once.

        The context owns the returned response. It holds the client-wide
        request permit until the caller has consumed and closed the body, so
        bounded streamed reads cannot bypass the configured API concurrency
        limit. A rejected response is closed before its cached token is
        evicted and retried.
        """
        async with self._request_scope(method, path, "installation", streaming=True) as state:
            timing = state.timing
            for attempt in range(2):
                with timing.phase("authentication"):
                    token = (
                        await self._installation_token(installation_id, queue_read=True)
                        if queue_read
                        else await self._installation_token(installation_id)
                    )
                request = self._http.build_request(
                    method,
                    path,
                    params=params,
                    json=json,
                    headers={**(headers or {}), "Authorization": f"Bearer {token}"},
                )
                async with self._physical_request(
                    timing,
                    installation_id,
                    method,
                    path,
                    attempt=attempt,
                    conditional="if-none-match" in request.headers,
                ):
                    with timing.phase("http"):
                        response = await self._http.send(request, stream=True)
                    await self._account_for_response(timing, installation_id, response)
                    if response.status_code == 401 and attempt == 0:
                        await response.aclose()
                        self._evict_rejected_token(installation_id, queue_read, token)
                        continue
                    self._request_response_outcome(
                        state, response, allow_not_found=allow_not_found, allow_not_modified=False
                    )
                    with timing.phase("body"):
                        try:
                            yield response
                        finally:
                            await response.aclose()
                    return
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    async def _bounded_error_response(response: httpx.Response, max_bytes: int) -> httpx.Response:
        """Read a bounded error prefix into a response safe for error parsing."""
        limit = max(0, min(max_bytes, 1000))
        content = bytearray()
        if limit:
            async for chunk in response.aiter_bytes(chunk_size=min(limit, 64 * 1024)):
                remaining = limit - len(content)
                content.extend(chunk[:remaining])
                if len(content) == limit:
                    break
        # aiter_bytes() has already decoded transfer/content encodings. Do not
        # make the synthetic response decode the bounded prefix a second time.
        headers = [
            (name, value)
            for name, value in response.headers.multi_items()
            if name.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
        ]
        return httpx.Response(
            response.status_code,
            headers=headers,
            content=bytes(content),
            request=response.request,
        )

    @staticmethod
    def _response_message(response: httpx.Response) -> str:
        message = response.text[:1000]
        try:
            body = response.json()
            if isinstance(body, dict) and isinstance(body.get("message"), str):
                message = body["message"][:1000]
        except ValueError:
            return message
        return message

    @staticmethod
    def _bounded_retry_delay(
        retry_after: str | None,
        rate_limit_reset: str | None,
    ) -> int:
        """Normalize provider retry metadata to the service's safe delay range."""
        delay: float | None = None
        if retry_after is not None:
            try:
                delay = float(retry_after)
            except ValueError:
                try:
                    parsed = parsedate_to_datetime(retry_after)
                    delay = (parsed - datetime.now(UTC)).total_seconds()
                except (TypeError, ValueError, OverflowError):
                    delay = None
        if delay is None and rate_limit_reset is not None:
            try:
                delay = float(rate_limit_reset) - datetime.now(UTC).timestamp()
            except ValueError:
                delay = None
        if delay is not None and not math.isfinite(delay):
            delay = None
        return max(1, min(math.ceil(delay if delay is not None else 60), 86_400))

    @classmethod
    def _retry_delay(cls, response: httpx.Response, message: str) -> int | None:
        retry_after = response.headers.get("retry-after")
        remaining = response.headers.get("x-ratelimit-remaining")
        is_limited = response.status_code == 429 or (
            response.status_code == 403
            and (retry_after is not None or remaining == "0" or "rate limit" in message.lower())
        )
        if not is_limited:
            return None
        return cls._bounded_retry_delay(
            retry_after,
            response.headers.get("x-ratelimit-reset"),
        )

    @staticmethod
    def _is_global_rate_limit(response: httpx.Response, *, app_authenticated: bool) -> bool:
        return (
            app_authenticated
            or response.status_code == 429
            or response.headers.get("retry-after") is not None
        )

    @classmethod
    def _raise_api_error(
        cls,
        response: httpx.Response,
        method: str,
        path: str,
        *,
        app_authenticated: bool = False,
    ) -> NoReturn:
        message = cls._response_message(response)
        retry_after = cls._retry_delay(response, message)
        if retry_after is not None:
            global_scope = cls._is_global_rate_limit(response, app_authenticated=app_authenticated)
            recorded = response.extensions.get(_SHARED_BACKPRESSURE_RECORDED) is True
            if not recorded:
                GITHUB_RATE_LIMIT_EVENTS.labels("global" if global_scope else "installation").inc()
            raise GitHubRateLimitError(
                response.status_code,
                method,
                path,
                message,
                retry_after,
                global_scope=global_scope,
                backpressure_recorded=recorded,
            )
        raise GitHubAPIError(response.status_code, method, path, message)

    @staticmethod
    def _discovery_key(
        path: str, installation_id: int, params: dict[str, Any]
    ) -> tuple[int, str, str]:
        return (
            installation_id,
            path,
            json_module.dumps(params, sort_keys=True, separators=(",", ":")),
        )

    def _discovery_cache_for(self, path: str) -> tuple[str, DiscoveryCache]:
        if _request_operation("GET", path) in {"check.list", "repository.ref"}:
            return "compact", self._compact_discovery_cache
        return "pages", self._discovery_cache

    @staticmethod
    def _observe_discovery_cache(name: str, cache: DiscoveryCache) -> None:
        GITHUB_DISCOVERY_CACHE_BYTES.labels(name).set(cache.bytes_used)
        GITHUB_DISCOVERY_CACHE_ENTRIES.labels(name).set(cache.entry_count)

    async def _discovery_response(
        self,
        path: str,
        installation_id: int,
        *,
        params: dict[str, Any],
        stop: asyncio.Event | None,
    ) -> httpx.Response:
        """Revalidate one discovery page; a local cache hit is never sufficient."""
        key = self._discovery_key(path, installation_id, params)
        cache_name, cache = self._discovery_cache_for(path)
        cached, cache_status = cache.lookup(key)
        GITHUB_DISCOVERY_CACHE_LOOKUPS.labels(cache_name, "hit" if cached else "miss").inc()
        # Only the caller's successful body and pagination validation restores
        # this entry. An error after HTTP revalidation must not retain it.
        cache.remove(key)
        self._observe_discovery_cache(cache_name, cache)
        try:
            response = await self._api_response(
                "GET",
                path,
                installation_id=installation_id,
                params=params,
                headers={"If-None-Match": cached.etag} if cached else None,
                stop=stop,
                conditional_discovery=cached is not None,
                discovery_cache_status=cache_status,
            )
            self._raise_if_stopped(stop)
            if response.status_code == 304:
                if cached is None or response.request.headers.get("if-none-match") != cached.etag:
                    raise GitHubError("GitHub returned 304 without a matching discovery response")
                links = (
                    response.headers.get_list("link")
                    if "link" in response.headers
                    else cached.links
                )
                # Reconstruct only the entity validator and pagination fields.
                # The saved bytes are already decoded; replaying content-encoding
                # would try to decompress them a second time.
                response_headers = [
                    ("etag", response.headers.get("etag", cached.etag)),
                    ("content-type", "application/json"),
                    *(("link", link) for link in links),
                    *(
                        (name, response.headers[name])
                        for name in ("cache-control", "vary")
                        if name in response.headers
                    ),
                ]
                return httpx.Response(
                    200,
                    content=cached.body,
                    headers=response_headers,
                    request=response.request,
                )
            cache.remove(key)
            self._observe_discovery_cache(cache_name, cache)
            return response
        except BaseException:
            cache.remove(key)
            self._observe_discovery_cache(cache_name, cache)
            raise

    def _remember_discovery_response(
        self,
        path: str,
        installation_id: int,
        params: dict[str, Any],
        response: httpx.Response,
    ) -> None:
        """Retain a page only after its caller validates the body and pagination."""
        key = self._discovery_key(path, installation_id, params)
        cache_name, cache = self._discovery_cache_for(path)
        cache.remove(key)
        self._observe_discovery_cache(cache_name, cache)
        directives = response.headers.get("cache-control", "").lower().split(",")
        if any(value.strip() == "no-store" for value in directives):
            GITHUB_DISCOVERY_CACHE_EVENTS.labels(cache_name, "skipped_no_store").inc()
            return
        if any(value.strip() == "*" for value in response.headers.get("vary", "").split(",")):
            GITHUB_DISCOVERY_CACHE_EVENTS.labels(cache_name, "skipped_vary").inc()
            return
        if not response.headers.get("etag"):
            GITHUB_DISCOVERY_CACHE_EVENTS.labels(cache_name, "skipped_no_validator").inc()
            return
        # A missing validator or oversized page costs another full request;
        # it must not prevent discovery or manufacture an empty response.
        with suppress(ValueError):
            cache.put(
                key,
                CacheEntry(
                    body=response.content,
                    etag=response.headers.get("etag", ""),
                    links=tuple(response.headers.get_list("link")),
                ),
            )
        self._observe_discovery_cache(cache_name, cache)

    async def _get_list(
        self,
        path: str,
        installation_id: int,
        *,
        params: dict[str, Any] | None = None,
        max_items: int | None = None,
        stop: asyncio.Event | None = None,
        conditional_discovery: bool = False,
    ) -> list[dict[str, Any]]:
        query = {**(params or {}), "per_page": 100}
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            self._raise_if_stopped(stop)
            query["page"] = page
            if conditional_discovery:
                response = await self._discovery_response(
                    path, installation_id, params=query, stop=stop
                )
            else:
                response = await self._api_response(
                    "GET",
                    path,
                    installation_id=installation_id,
                    params=query,
                    stop=stop,
                )
            self._raise_if_stopped(stop)
            if not response.is_success:
                self._raise_api_error(response, "GET", path)
            page_items = response.json()
            if not isinstance(page_items, list):
                msg = f"expected list response from GET {path}"
                raise GitHubError(msg)
            for item in page_items:
                if not isinstance(item, dict):
                    msg = f"expected object items from GET {path}"
                    raise GitHubError(msg)
                items.append(item)
                if max_items is not None and len(items) > max_items:
                    msg = f"GET {path} exceeded the supported {max_items}-item limit"
                    raise PullRequestTooLargeError(msg)
            has_next = self._response_has_next_page(response, page, len(page_items))
            if conditional_discovery:
                self._remember_discovery_response(path, installation_id, query, response)
            if not has_next:
                break
            page += 1
        return items

    @staticmethod
    def _raise_if_stopped(stop: asyncio.Event | None) -> None:
        if stop is not None and stop.is_set():
            raise GitHubOperationStoppedError("GitHub operation stopped between requests")

    @staticmethod
    def _split_link_header(value: str) -> list[str]:
        """Split a Link field without treating URL or quoted commas as separators."""
        parts: list[str] = []
        start = 0
        in_url = False
        in_quote = False
        escaped = False
        for index, character in enumerate(value):
            if in_quote:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    in_quote = False
                continue
            if character == '"':
                in_quote = True
            elif character == "<":
                if in_url:
                    raise GitHubError("GitHub pagination Link header is malformed")
                in_url = True
            elif character == ">":
                if not in_url:
                    raise GitHubError("GitHub pagination Link header is malformed")
                in_url = False
            elif character == "," and not in_url:
                part = value[start:index].strip()
                if not part:
                    raise GitHubError("GitHub pagination Link header is malformed")
                parts.append(part)
                start = index + 1
        if in_url or in_quote or escaped:
            raise GitHubError("GitHub pagination Link header is malformed")
        part = value[start:].strip()
        if not part:
            raise GitHubError("GitHub pagination Link header is malformed")
        parts.append(part)
        return parts

    @classmethod
    def _next_link_target(
        cls,
        response: httpx.Response,
    ) -> str | None | Literal[False]:
        """Return the unique next target, False for a terminal Link, or None if absent."""
        values = response.headers.get_list("link")
        if not values:
            return None
        entries = cls._split_link_header(",".join(values))
        next_target: str | None = None
        for entry in entries:
            match = re.match(r"^\s*<([^<>]+)>\s*", entry)
            if match is None:
                raise GitHubError("GitHub pagination Link header is malformed")
            target = match.group(1)
            position = match.end()
            parameters: dict[str, str] = {}
            while position < len(entry):
                parameter = _LINK_PARAMETER_RE.match(entry, position)
                if parameter is None:
                    raise GitHubError("GitHub pagination Link header is malformed")
                name = parameter.group(1).casefold()
                if name in parameters:
                    raise GitHubError("GitHub pagination Link header repeats a parameter")
                quoted_value = parameter.group(2)
                value = (
                    re.sub(r"\\(.)", r"\1", quoted_value)
                    if quoted_value is not None
                    else parameter.group(3)
                )
                parameters[name] = value
                position = parameter.end()
            relations = parameters.get("rel", "").casefold().split()
            if "next" not in relations:
                continue
            if next_target is not None:
                raise GitHubError("GitHub pagination Link header has multiple next links")
            next_target = target
        return next_target if next_target is not None else False

    @classmethod
    def _response_has_next_page(
        cls,
        response: httpx.Response,
        current_page: int,
        page_item_count: int,
        *,
        full_page_fallback: bool = True,
    ) -> bool:
        """Validate pagination metadata and decide whether another page exists."""
        target = cls._next_link_target(response)
        if target is None:
            return full_page_fallback and page_item_count == 100
        if target is False:
            return False

        try:
            next_url = urlsplit(target)
            request_url = urlsplit(str(response.request.url))
            next_scheme = next_url.scheme.casefold()
            request_scheme = request_url.scheme.casefold()
            next_port = next_url.port
            request_port = request_url.port
            if next_port is None:
                next_port = {"http": 80, "https": 443}.get(next_scheme)
            if request_port is None:
                request_port = {"http": 80, "https": 443}.get(request_scheme)
        except ValueError as error:
            raise GitHubError("GitHub pagination next link is invalid") from error
        if (
            not next_url.scheme
            or not next_url.netloc
            or next_url.username is not None
            or next_url.password is not None
            or next_url.fragment
            or next_scheme != request_scheme
            or next_url.hostname is None
            or request_url.hostname is None
            or next_url.hostname.casefold() != request_url.hostname.casefold()
            or next_port != request_port
            or (
                next_url.path != request_url.path
                and not _is_github_repository_id_alias(request_url.path, next_url.path)
            )
        ):
            GITHUB_PAGINATION_ENDPOINT_MISMATCHES.inc()
            raise GitHubError("GitHub pagination next link does not match the request endpoint")
        next_query = parse_qsl(next_url.query, keep_blank_values=True)
        request_query = parse_qsl(request_url.query, keep_blank_values=True)
        page_values = [value for name, value in next_query if name == "page"]
        request_page_values = [value for name, value in request_query if name == "page"]
        expected_page = current_page + 1
        if (
            len(page_values) != 1
            or not page_values[0].isascii()
            or not page_values[0].isdecimal()
            or int(page_values[0]) != expected_page
        ):
            raise GitHubError("GitHub pagination next link has an invalid page number")
        if (
            len(request_page_values) != 1
            or not request_page_values[0].isascii()
            or not request_page_values[0].isdecimal()
            or int(request_page_values[0]) != current_page
        ):
            raise GitHubError("GitHub pagination request has an invalid page number")
        next_non_page = sorted((name, value) for name, value in next_query if name != "page")
        request_non_page = sorted((name, value) for name, value in request_query if name != "page")
        if next_non_page != request_non_page:
            raise GitHubError("GitHub pagination next link changes the request query")
        return True

    async def _bounded_json_request(
        self,
        method: str,
        path: str,
        installation_id: int,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        max_bytes: int,
        queue_read: bool = False,
    ) -> _BoundedJsonResponse:
        """Read and parse one size-limited JSON response."""
        async with self._authenticated_streaming_response(
            method,
            path,
            installation_id,
            params=params,
            json=json,
            queue_read=queue_read,
        ) as response:
            if not response.is_success:
                error_response = await self._bounded_error_response(response, 1000)
                self._raise_api_error(error_response, method, path)

            content_length = response.headers.get("content-length")
            normalized_length = content_length.strip() if content_length is not None else ""
            declared_length = (
                int(normalized_length)
                if normalized_length.isascii() and normalized_length.isdecimal()
                else None
            )
            if declared_length is not None and declared_length > max_bytes:
                raise GitHubError(f"{method} {path} exceeds the {max_bytes}-byte response limit")

            content = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=min(max_bytes, 64 * 1024)):
                if len(chunk) > max_bytes - len(content):
                    raise GitHubError(
                        f"{method} {path} exceeds the {max_bytes}-byte response limit"
                    )
                content.extend(chunk)
            try:
                decoded = bytes(content).decode("utf-8")
                if decoded.startswith("\ufeff"):
                    raise ValueError("JSON response must not contain a UTF-8 BOM")
                _validate_json_nesting(decoded)
                payload = json_module.loads(
                    decoded,
                    object_pairs_hook=_unique_json_object,
                    parse_constant=_reject_json_constant,
                )
            except (UnicodeDecodeError, RecursionError, ValueError) as error:
                raise GitHubError(f"expected JSON response from {method} {path}") from error
            return _BoundedJsonResponse(
                payload=payload,
                status_code=response.status_code,
                retry_after=response.headers.get("retry-after"),
                rate_limit_remaining=response.headers.get("x-ratelimit-remaining"),
                rate_limit_reset=response.headers.get("x-ratelimit-reset"),
                has_link="link" in response.headers,
            )

    async def _get_bounded_json(
        self,
        path: str,
        installation_id: int,
        *,
        params: dict[str, Any] | None = None,
        max_bytes: int,
    ) -> Any:
        """Read and parse one size-limited GET response."""
        response = await self._bounded_json_request(
            "GET",
            path,
            installation_id,
            params=params,
            max_bytes=max_bytes,
        )
        return response.payload

    async def get_repository(self, installation_id: int, repository: str) -> dict[str, Any]:
        """Fetch current repository metadata using installation access."""
        return await self._request("GET", f"/repos/{repository}", installation_id=installation_id)

    async def get_branch_head(
        self,
        installation_id: int,
        repository: str,
        branch: str,
        *,
        stop: asyncio.Event | None = None,
    ) -> str:
        """Revalidate a target branch with GitHub and return its current commit."""
        if (
            not _REPOSITORY_FULL_NAME_RE.fullmatch(repository)
            or any(part in {".", ".."} for part in repository.split("/"))
            or not isinstance(branch, str)
            or not branch
            or len(branch) > 1024
            or any(part in {"", ".", ".."} for part in branch.split("/"))
            or any(ord(character) < 32 or ord(character) == 127 for character in branch)
        ):
            raise GitHubError("invalid repository or target branch reference")
        try:
            encoded_branch = quote(branch, safe="", encoding="utf-8", errors="strict")
        except UnicodeError as error:
            raise GitHubError("invalid target branch encoding") from error
        path = f"/repos/{repository}/git/ref/heads/{encoded_branch}"
        response = await self._discovery_response(path, installation_id, params={}, stop=stop)
        if not response.is_success:
            self._raise_api_error(response, "GET", path)
        if len(response.content) > 64 * 1024 or response.headers.get("link"):
            raise GitHubError("invalid target branch response size or pagination")
        try:
            decoded = response.content.decode("utf-8")
            _validate_json_nesting(decoded)
            payload = json_module.loads(
                decoded,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeError, RecursionError, ValueError) as error:
            raise GitHubError("expected JSON target branch reference") from error
        if not isinstance(payload, dict) or payload.get("ref") != f"refs/heads/{branch}":
            raise GitHubError("target branch response did not match the requested reference")
        target = payload.get("object")
        if (
            not isinstance(target, dict)
            or target.get("type") != "commit"
            or not isinstance(target.get("sha"), str)
            or re.fullmatch(r"[0-9a-f]{40}", target["sha"]) is None
        ):
            raise GitHubError("target branch reference did not identify a commit")
        self._raise_if_stopped(stop)
        self._remember_discovery_response(path, installation_id, {}, response)
        return str(target["sha"])

    async def get_pull(self, installation_id: int, repository: str, number: int) -> dict[str, Any]:
        """Fetch current pull request metadata."""
        return await self._request(
            "GET", f"/repos/{repository}/pulls/{number}", installation_id=installation_id
        )

    async def get_candidate_changed_paths(
        self,
        installation_id: int,
        repository: str,
        *,
        target_ref: str,
        target_sha: str,
        candidate_sha: str,
    ) -> CandidateChangedPaths:
        """Read the candidate's changes relative to the target, without file-list truncation."""
        try:
            if (
                not _REPOSITORY_FULL_NAME_RE.fullmatch(repository)
                or any(part in {".", ".."} for part in repository.split("/"))
                or not target_ref.startswith("refs/heads/")
                or target_ref == "refs/heads/"
                or target_sha == candidate_sha
            ):
                raise MergeTreeEvidenceError("invalid merge candidate repository or revision")
            require_object_id(target_sha)
            require_object_id(candidate_sha)

            async def read_commit(sha: str) -> Any:
                return await self._get_bounded_json(
                    f"/repos/{repository}/git/commits/{sha}",
                    installation_id,
                    max_bytes=MAX_MERGE_COMMIT_RESPONSE_BYTES,
                )

            candidate = await read_commit(candidate_sha)
            after = commit_tree_id(candidate, candidate_sha)
            if first_candidate_parent(candidate) != target_sha:
                owner, name = repository.split("/", 1)
                data = await self._graphql(
                    installation_id,
                    query=CANDIDATE_ANCESTRY_QUERY,
                    variables={
                        "owner": owner,
                        "repo": name,
                        "baseRef": target_ref,
                        "candidate": candidate_sha,
                    },
                    operation="merge candidate ancestry",
                    max_bytes=MAX_MERGE_QUEUE_RESPONSE_BYTES,
                    queue_read=True,
                )
                require_candidate_ancestry(
                    data.get("repository"), repository, target_sha, candidate_sha
                )
            before = commit_tree_id(await read_commit(target_sha), target_sha)
            if before == after:
                return CandidateChangedPaths(target_sha, candidate_sha, frozenset())

            # GitHub only returns the first 300 files from the Compare API.
            # A truncated tree also cannot prove that every changed path was reviewed.
            async def read_tree(tree_id: str) -> object:
                return await self._get_bounded_json(
                    f"/repos/{repository}/git/trees/{tree_id}",
                    installation_id,
                    params={"recursive": "1"},
                    max_bytes=MAX_MERGE_TREE_RESPONSE_BYTES,
                )

            paths = changed_paths(
                await read_tree(before),
                await read_tree(after),
                target_tree_id=before,
                candidate_tree_id=after,
            )
        except MergeTreeEvidenceError as error:
            raise GitHubError(str(error)) from error
        return CandidateChangedPaths(target_sha, candidate_sha, paths)

    async def installation_includes_repository(
        self,
        installation_id: int,
        repository: str,
        *,
        authority_generation: int = 0,
        refresh: bool = False,
    ) -> bool:
        """Return whether a repository is in this installation's current selection.

        A public repository can be readable with an installation token even when it
        is outside a selected-repositories installation. Query the App's repository
        installation instead, then bind its returned ID to the current installation.

        The App-authenticated endpoint uses one App-wide rate-limit budget. Cache a
        result by the caller's durable authority generation: a lifecycle webhook
        invalidates every replica's old result by advancing that generation, while
        the TTL bounds recovery if a delivery is missed. A stale claimant can never
        publish because its authority generation is independently fenced by the
        queue store.

        Lifecycle callers use refresh=True to require a current lookup even
        when a repository-scoped event has not advanced the installation epoch.
        """
        if (
            isinstance(authority_generation, bool)
            or not isinstance(authority_generation, int)
            or authority_generation < 0
        ):
            raise ValueError("authority_generation must be a nonnegative integer")
        cache_key = (installation_id, repository)
        now = datetime.now(UTC)
        cached = self._repository_installation_memberships.get(cache_key)
        if not refresh and self._repository_membership_is_fresh(cached, authority_generation, now):
            assert cached is not None  # Narrowed by _repository_membership_is_fresh.
            return cached.included

        lock = self._repository_installation_membership_locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            now = datetime.now(UTC)
            cached = self._repository_installation_memberships.get(cache_key)
            if not refresh and self._repository_membership_is_fresh(
                cached, authority_generation, now
            ):
                assert cached is not None  # Narrowed by _repository_membership_is_fresh.
                return cached.included
            included = await self._lookup_repository_installation_membership(
                installation_id,
                repository,
            )
            # A stale claimant may finish after a newer generation. Never let
            # it replace that newer cache entry; it may still use its direct
            # result, but the durable claim fence prevents publication.
            cached = self._repository_installation_memberships.get(cache_key)
            if cached is None or cached.authority_generation <= authority_generation:
                self._repository_installation_memberships[cache_key] = (
                    _RepositoryInstallationMembership(
                        authority_generation=authority_generation,
                        included=included,
                        checked_at=now,
                    )
                )
            return included

    @staticmethod
    def _repository_membership_is_fresh(
        membership: _RepositoryInstallationMembership | None,
        authority_generation: int,
        now: datetime,
    ) -> bool:
        """Return whether one cache entry can serve this durable generation."""
        return bool(
            membership is not None
            and membership.authority_generation == authority_generation
            and membership.checked_at + REPOSITORY_INSTALLATION_MEMBERSHIP_CACHE_TTL > now
        )

    async def _lookup_repository_installation_membership(
        self,
        installation_id: int,
        repository: str,
    ) -> bool:
        """Perform one uncached App-authenticated repository-installation lookup."""
        path = f"/repos/{repository}/installation"
        response = await self._api_response(
            "GET",
            path,
            app_authenticated=True,
            allow_not_found=True,
        )
        # GitHub redirects an old repository route after a rename. Do not
        # follow it: the configured old name is unavailable and accepting the
        # new route would silently read a policy source the operator did not
        # configure.
        if response.status_code in {301, 308, 404}:
            return False
        if not response.is_success:
            self._raise_api_error(response, "GET", path, app_authenticated=True)
        try:
            result = response.json()
        except ValueError as error:
            raise GitHubError(f"expected object response from GET {path}") from error
        if not isinstance(result, dict):
            raise GitHubError(f"expected object response from GET {path}")
        result_id = result.get("id")
        if isinstance(result_id, bool) or not isinstance(result_id, int) or result_id <= 0:
            raise GitHubError("repository installation response omitted its integer ID")
        return result_id == installation_id

    async def get_pull_files(
        self, installation_id: int, repository: str, number: int
    ) -> list[dict[str, Any]]:
        """Fetch every visible changed file, failing at GitHub's 3,000-file cap."""
        items = await self._get_list(
            f"/repos/{repository}/pulls/{number}/files",
            installation_id,
            max_items=MAX_PULL_FILES,
        )
        if len(items) >= MAX_PULL_FILES:
            # GitHub truncates at 3,000, so exactly 3,000 cannot prove completeness.
            msg = f"pull request has at least GitHub's {MAX_PULL_FILES:,}-file API limit"
            raise PullRequestTooLargeError(msg)
        return items

    async def get_reviews(
        self, installation_id: int, repository: str, number: int
    ) -> list[dict[str, Any]]:
        """Fetch all submitted pull request reviews."""
        return await self._get_list(
            f"/repos/{repository}/pulls/{number}/reviews",
            installation_id,
            max_items=MAX_PULL_REVIEWS,
        )

    async def _graphql(
        self,
        installation_id: int,
        *,
        query: str,
        variables: dict[str, Any],
        operation: str,
        max_bytes: int,
        queue_read: bool = False,
    ) -> dict[str, Any]:
        """Run one bounded GraphQL query and reject partial/error responses."""
        response = await self._bounded_json_request(
            "POST",
            "/graphql",
            installation_id,
            json={"query": query, "variables": variables},
            max_bytes=max_bytes,
            queue_read=queue_read,
        )
        payload = response.payload
        if not isinstance(payload, dict):
            raise GitHubError(f"GraphQL {operation} returned a non-object response")
        errors = payload.get("errors")
        if errors is not None and (not isinstance(errors, list) or errors):
            if self._graphql_errors_are_rate_limited(
                errors,
                retry_after=response.retry_after,
                rate_limit_remaining=response.rate_limit_remaining,
            ):
                GITHUB_RATE_LIMIT_EVENTS.labels(
                    "global" if response.retry_after is not None else "installation"
                ).inc()
                retry_delay = self._bounded_retry_delay(
                    response.retry_after,
                    response.rate_limit_reset,
                )
                raise GitHubRateLimitError(
                    response.status_code,
                    "POST",
                    "/graphql",
                    f"GraphQL {operation} was rate limited",
                    retry_delay,
                    global_scope=response.retry_after is not None,
                )
            raise GitHubError(f"GraphQL {operation} returned errors")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise GitHubError(f"GraphQL {operation} omitted its data object")
        return data

    async def get_merge_candidate(
        self, trigger: MergeGroupTrigger, *, rechecking: bool = False
    ) -> MergeCandidateIdentity:
        """Identify a waiting candidate using fresh, read-only GitHub evidence."""
        if trigger.action != "checks_requested":
            raise GitHubError("destroyed candidates are not eligible for evaluation")
        if not await self.installation_includes_repository(
            trigger.installation_id, trigger.repository, refresh=True
        ):
            raise GitHubError("merge candidate repository is outside the installation")
        rules = await self._read_queue_branch_rules(
            trigger.installation_id, trigger.repository, trigger.base_branch
        )
        owner, name = trigger.repository.split("/", 1)
        data = await self._graphql(
            trigger.installation_id,
            query=QUEUE_CANDIDATE_QUERY,
            variables={
                "owner": owner,
                "repo": name,
                "branch": trigger.base_branch,
                "base": trigger.base_ref,
                "head": trigger.head_ref,
                "entryLimit": MAX_MERGE_QUEUE_ENTRIES,
            },
            operation="merge queue candidate",
            max_bytes=MAX_MERGE_QUEUE_RESPONSE_BYTES,
            queue_read=True,
        )
        try:
            return bind_candidate(
                trigger,
                data.get("repository"),
                effective_rules=rules,
                rechecking=rechecking,
            )
        except MergeQueueEvidenceError as error:
            if candidate_ref_was_replaced(trigger, data.get("repository"), effective_rules=rules):
                raise MergeCandidateReplacedError("merge queue candidate was replaced") from error
            raise GitHubError(str(error)) from error

    async def _read_queue_branch_rules(
        self, installation_id: int, repository: str, branch: str
    ) -> object:
        branch_path = quote(branch, safe="")
        rules = await self._bounded_json_request(
            "GET",
            f"/repos/{repository}/rules/branches/{branch_path}",
            installation_id,
            params={"per_page": MAX_MERGE_QUEUE_BRANCH_RULES},
            max_bytes=MAX_MERGE_QUEUE_RESPONSE_BYTES,
            queue_read=True,
        )
        if rules.status_code != 200 or rules.has_link:
            raise GitHubError("GitHub did not return branch rules in one complete response")
        return rules.payload

    async def get_pull_merge_ref(
        self, installation_id: int, repository: str, pull_number: int
    ) -> str:
        """Resolve the exact synthetic Git ref visible to a read-only App token."""
        if type(pull_number) is not int or pull_number <= 0:
            raise ValueError("pull number must be positive")
        ref = f"pull/{pull_number}/merge"
        response = await self._get_bounded_json(
            f"/repos/{repository}/git/ref/{ref}",
            installation_id,
            max_bytes=16 * 1024,
        )
        if not isinstance(response, dict) or response.get("ref") != f"refs/{ref}":
            raise GitHubError("GitHub did not return the requested PR test-merge ref")
        target = response.get("object")
        if not isinstance(target, dict) or target.get("type") != "commit":
            raise GitHubError("PR test-merge ref did not identify a commit")
        try:
            return require_object_id(target.get("sha"))
        except MergeTreeEvidenceError as error:
            raise GitHubError("invalid PR test-merge ref commit ID") from error

    async def prove_queue_admission(
        self, installation_id: int, repository: str, target: QueueAdmissionTarget
    ) -> bool:
        """Confirm the target is a test merge for a branch that requires this App."""
        rules = await self._read_queue_branch_rules(installation_id, repository, target.base_ref)
        if not isinstance(rules, list) or len(rules) >= MAX_MERGE_QUEUE_BRANCH_RULES:
            raise GitHubError("GitHub did not return a complete branch rule list")
        matching: list[dict[str, Any]] = []
        for rule in rules:
            if not isinstance(rule, dict) or not isinstance(rule.get("type"), str):
                raise GitHubError("GitHub returned an invalid branch rule")
            if rule["type"] != "required_status_checks":
                continue
            parameters = rule.get("parameters")
            checks = (
                parameters.get("required_status_checks") if isinstance(parameters, dict) else None
            )
            if not isinstance(checks, list) or any(not isinstance(check, dict) for check in checks):
                raise GitHubError("GitHub returned invalid required check rules")
            matching.extend(
                check for check in checks if check.get("context") == MERGE_CANDIDATE_CHECK_NAME
            )
        if not matching:
            return False
        if any(
            type(check.get("integration_id")) is not int or check["integration_id"] != self.app_id
            for check in matching
        ):
            raise GitHubError("the queue check is not pinned to this App")
        try:
            require_serial_queue_rule(rules)
            commit = await self._get_bounded_json(
                f"/repos/{repository}/git/commits/{target.test_merge_sha}",
                installation_id,
                max_bytes=MAX_MERGE_COMMIT_RESPONSE_BYTES,
            )
            require_commit_parents(
                commit, target.test_merge_sha, (target.base_sha, target.pull_head_sha)
            )
        except (MergeQueueEvidenceError, MergeTreeEvidenceError) as error:
            raise GitHubError(str(error)) from error
        return True

    @staticmethod
    def _graphql_errors_are_rate_limited(
        errors: Any,
        *,
        retry_after: str | None,
        rate_limit_remaining: str | None,
    ) -> bool:
        """Recognize GitHub's HTTP-200 primary and secondary limit responses."""
        if retry_after is not None or rate_limit_remaining == "0":
            return True
        if not isinstance(errors, list):
            return False
        for error in errors:
            if not isinstance(error, dict):
                continue
            error_type = error.get("type")
            if isinstance(error_type, str) and error_type.casefold() == "rate_limited":
                return True
            extensions = error.get("extensions")
            if isinstance(extensions, dict):
                code = extensions.get("code")
                if isinstance(code, str) and code.casefold() == "rate_limited":
                    return True
            message = error.get("message")
            if isinstance(message, str) and "rate limit" in message.casefold():
                return True
        return False

    @staticmethod
    def _graphql_repository(value: Any, field: str) -> RepositoryIdentity:
        if not isinstance(value, dict):
            raise GitHubError(f"GraphQL {field} must be an object")
        repository_id = value.get("databaseId")
        full_name = value.get("nameWithOwner")
        if type(repository_id) is not int or not isinstance(full_name, str):
            raise GitHubError(f"GraphQL {field} has an invalid identity")
        try:
            return RepositoryIdentity(
                id=repository_id,
                full_name=full_name,
            )
        except ValueError as error:
            raise GitHubError(f"GraphQL {field} has an invalid identity") from error

    @classmethod
    def _validate_graphql_pull_identity(
        cls,
        value: Any,
        pull: PullRequestSnapshot,
        *,
        repository: Any,
    ) -> dict[str, Any]:
        """Bind a selected GraphQL pull object to the exact REST snapshot."""
        if not isinstance(value, dict):
            raise GitHubError("GraphQL pull request must be an object")
        if cls._graphql_repository(repository, "repository") != pull.repository:
            raise GitHubError("GraphQL repository identity changed during DCO collection")
        allowed_states = {"OPEN"} if pull.state == "open" else {"CLOSED", "MERGED"}
        base_repository = cls._graphql_repository(value.get("baseRepository"), "base repository")
        head_repository = cls._graphql_repository(value.get("headRepository"), "head repository")
        if (
            type(value.get("number")) is not int
            or value.get("number") != pull.number
            or value.get("state") not in allowed_states
            or value.get("baseRefName") != pull.base_ref
            or value.get("baseRefOid") != pull.base_sha
            or base_repository != pull.base_repository
            or value.get("headRefName") != pull.head_ref
            or value.get("headRefOid") != pull.head_sha
            or head_repository != pull.head_repository
        ):
            raise GitHubError("GraphQL pull request identity changed during DCO collection")
        return value

    async def compare_pull_commits(
        self,
        installation_id: int,
        pull: PullRequestSnapshot,
    ) -> PullCommitComparison:
        """List only commit OIDs, binding every page to the exact pull snapshot."""
        expected_count = pull.commit_count
        if expected_count > MAX_PULL_COMMITS:
            msg = f"pull request exceeds the supported {MAX_PULL_COMMITS}-commit limit"
            raise PullRequestTooLargeError(msg)

        repository_path = _dco_repository_path(pull.repository.full_name)
        owner, name = repository_path.split("/", maxsplit=1)
        items: list[PullCommit] = []
        seen_shas: set[str] = set()
        seen_node_ids: set[str] = set()
        seen_cursors: set[str] = set()
        cursor: str | None = None

        while True:
            data = await self._graphql(
                installation_id,
                query=_DCO_PULL_COMMITS_QUERY,
                variables={
                    "owner": owner,
                    "name": name,
                    "number": pull.number,
                    "cursor": cursor,
                },
                operation="DCO pull commit list",
                max_bytes=MAX_DCO_COMMIT_LIST_RESPONSE_BYTES,
            )
            repository = data.get("repository")
            if not isinstance(repository, dict):
                raise GitHubError("GraphQL DCO pull commit list omitted its repository")
            pull_payload = self._validate_graphql_pull_identity(
                repository.get("pullRequest"),
                pull,
                repository=repository,
            )
            commits = pull_payload.get("commits")
            if not isinstance(commits, dict):
                raise GitHubError("GraphQL pull request omitted its commit connection")
            total_count = commits.get("totalCount")
            if type(total_count) is not int or total_count < 1:
                raise GitHubError("GraphQL pull commit count is invalid")
            if total_count > MAX_PULL_COMMITS:
                msg = f"pull request exceeds the supported {MAX_PULL_COMMITS}-commit limit"
                raise PullRequestTooLargeError(msg)
            if total_count != expected_count:
                raise GitHubError("GraphQL pull commit count does not match the snapshot")

            nodes = commits.get("nodes")
            page_info = commits.get("pageInfo")
            if not isinstance(nodes, list) or not isinstance(page_info, dict):
                raise GitHubError("GraphQL pull commit page is malformed")
            remaining = expected_count - len(items)
            expected_page_items = min(100, remaining)
            if len(nodes) != expected_page_items:
                raise GitHubError("GraphQL pull commit page is incomplete")
            for node in nodes:
                if not isinstance(node, dict):
                    raise GitHubError("GraphQL pull commit page contains a null node")
                try:
                    item = PullCommit.from_graphql(node)
                except ValueError as error:
                    raise GitHubError("GraphQL pull commit node is invalid") from error
                if item.sha in seen_shas or item.node_id in seen_node_ids:
                    raise GitHubError("GraphQL pull commit page repeated a commit")
                seen_shas.add(item.sha)
                seen_node_ids.add(item.node_id)
                items.append(item)

            has_next_page = page_info.get("hasNextPage")
            end_cursor = page_info.get("endCursor")
            if type(has_next_page) is not bool:
                raise GitHubError("GraphQL pull commit page has invalid pagination metadata")
            expected_next_page = len(items) < expected_count
            if has_next_page != expected_next_page:
                raise GitHubError("GraphQL pull commit pagination disagrees with its count")
            cursor_bytes = 0
            if end_cursor is not None:
                if not isinstance(end_cursor, str):
                    raise GitHubError("GraphQL pull commit cursor is invalid")
                try:
                    cursor_bytes = len(end_cursor.encode("utf-8"))
                except UnicodeEncodeError as error:
                    raise GitHubError("GraphQL pull commit cursor is invalid") from error
                if cursor_bytes > 4096:
                    raise GitHubError("GraphQL pull commit cursor is invalid")
            if not has_next_page:
                break
            if not isinstance(end_cursor, str) or not end_cursor or end_cursor in seen_cursors:
                raise GitHubError("GraphQL pull commit cursor is invalid")
            seen_cursors.add(end_cursor)
            cursor = end_cursor

        if len(items) != expected_count:
            raise GitHubError("GraphQL pull commit list is incomplete")
        if items[-1].sha != pull.head_sha:
            raise GitHubError("GraphQL pull commit list did not end at the snapshot head")
        return PullCommitComparison(
            repository=pull.repository,
            pull_number=pull.number,
            base_sha=pull.base_sha,
            head_sha=pull.head_sha,
            base_commit_sha=pull.base_sha,
            total_commits=expected_count,
            ahead_by=expected_count,
            commits=tuple(items),
        )

    async def _get_pull_commit_evidence(
        self,
        installation_id: int,
        pull: PullRequestSnapshot,
        item: PullCommit,
    ) -> tuple[CommitEvidence, int]:
        data = await self._graphql(
            installation_id,
            query=_DCO_COMMIT_QUERY,
            variables={"id": item.node_id},
            operation="DCO commit detail",
            max_bytes=MAX_DCO_COMMIT_DETAIL_RESPONSE_BYTES,
        )
        node = data.get("node")
        if not isinstance(node, dict) or node.get("__typename") != "PullRequestCommit":
            raise GitHubError("GraphQL DCO commit detail returned the wrong node type")
        if node.get("id") != item.node_id:
            raise GitHubError("GraphQL DCO commit detail returned the wrong node")
        pull_payload = node.get("pullRequest")
        if not isinstance(pull_payload, dict):
            raise GitHubError("GraphQL DCO commit detail omitted its pull request")
        self._validate_graphql_pull_identity(
            pull_payload,
            pull,
            repository=pull_payload.get("repository"),
        )
        commit = node.get("commit")
        if not isinstance(commit, dict) or commit.get("oid") != item.sha:
            raise GitHubError("GraphQL DCO commit detail returned the wrong commit")
        message = commit.get("message")
        if not isinstance(message, str):
            raise GitHubError("GraphQL DCO commit detail omitted its message")
        try:
            message_bytes = len(message.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise GitHubError("GraphQL DCO commit message is not valid Unicode") from error
        if message_bytes > MAX_COMMIT_MESSAGE_BYTES:
            raise GitHubError(f"commit message exceeds the {MAX_COMMIT_MESSAGE_BYTES}-byte limit")
        try:
            evidence = CommitEvidence.from_graphql(commit)
        except ValueError as error:
            raise GitHubError("GraphQL DCO commit detail is invalid") from error
        return evidence, message_bytes

    async def get_pull_commit_evidence(
        self,
        installation_id: int,
        pull: PullRequestSnapshot,
    ) -> tuple[PullCommitComparison, tuple[CommitEvidence, ...]]:
        """Collect bounded DCO commit evidence with at most two detail requests in flight."""
        comparison = await self.compare_pull_commits(installation_id, pull)
        evidence: list[CommitEvidence] = []
        message_bytes = 0
        for offset in range(0, len(comparison.commits), MAX_DCO_DETAIL_CONCURRENCY):
            batch = comparison.commits[offset : offset + MAX_DCO_DETAIL_CONCURRENCY]
            tasks = [
                asyncio.create_task(self._get_pull_commit_evidence(installation_id, pull, item))
                for item in batch
            ]
            try:
                results = await asyncio.gather(*tasks)
            except BaseException:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
            for item_evidence, item_message_bytes in results:
                message_bytes += item_message_bytes
                if message_bytes > MAX_DCO_AGGREGATE_MESSAGE_BYTES:
                    raise GitHubError(
                        "pull-request commit messages exceed the aggregate DCO evidence limit"
                    )
                evidence.append(item_evidence)
        return comparison, tuple(evidence)

    async def get_codeowners_errors(
        self, installation_id: int, repository: str, ref: str
    ) -> list[dict[str, Any]]:
        """Ask GitHub to validate CODEOWNERS at the exact base revision."""
        result = await self._request(
            "GET",
            f"/repos/{repository}/codeowners/errors",
            installation_id=installation_id,
            params={"ref": ref},
        )
        errors = result.get("errors")
        if not isinstance(errors, list):
            msg = "CODEOWNERS errors response omitted its errors list"
            raise GitHubError(msg)
        if any(not isinstance(item, dict) for item in errors):
            msg = "CODEOWNERS errors response contained a malformed error"
            raise GitHubError(msg)
        return errors

    def regular_files_at(
        self, installation_id: int, repository: str, ref: str, *, retain: tuple[str, ...] = ()
    ) -> RegularFileRead:
        return _PinnedFiles(self, installation_id, repository, ref, retain).read

    async def _default_branch_files(self, installation_id: int, repository: str) -> _PinnedFiles:
        """Bind the commit and its tree to one fresh default-branch observation."""
        owner, name = repository.split("/", 1)
        data = await self._graphql(
            installation_id,
            query=_POLICY_ROOT_QUERY,
            variables={"owner": owner, "name": name},
            operation="policy root",
            max_bytes=64 * 1024,
        )
        repo = data.get("repository")
        if (
            not isinstance(repo, dict)
            or not isinstance(repo.get("nameWithOwner"), str)
            or repo["nameWithOwner"].lower() != repository.lower()
        ):
            raise GitHubError("GitHub did not identify the requested policy repository")
        branch = repo.get("defaultBranchRef")
        if (
            not isinstance(branch, dict)
            or branch.get("prefix") != "refs/heads/"
            or not isinstance(branch.get("name"), str)
            or not branch["name"]
        ):
            raise GitHubError("policy repository omitted its default branch")
        target = branch.get("target")
        if not isinstance(target, dict) or target.get("__typename") != "Commit":
            raise GitHubError("policy default branch did not identify a commit")
        tree = target.get("tree")
        try:
            revision = require_object_id(target.get("oid"))
            root = require_object_id(tree.get("oid") if isinstance(tree, dict) else None)
        except MergeTreeEvidenceError as error:
            raise GitHubError("invalid policy commit or tree ID") from error
        files = _PinnedFiles(self, installation_id, repository, revision, ())
        files.root = root
        return files

    async def get_regular_file_text(
        self,
        installation_id: int,
        repository: str,
        path: str,
        *,
        ref: str | None = None,
        max_bytes: int = MAX_CONFIG_BYTES,
    ) -> str | None:
        """Read a regular file at one commit; the Contents API alone follows symlinks."""
        if ref is None:
            files = await self._default_branch_files(installation_id, repository)
            return await files.read(path, max_bytes=max_bytes)
        return await self.regular_files_at(installation_id, repository, ref)(
            path, max_bytes=max_bytes
        )

    async def get_file_text(
        self,
        installation_id: int,
        repository: str,
        path: str,
        *,
        ref: str | None = None,
        max_bytes: int = MAX_CONFIG_BYTES,
    ) -> str | None:
        """Read bounded raw UTF-8 repository content, returning ``None`` for 404."""
        params = {"ref": ref} if ref is not None else None
        encoded_path = quote(path, safe="/")
        endpoint = f"/repos/{repository}/contents/{encoded_path}"
        async with self._authenticated_streaming_response(
            "GET",
            endpoint,
            installation_id,
            params=params,
            headers={
                "Accept": "application/vnd.github.raw+json",
            },
            allow_not_found=True,
        ) as response:
            if response.status_code == 404:
                return None
            if not response.is_success:
                error_response = await self._bounded_error_response(response, max_bytes)
                self._raise_api_error(error_response, "GET", endpoint)

            content_length = response.headers.get("content-length")
            normalized_length = content_length.strip() if content_length is not None else ""
            declared_length = (
                int(normalized_length)
                if normalized_length.isascii() and normalized_length.isdecimal()
                else None
            )
            if declared_length is not None and declared_length > max_bytes:
                msg = f"{repository}:{path} exceeds the {max_bytes}-byte file limit"
                raise GitHubError(msg)

            content = bytearray()
            chunk_size = max(1, min(max_bytes, 64 * 1024))
            async for chunk in response.aiter_bytes(chunk_size=chunk_size):
                if len(chunk) > max_bytes - len(content):
                    msg = f"{repository}:{path} exceeds the {max_bytes}-byte file limit"
                    raise GitHubError(msg)
                content.extend(chunk)
            try:
                return content.decode("utf-8")
            except UnicodeDecodeError as error:
                msg = f"{repository}:{path} is not valid UTF-8"
                raise GitHubError(msg) from error

    async def team_member(
        self,
        installation_id: int,
        organization: str,
        team_slug: str,
        username: str,
    ) -> bool:
        """Return whether a user is an active member of an organization team."""
        result = await self._request(
            "GET",
            f"/orgs/{organization}/teams/{team_slug}/memberships/{username}",
            installation_id=installation_id,
            allow_not_found=True,
        )
        return result.get("state") == "active"

    async def user_can_own_repository(
        self,
        installation_id: int,
        repository: str,
        username: str,
    ) -> bool:
        """Return whether a direct CODEOWNER candidate currently has write access."""
        result = await self._request(
            "GET",
            f"/repos/{repository}/collaborators/{username}/permission",
            installation_id=installation_id,
            allow_not_found=True,
        )
        return result.get("permission") in {"write", "maintain", "admin"}

    async def team_can_own_repository(
        self,
        installation_id: int,
        organization: str,
        team_slug: str,
        repository: str,
    ) -> bool:
        """Return whether a visible team explicitly grants write access."""
        team = await self._request(
            "GET",
            f"/orgs/{organization}/teams/{team_slug}",
            installation_id=installation_id,
            allow_not_found=True,
        )
        if team.get("privacy") != "closed":
            return False
        repository_metadata = await self._request(
            "GET",
            f"/orgs/{organization}/teams/{team_slug}/repos/{repository}",
            installation_id=installation_id,
            headers={"Accept": "application/vnd.github.v3.repository+json"},
            allow_not_found=True,
        )
        permissions = repository_metadata.get("permissions")
        if not isinstance(permissions, dict):
            return False
        return any(permissions.get(level) is True for level in ("push", "maintain", "admin"))

    async def get_user(
        self,
        installation_id: int,
        login: str,
    ) -> dict[str, Any]:
        """Fetch one GitHub user through the installation-authorized API."""
        if not isinstance(login, str) or not login:
            raise ValueError("GitHub login must be a non-empty string")
        return await self._request(
            "GET",
            f"/users/{quote(login, safe='')}",
            installation_id=installation_id,
        )

    async def _latest_check_run_id(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> int | None:
        run = await self._latest_check_run(installation_id, repository, head_sha, check_name)
        return None if run is None else run["id"]

    async def _latest_check_run(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> dict[str, Any] | None:
        existing = await self._request(
            "GET",
            f"/repos/{repository}/commits/{head_sha}/check-runs",
            installation_id=installation_id,
            params={
                "check_name": check_name,
                "filter": "latest",
                "app_id": self.app_id,
                "per_page": 100,
            },
        )
        runs = existing.get("check_runs", [])
        if not isinstance(runs, list):
            msg = "check-runs response omitted its list"
            raise GitHubError(msg)
        for run in runs:
            if not isinstance(run, dict) or run.get("name") != check_name:
                continue
            app = run.get("app")
            if isinstance(app, dict) and app.get("id") == self.app_id:
                candidate = run.get("id")
                if isinstance(candidate, int):
                    return run
        return None

    async def heads_without_app_suites(
        self, installation_id: int, repository: str, repository_id: int, heads: tuple[str, ...]
    ) -> frozenset[str]:
        """Only complete evidence of no App runs replaces the REST absence probe."""
        if not 2 <= len(heads) <= MAX_CHECK_PROBES or self.app_id > 2**31 - 1:
            return frozenset()
        if self._suite_probe_resume.get(installation_id, 0) > time.monotonic():
            return frozenset()
        self._suite_probe_resume.pop(installation_id, None)
        owner, name = repository.split("/", 1)
        # Only bounded integer indices enter the query text. All GitHub inputs are variables.
        variables = {f"h{i}": sha for i, sha in enumerate(heads)}
        args = ", ".join(f"${key}: GitObjectID!" for key in variables)
        fields = " ".join(
            f"{key}: object(oid: ${key}) {{ oid ... on Commit {{ "
            "checkSuites(first: 1, filterBy: {appId: $app}) { "
            "totalCount nodes { id checkRuns(first: 1, filterBy: {checkType: ALL}) { "
            "totalCount nodes { id } pageInfo { hasNextPage } } } pageInfo { hasNextPage } } } }"
            for key in variables
        )
        query = (
            f"query RecoveryChecks($owner: String!, $name: String!, $app: Int!, {args}) {{ "
            "rateLimit { limit remaining } "
            "repository(owner: $owner, name: $name) { databaseId nameWithOwner " + fields + " } }"
        )
        try:
            data = await self._graphql(
                installation_id,
                query=query,
                variables={"owner": owner, "name": name, "app": self.app_id, **variables},
                operation="recovery check suites",
                max_bytes=64 * 1024,
            )
        except (GitHubRateLimitError, GitHubBackpressureWriteError, GitHubOperationStoppedError):
            raise
        except GitHubAPIError as error:
            if error.status_code in {401, 403, 429} or error.status_code >= 500:
                raise
            return frozenset()
        except GitHubError:
            return frozenset()
        # Advisory leader-local cooldown, independent of the shared REST budget.
        quota = data.get("rateLimit")
        reserve = self._recovery_budget.reserve_percent if self._recovery_budget else 20
        if (
            not isinstance(quota, dict)
            or type(quota.get("limit")) is not int
            or type(quota.get("remaining")) is not int
            or quota["remaining"] * 100 <= quota["limit"] * reserve
        ):
            self._suite_probe_resume[installation_id] = time.monotonic() + 300
        repo = data.get("repository")
        if (
            not isinstance(repo, dict)
            or type(repo.get("databaseId")) is not int
            or repo["databaseId"] != repository_id
            or not isinstance(repo.get("nameWithOwner"), str)
            or repo["nameWithOwner"].lower() != repository.lower()
        ):
            return frozenset()
        return frozenset(sha for key, sha in variables.items() if _no_app_runs(repo.get(key), sha))

    async def has_reconciliation_check(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
        *,
        stop: asyncio.Event | None = None,
    ) -> bool:
        """Revalidate check absence before skipping an unenrolled PR.

        Only empty responses are cached. Any reported check needs ordinary
        evaluation; this discovery shortcut never supplies approval evidence.
        """
        path = f"/repos/{repository}/commits/{head_sha}/check-runs"
        params = {
            "check_name": check_name,
            "filter": "latest",
            "app_id": self.app_id,
            "per_page": 100,
        }
        response = await self._discovery_response(path, installation_id, params=params, stop=stop)
        if not response.is_success:
            self._raise_api_error(response, "GET", path)
        payload = response.json()
        if not isinstance(payload, dict):
            raise GitHubError("check discovery response must be an object")
        count = payload.get("total_count")
        runs = payload.get("check_runs")
        if type(count) is not int or count < 0 or not isinstance(runs, list):
            raise GitHubError("check discovery response omitted a valid count or list")
        if count or runs:
            return True
        if self._response_has_next_page(response, 1, 0):
            raise GitHubError("empty check discovery response has another page")
        self._remember_discovery_response(path, installation_id, params, response)
        return False

    async def has_check_run(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> bool:
        """Return whether this App already manages the named check on a commit."""
        return (
            await self._latest_check_run_id(
                installation_id,
                repository,
                head_sha,
                check_name,
            )
            is not None
        )

    async def has_published_failure(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> bool:
        """Return whether this App's latest check on a commit is an evaluated failure.

        An interim failure written by a reset or a starting evaluation is
        also a completed ``failure``. Its pending external ID marks it as
        awaiting evaluation, so it does not count as a published result.
        """
        run = await self._latest_check_run(installation_id, repository, head_sha, check_name)
        return (
            run is not None
            and run.get("status") == "completed"
            and run.get("conclusion") == "failure"
            # A result this client published always carries an external ID.
            and isinstance(run.get("external_id"), str)
            and not _is_interim_failure(run)
        )

    async def existing_check_run_id(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> int | None:
        """Return this App's latest exact check ID without creating one."""
        return await self._latest_check_run_id(
            installation_id,
            repository,
            head_sha,
            check_name,
        )

    def _validate_merge_group_check(
        self, run: object, trigger: MergeGroupTrigger, check_name: str
    ) -> int:
        return self._validate_queue_check(run, self._candidate_check(trigger, check_name))

    @staticmethod
    def _candidate_check(trigger: MergeGroupTrigger, check_name: str) -> _QueueCheck:
        return _QueueCheck(
            trigger.installation_id,
            trigger.repository,
            trigger.head_sha,
            check_name,
            trigger.check_external_id,
        )

    def _validate_queue_check(self, run: object, check: _QueueCheck) -> int:
        if not isinstance(run, dict):
            raise GitHubError("queue check evidence is not an object")
        app, run_id = run.get("app"), run.get("id")
        if (
            not isinstance(app, dict)
            or type(app.get("id")) is not int
            or app["id"] != self.app_id
            or type(run_id) is not int
            or run_id <= 0
            or run.get("head_sha") != check.sha
            or run.get("name") != check.name
            or run.get("external_id") != check.external_id
        ):
            raise GitHubError("check run does not identify this App and queue evaluation")
        return run_id

    async def existing_merge_group_check(
        self, trigger: MergeGroupTrigger, check_name: str
    ) -> int | None:
        """Read only an unambiguous check this App published for this candidate."""
        return await self._existing_queue_check(self._candidate_check(trigger, check_name))

    async def _existing_queue_check(self, check: _QueueCheck) -> int | None:
        result = await self._request(
            "GET",
            f"/repos/{check.repository}/commits/{check.sha}/check-runs",
            installation_id=check.installation_id,
            params={
                "check_name": check.name,
                "app_id": self.app_id,
                "filter": "latest",
                "per_page": 2,
            },
        )
        count, runs = result.get("total_count"), result.get("check_runs")
        if (
            type(count) is not int
            or count not in {0, 1}
            or not isinstance(runs, list)
            or count != len(runs)
        ):
            raise GitHubError("queue check list is incomplete or ambiguous")
        return self._validate_queue_check(runs[0], check) if runs else None

    async def write_merge_group_check(
        self,
        trigger: MergeGroupTrigger,
        check_name: str,
        *,
        check_id: int | None = None,
        approved: bool,
        summary: str,
    ) -> int:
        """Write an exact candidate result; a destroyed group can only reset a known check."""
        if trigger.action == "destroyed" and (approved or check_id is None):
            raise ValueError("destroyed candidate may only reset an existing check")
        return await self._write_queue_check(
            self._candidate_check(trigger, check_name),
            check_id=check_id,
            approved=approved,
            title="Merge candidate CODEOWNER approvals",
            summary=summary,
        )

    async def write_queue_admission_check(
        self,
        installation_id: int,
        repository: str,
        target: QueueAdmissionTarget,
        *,
        approved: bool,
        summary: str,
    ) -> int:
        """Write an admission decision to the previously proven PR test merge."""
        check = _QueueCheck(
            installation_id,
            repository,
            target.test_merge_sha,
            MERGE_CANDIDATE_CHECK_NAME,
            target.external_id,
        )
        return await self._write_queue_check(
            check,
            check_id=await self._existing_queue_check(check),
            approved=approved,
            title="CODEOWNER approvals for merge queue admission",
            summary=summary,
        )

    async def _write_queue_check(
        self,
        check: _QueueCheck,
        *,
        check_id: int | None,
        approved: bool,
        title: str,
        summary: str,
    ) -> int:
        base = f"/repos/{check.repository}/check-runs"
        conclusion = "success" if approved else "failure"
        payload: dict[str, Any] = {
            "name": check.name,
            "external_id": check.external_id,
            "status": "completed",
            "conclusion": conclusion,
            "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "output": {"title": title, "summary": summary[:65535]},
        }
        if check_id is None:
            payload["head_sha"] = check.sha
        result = await self._request(
            "POST" if check_id is None else "PATCH",
            base if check_id is None else f"{base}/{check_id}",
            installation_id=check.installation_id,
            json=payload,
        )
        written = self._validate_queue_check(result, check)
        if (
            (check_id is not None and written != check_id)
            or result.get("status") != "completed"
            or result.get("conclusion") != conclusion
        ):
            raise GitHubError("GitHub did not confirm the requested queue check")
        return written

    async def merge_group_check_is_passing(
        self, trigger: MergeGroupTrigger, check_name: str, check_id: int
    ) -> bool:
        """Confirm the identity and current conclusion of a previously published pass."""
        run = await self._request(
            "GET",
            f"/repos/{trigger.repository}/check-runs/{check_id}",
            installation_id=trigger.installation_id,
        )
        if self._validate_merge_group_check(run, trigger, check_name) != check_id:
            raise GitHubError("GitHub returned a different merge group check")
        if run.get("status") != "completed" or run.get("conclusion") not in ("success", "failure"):
            raise GitHubError("GitHub did not return a recognized completed merge group check")
        return bool(run["conclusion"] == "success")

    async def check_run_is_completed(
        self,
        installation_id: int,
        repository: str,
        check_run_id: int,
    ) -> bool:
        """Return whether one known Check Run contains a terminal evaluation result.

        The caller obtains ``check_run_id`` from this App's name- and
        commit-scoped lookup. A close path needs this separate state read so it
        can leave a completed result intact while still ending a genuinely
        in-progress run or an interim failure marked as pending by this client.
        """

        result = await self._request(
            "GET",
            f"/repos/{repository}/check-runs/{check_run_id}",
            installation_id=installation_id,
        )
        status = result.get("status")
        if not isinstance(status, str) or status not in {
            "queued",
            "in_progress",
            "completed",
        }:
            raise GitHubError("check-run response omitted a supported status")
        return status == "completed" and not _is_interim_failure(result)

    async def reset_check_run(
        self,
        installation_id: int,
        repository: str,
        check_run_id: int,
        check_name: str,
        *,
        title: str,
        summary: str,
        text: str = "",
        details_url: str | None = None,
        external_id: str | None = None,
    ) -> None:
        """PATCH one known App check to blocking state without a POST fallback."""
        payload: dict[str, Any] = {
            "name": check_name,
            "status": "completed",
            "conclusion": "failure",
            "external_id": (PENDING_CHECK_EXTERNAL_ID_PREFIX + (external_id or ""))[:255],
            "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "output": {
                "title": title[:255],
                "summary": summary[:65535],
                "text": text[:65535],
            },
        }
        if details_url is not None:
            payload["details_url"] = details_url
        result = await self._request(
            "PATCH",
            f"/repos/{repository}/check-runs/{check_run_id}",
            installation_id=installation_id,
            json=payload,
        )
        candidate = result.get("id")
        if not isinstance(candidate, int) or isinstance(candidate, bool):
            raise GitHubError("check-run response omitted its integer ID")
        if candidate != check_run_id:
            raise GitHubError("check-run response changed the requested check ID")
        self._validate_blocking_check_response(
            result, status="completed", external_id=payload["external_id"]
        )

    @staticmethod
    def _validate_blocking_check_response(
        result: dict[str, Any], *, status: str, external_id: str
    ) -> None:
        """Require GitHub to acknowledge the requested blocking state."""
        conclusion = "failure" if status == "completed" else None
        if (
            result.get("status") != status
            or result.get("conclusion") != conclusion
            or result.get("external_id") != external_id
        ):
            raise GitHubError("check-run response did not confirm the requested blocking state")

    async def complete_check_run(
        self,
        installation_id: int,
        repository: str,
        check_run_id: int,
        check_name: str,
        *,
        conclusion: str,
        title: str,
        summary: str,
        text: str = "",
        details_url: str | None = None,
        external_id: str | None = None,
    ) -> None:
        """PATCH one known App check to a terminal state without a POST fallback."""
        if conclusion not in {
            "action_required",
            "cancelled",
            "failure",
            "neutral",
            "skipped",
            "stale",
            "success",
            "timed_out",
        }:
            raise ValueError("unsupported check-run conclusion")
        payload: dict[str, Any] = {
            "name": check_name,
            "status": "completed",
            "conclusion": conclusion,
            "external_id": (external_id or "")[:255],
            "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "output": {
                "title": title[:255],
                "summary": summary[:65535],
                "text": text[:65535],
            },
        }
        if details_url is not None:
            payload["details_url"] = details_url
        result = await self._request(
            "PATCH",
            f"/repos/{repository}/check-runs/{check_run_id}",
            installation_id=installation_id,
            json=payload,
        )
        candidate = result.get("id")
        if not isinstance(candidate, int) or isinstance(candidate, bool):
            raise GitHubError("check-run response omitted its integer ID")
        if candidate != check_run_id:
            raise GitHubError("check-run response changed the requested check ID")

    async def upsert_check_run(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
        *,
        status: str = "completed",
        conclusion: str | None = None,
        title: str,
        summary: str,
        text: str = "",
        details_url: str | None = None,
        external_id: str | None = None,
        include_re_evaluate_action: bool = False,
        skip_if_unchanged: bool = False,
    ) -> int:
        """Create or update this App's latest named check on a commit.

        Pending work uses an explicit failure when updating an existing check.
        GitHub can retain a completed conclusion when PATCH requests only a
        pending status. New checks start queued or in progress as requested.

        With ``skip_if_unchanged``, a completed result identical to the
        existing check is not written again. Every PATCH emits check webhooks,
        so a scheduled recheck that reaches the same result stays silent.
        """
        if status not in {"queued", "in_progress", "completed"}:
            raise ValueError("unsupported check-run status")
        if status == "completed" and conclusion is None:
            raise ValueError("completed check runs require a conclusion")
        if status != "completed" and conclusion is not None:
            raise ValueError("non-completed check runs cannot have a conclusion")
        if skip_if_unchanged and status != "completed":
            raise ValueError("only completed check runs can skip an unchanged result")
        existing = await self._latest_check_run(
            installation_id,
            repository,
            head_sha,
            check_name,
        )
        check_id: int | None = None if existing is None else existing["id"]

        payload: dict[str, Any] = {
            "name": check_name,
            "status": status,
            "external_id": (
                (PENDING_CHECK_EXTERNAL_ID_PREFIX if status != "completed" else "")
                + (external_id or "")
            )[:255],
            "output": {"title": title[:255], "summary": summary[:65535], "text": text[:65535]},
        }
        if include_re_evaluate_action:
            payload["actions"] = [
                {
                    "label": "Re-evaluate",
                    "description": "Evaluate current approvals again",
                    "identifier": "re-evaluate",
                }
            ]
        if status == "completed":
            payload["conclusion"] = conclusion
            payload["completed_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        elif status == "in_progress":
            payload["started_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        if details_url is not None:
            payload["details_url"] = details_url
        if skip_if_unchanged and existing is not None and _check_run_matches(existing, payload):
            get_current_span().add_event("check.unchanged")
            return int(existing["id"])
        if check_id is None:
            payload["head_sha"] = head_sha
            result = await self._request(
                "POST",
                f"/repos/{repository}/check-runs",
                installation_id=installation_id,
                json=payload,
            )
        else:
            if status != "completed":
                payload["status"] = "completed"
                payload["conclusion"] = "failure"
                payload["completed_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
                payload.pop("started_at", None)
            payload.pop("name")
            result = await self._request(
                "PATCH",
                f"/repos/{repository}/check-runs/{check_id}",
                installation_id=installation_id,
                json=payload,
            )
        result_id = result.get("id")
        if not isinstance(result_id, int) or isinstance(result_id, bool):
            msg = "check-run response omitted its integer ID"
            raise GitHubError(msg)
        if check_id is not None and result_id != check_id:
            raise GitHubError("check-run response changed the requested check ID")
        if status != "completed":
            self._validate_blocking_check_response(
                result, status=payload["status"], external_id=payload["external_id"]
            )
        get_current_span().add_event("check.created" if check_id is None else "check.updated")
        return result_id

    async def list_installations(
        self,
        *,
        stop: asyncio.Event | None = None,
    ) -> list[dict[str, Any]]:
        """List every installation visible to the App JWT."""
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            self._raise_if_stopped(stop)
            response = await self._api_response(
                "GET",
                "/app/installations",
                app_authenticated=True,
                params={"per_page": 100, "page": page},
                stop=stop,
            )
            self._raise_if_stopped(stop)
            if not response.is_success:
                self._raise_api_error(
                    response,
                    "GET",
                    "/app/installations",
                    app_authenticated=True,
                )
            values = response.json()
            if not isinstance(values, list):
                msg = "expected list response from GET /app/installations"
                raise GitHubError(msg)
            for item in values:
                if not isinstance(item, dict):
                    msg = "expected object items from GET /app/installations"
                    raise GitHubError(msg)
                items.append(item)
            if not self._response_has_next_page(response, page, len(values)):
                return items
            page += 1

    async def list_installation_repositories(
        self,
        installation_id: int,
        *,
        stop: asyncio.Event | None = None,
    ) -> list[dict[str, Any]]:
        """List repositories granted to one installation."""
        result: list[dict[str, Any]] = []
        expected_total: int | None = None
        page = 1
        while True:
            page_result = await self.list_installation_repository_page(
                installation_id,
                page=page,
                expected_total=expected_total,
                stop=stop,
            )
            expected_total = page_result.total_count
            result.extend(page_result.repositories)
            if page_result.next_page == 0:
                return result
            page = page_result.next_page

    async def list_installation_repository_page(
        self,
        installation_id: int,
        *,
        page: int = 1,
        expected_total: int | None = None,
        stop: asyncio.Event | None = None,
    ) -> InstallationRepositoryPage:
        """Fetch and validate exactly one durable-resumable membership page."""
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be a positive integer")
        if expected_total is not None and (
            isinstance(expected_total, bool)
            or not isinstance(expected_total, int)
            or expected_total < 0
        ):
            raise ValueError("expected_total must be a nonnegative integer or None")
        if expected_total is not None:
            expected_last_page = max(1, (expected_total + 99) // 100)
            if page > expected_last_page:
                raise GitHubError(
                    "installation repositories response requested a page beyond total_count"
                )
        self._raise_if_stopped(stop)
        query = {"per_page": 100, "page": page}
        response = await self._discovery_response(
            "/installation/repositories",
            installation_id,
            params=query,
            stop=stop,
        )
        self._raise_if_stopped(stop)
        if not response.is_success:
            self._raise_api_error(response, "GET", "/installation/repositories")
        payload = response.json()
        if not isinstance(payload, dict):
            raise GitHubError("expected object response from GET /installation/repositories")
        total_count = payload.get("total_count")
        if isinstance(total_count, bool) or not isinstance(total_count, int) or total_count < 0:
            raise GitHubError(
                "installation repositories response omitted a nonnegative integer total_count"
            )
        if expected_total is not None and total_count != expected_total:
            raise InstallationRepositoriesChangedError(
                "installation repositories changed total_count between durable pages"
            )
        repositories = payload.get("repositories")
        if not isinstance(repositories, list):
            raise GitHubError("installation repositories response omitted repositories")

        offset = (page - 1) * 100
        last_page = max(1, (total_count + 99) // 100)
        if page > last_page:
            raise GitHubError(
                "installation repositories response requested a page beyond total_count"
            )
        expected_page_count = min(100, max(0, total_count - offset))
        if len(repositories) != expected_page_count:
            if page == last_page:
                detail = "ended before total_count"
            else:
                detail = "page count does not match its total_count offset"
            raise GitHubError(f"installation repositories {detail}")

        seen_names: set[str] = set()
        for item in repositories:
            if not isinstance(item, dict):
                raise GitHubError("expected object items from GET /installation/repositories")
            full_name = item.get("full_name")
            if not isinstance(full_name, str) or not _REPOSITORY_FULL_NAME_RE.fullmatch(full_name):
                raise GitHubError("installation repository omitted a valid full_name")
            normalized_name = full_name.casefold()
            if normalized_name in seen_names:
                raise GitHubError("installation repository page contains duplicate full_name")
            seen_names.add(normalized_name)
            if "archived" in item and type(item["archived"]) is not bool:
                raise GitHubError("installation repository archived field must be a boolean")

        expected_next_page = page + 1 if page < last_page else 0
        has_next = self._response_has_next_page(
            response,
            page,
            len(repositories),
            full_page_fallback=expected_next_page != 0,
        )
        if has_next != (expected_next_page != 0):
            if has_next:
                detail = "has a next page after total_count"
            else:
                detail = "pagination links disagree with total_count"
            raise GitHubError(f"installation repositories {detail}")
        self._remember_discovery_response(
            "/installation/repositories", installation_id, query, response
        )
        return InstallationRepositoryPage(
            repositories=repositories,
            total_count=total_count,
            next_page=expected_next_page,
        )

    async def list_open_pulls(
        self,
        installation_id: int,
        repository: str,
        *,
        stop: asyncio.Event | None = None,
        stable: bool = False,
    ) -> list[dict[str, Any]]:
        """List open pull requests, optionally enumerating a stable ordered population.

        Stable mode validates every pull request, including closed history,
        while retaining only open requests. It returns after complete pagination.
        Created-order avoids update-driven page movement, but the REST endpoint
        does not provide a snapshot.
        """
        if not stable:
            return await self._get_list(
                f"/repos/{repository}/pulls",
                installation_id,
                params={"state": "open", "sort": "updated", "direction": "desc"},
                stop=stop,
                conditional_discovery=True,
            )

        pulls: list[dict[str, Any]] = []
        page_number = 1
        after_number = 0
        while True:
            page = await self.list_authority_pull_page(
                installation_id,
                repository,
                page=page_number,
                after_number=after_number,
                stop=stop,
            )
            pulls.extend(page.pulls)
            if page.next_page == 0:
                return pulls
            page_number = page.next_page
            after_number = page.last_number

    async def list_authority_pull_page(
        self,
        installation_id: int,
        repository: str,
        *,
        page: int = 1,
        after_number: int = 0,
        stop: asyncio.Event | None = None,
    ) -> AuthorityPullPage:
        """Fetch and validate one created-order page for authority discovery.

        ``after_number`` carries the last observed number across page checkpoints;
        it is not a lower bound. GitHub sorts by creation time, not PR number.
        """
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be a positive integer")
        if isinstance(after_number, bool) or not isinstance(after_number, int) or after_number < 0:
            raise ValueError("after_number must be a nonnegative integer")

        path = f"/repos/{repository}/pulls"
        params = {
            "state": "all",
            "sort": "created",
            "direction": "asc",
            "per_page": 100,
            "page": page,
        }
        self._raise_if_stopped(stop)
        response = await self._discovery_response(path, installation_id, params=params, stop=stop)
        self._raise_if_stopped(stop)
        if not response.is_success:
            self._raise_api_error(response, "GET", path)
        page_items = response.json()
        pulls, last_number = self._validated_authority_pulls(page_items, path, after_number)
        has_next = self._response_has_next_page(response, page, len(page_items))
        self._remember_discovery_response(path, installation_id, params, response)
        return AuthorityPullPage(
            pulls=pulls,
            next_page=page + 1 if has_next else 0,
            last_number=last_number,
        )

    @staticmethod
    def _validated_authority_pulls(
        page_items: object, path: str, after_number: int
    ) -> tuple[list[dict[str, Any]], int]:
        """Validate one listing response and return its open pulls and last number."""
        if not isinstance(page_items, list):
            raise GitHubError(f"expected list response from GET {path}")
        if len(page_items) > 100:
            raise GitHubError(
                f"stable pull listing page exceeded the 100-item limit for GET {path}"
            )
        pulls: list[dict[str, Any]] = []
        last_number = after_number
        seen_numbers: set[int] = set()
        for pull in page_items:
            if not isinstance(pull, dict):
                raise GitHubError(f"expected object items from GET {path}")
            number = pull.get("number")
            state = pull.get("state")
            if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
                raise GitHubError("stable pull listing contains an invalid pull request number")
            if number in seen_numbers:
                raise GitHubError("stable pull listing contains duplicate pull request numbers")
            seen_numbers.add(number)
            if not isinstance(state, str) or state not in {"open", "closed"}:
                raise GitHubError("stable pull listing contains an invalid pull request state")
            updated_at = pull.get("updated_at")
            head = pull.get("head")
            base = pull.get("base")
            if not isinstance(updated_at, str) or not updated_at:
                raise GitHubError("stable pull listing contains an invalid updated_at")
            if (
                not isinstance(head, dict)
                or not isinstance(head.get("sha"), str)
                or not head["sha"]
            ):
                raise GitHubError("stable pull listing contains an invalid head SHA")
            if (
                not isinstance(base, dict)
                or not isinstance(base.get("ref"), str)
                or not base["ref"]
            ):
                raise GitHubError("stable pull listing contains an invalid base ref")
            last_number = number
            if state == "open":
                pulls.append(pull)
        return pulls, last_number

    async def list_authority_branch_pulls(
        self, installation_id: int, repository: str, base_ref: str
    ) -> list[dict[str, Any]] | None:
        """List the open pull requests targeting one branch, from a single response.

        ``None`` means one response can't prove the answer, so the caller must
        read the repository listing instead. It never means "no pull requests".
        A failed or invalid response raises.

        Only one response counts. Closing or retargeting a pull request removes
        it from this listing, which can move a later entry across a page
        boundary, where no request would see it.
        """
        if not authority_branch_filter_is_exact(base_ref):
            return None
        path = f"/repos/{repository}/pulls"
        params = {
            "base": base_ref,
            "state": "open",
            "sort": "created",
            "direction": "asc",
            "per_page": 100,
            "page": 1,
        }
        # Each pushed branch would add an entry to the page cache and could
        # evict the repository listing's pages, so this response isn't kept.
        response = await self._api_response(
            "GET", path, installation_id=installation_id, params=params
        )
        if not response.is_success:
            self._raise_api_error(response, "GET", path)
        page_items = response.json()
        pulls, _ = self._validated_authority_pulls(page_items, path, 0)
        if len(pulls) != len(page_items) or any(pull["base"]["ref"] != base_ref for pull in pulls):
            # GitHub didn't apply the filter that was sent, so this response
            # can't be trusted to hold every pull request targeting the branch.
            raise GitHubListingFilterError(
                "branch pull listing does not match its base and state filter"
            )
        # GitHub sends no Link header with a complete single page. A full page
        # without one may still continue.
        if response.headers.get_list("link") or len(page_items) >= 100:
            return None
        return pulls

    async def list_commit_pulls(
        self, installation_id: int, repository: str, head_sha: str
    ) -> list[dict[str, Any]]:
        """List pull requests associated with a commit for shared-head detection."""
        return await self._get_list(
            f"/repos/{repository}/commits/{head_sha}/pulls",
            installation_id,
            max_items=100,
        )
