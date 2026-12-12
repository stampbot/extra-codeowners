"""Authority discovery that lists one branch's pull requests in a single response."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock

import httpx
import pytest
from sqlalchemy import select
from test_authority_enrollment import authority_fixture
from test_github import pull_listing_record, token_response, unexpected_request
from test_service import HEAD

from extra_codeowners.api_budget import RecoveryBudgetDeferredError
from extra_codeowners.database import (
    AuthorityJob,
    AuthorityRequest,
    ClaimedAuthorityJob,
    EvaluationJob,
    QueueStore,
    utcnow,
)
from extra_codeowners.github import (
    AuthorityPullPage,
    GitHubAPIError,
    GitHubBackpressureWriteError,
    GitHubClient,
    GitHubError,
    GitHubListingFilterError,
    GitHubRateLimitError,
    authority_branch_filter_is_exact,
)
from extra_codeowners.metrics import AUTHORITY_PULL_LISTINGS
from extra_codeowners.service import Worker

REPOSITORY = "example/project"
PULLS_PATH = f"/repos/{REPOSITORY}/pulls"
LISTING_LABELS = ("branch", "repository", "repository_fallback")


def github_client(
    private_key: str, handler: Callable[[httpx.Request], httpx.Response]
) -> GitHubClient:
    return GitHubClient(1, private_key, transport=httpx.MockTransport(handler))


def branch_record(number: int, base_ref: str, state: str = "open") -> dict[str, Any]:
    record = pull_listing_record(number, state)
    record["base"] = {"ref": base_ref}
    return record


def listing_handler(
    respond: Callable[[httpx.Request], httpx.Response], requests: list[httpx.Request]
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.url.path != PULLS_PATH:
            return unexpected_request(request)
        requests.append(request)
        return respond(request)

    return handler


@pytest.mark.parametrize(
    ("base_ref", "exact"),
    [
        ("main", True),
        ("release/1.2", True),
        ("feature/fix_thing-2", True),
        # GitHub reads this as the branch "main".
        ("refs/heads/main", False),
        ("refs/x", False),
        ("fix@2", False),
        ("topic+1", False),
        ("café", False),
        ("a b", False),
        ("", False),
    ],
)
def test_only_plain_branch_names_use_the_filter(base_ref: str, exact: bool) -> None:
    assert authority_branch_filter_is_exact(base_ref) is exact


@pytest.mark.asyncio
async def test_branch_listing_asks_for_the_branch_open_pulls(private_key: str) -> None:
    requests: list[httpx.Request] = []

    def respond(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[branch_record(9, "release/1.2"), branch_record(7, "release/1.2")],
            headers={"ETag": '"fixture"'},
        )

    client = github_client(private_key, listing_handler(respond, requests))
    try:
        first = await client.list_authority_branch_pulls(2, REPOSITORY, "release/1.2")
        second = await client.list_authority_branch_pulls(2, REPOSITORY, "release/1.2")
    finally:
        await client.close()

    assert first is not None and second is not None
    assert [pull["number"] for pull in first] == [9, 7]
    assert [pull["number"] for pull in second] == [9, 7]
    assert [dict(request.url.params) for request in requests] == [
        {
            "base": "release/1.2",
            "state": "open",
            "sort": "created",
            "direction": "asc",
            "per_page": "100",
            "page": "1",
        }
    ] * 2
    # The response isn't kept, so a repeat is a full request, not a revalidation.
    assert all("if-none-match" not in request.headers for request in requests)


@pytest.mark.asyncio
async def test_branch_without_pulls_takes_one_request(private_key: str) -> None:
    requests: list[httpx.Request] = []
    client = github_client(
        private_key, listing_handler(lambda _request: httpx.Response(200, json=[]), requests)
    )
    try:
        pulls = await client.list_authority_branch_pulls(2, REPOSITORY, "topic")
    finally:
        await client.close()

    assert pulls == []
    assert len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", ["next", "last_only", "full_page"])
async def test_branch_listing_that_may_continue_proves_nothing(
    private_key: str, shape: str
) -> None:
    # Verifies XCO-001. A closed or retargeted PR can move a later entry across
    # a page boundary, so more than one response is incomplete evidence.
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if shape == "full_page":
            # GitHub sends no Link header with a full last page either.
            return httpx.Response(
                200, json=[branch_record(number, "main") for number in range(1, 101)]
            )
        relation = "next" if shape == "next" else "last"
        target = request.url.copy_set_param("page", "2")
        return httpx.Response(
            200,
            json=[branch_record(3, "main")],
            headers={"Link": f'<{target}>; rel="{relation}"'},
        )

    client = github_client(private_key, listing_handler(respond, requests))
    try:
        assert await client.list_authority_branch_pulls(2, REPOSITORY, "main") is None
    finally:
        await client.close()

    assert len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("base_ref", ["refs/heads/main", "fix@2", "café"])
async def test_inexact_branch_name_sends_no_request(private_key: str, base_ref: str) -> None:
    # Verifies XCO-001. An empty answer for a name GitHub may rewrite would
    # describe a different branch.
    requests: list[httpx.Request] = []
    client = github_client(private_key, listing_handler(unexpected_request, requests))
    try:
        assert await client.list_authority_branch_pulls(2, REPOSITORY, base_ref) is None
    finally:
        await client.close()

    assert requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(422, json={"message": "Validation Failed"}), "422"),
        (httpx.Response(200, json={"items": []}), "expected list response"),
        (
            httpx.Response(200, json=[branch_record(n, "topic") for n in range(1, 102)]),
            "exceeded the 100-item limit",
        ),
        (httpx.Response(200, json=[pull_listing_record(3, base=False)]), "invalid base ref"),
        (
            httpx.Response(200, json=[pull_listing_record(3, "merged")]),
            "invalid pull request state",
        ),
        # The filter that was sent would exclude each of these.
        (httpx.Response(200, json=[branch_record(3, "other")]), "does not match"),
        (httpx.Response(200, json=[branch_record(3, "Topic")]), "does not match"),
        (
            httpx.Response(
                200, json=[branch_record(3, "topic"), branch_record(4, "topic", "closed")]
            ),
            "does not match",
        ),
    ],
)
async def test_branch_listing_error_is_never_an_empty_answer(
    private_key: str, response: httpx.Response, message: str
) -> None:
    # Verifies XCO-001.
    requests: list[httpx.Request] = []
    client = github_client(private_key, listing_handler(lambda _request: response, requests))
    try:
        with pytest.raises(GitHubError, match=message):
            await client.list_authority_branch_pulls(2, REPOSITORY, "topic")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_branch_listing_one_short_of_a_full_page_is_complete(private_key: str) -> None:
    requests: list[httpx.Request] = []
    records = [branch_record(number, "main") for number in range(1, 100)]
    client = github_client(
        private_key, listing_handler(lambda _request: httpx.Response(200, json=records), requests)
    )
    try:
        pulls = await client.list_authority_branch_pulls(2, REPOSITORY, "main")
    finally:
        await client.close()

    assert pulls is not None
    assert [pull["number"] for pull in pulls] == list(range(1, 100))


@pytest.mark.asyncio
async def test_entry_outside_the_filter_has_its_own_error_type(private_key: str) -> None:
    # The log line for a failed branch listing carries the error type, which is
    # how an operator tells an ignored filter from any other failure.
    requests: list[httpx.Request] = []
    client = github_client(
        private_key,
        listing_handler(
            lambda _request: httpx.Response(200, json=[branch_record(3, "main")]), requests
        ),
    )
    try:
        with pytest.raises(GitHubListingFilterError):
            await client.list_authority_branch_pulls(2, REPOSITORY, "topic")
    finally:
        await client.close()


def summary(number: int, base_ref: str, updated_at: str = "2026-09-01T12:00:00Z") -> dict[str, Any]:
    return {
        "number": number,
        "state": "open",
        "head": {"sha": HEAD},
        "base": {"ref": base_ref},
        "updated_at": updated_at,
    }


def targeted_job(store: QueueStore, *base_refs: str, owner: str = "worker") -> ClaimedAuthorityJob:
    """Replace the fixture's repository-wide job with one targeting ``base_refs``."""
    initial = store.claim_authority(owner, 60)
    assert initial is not None and store.complete_authority(initial, owner)
    for base_ref in base_refs:
        store.enqueue_authority(AuthorityRequest(2, REPOSITORY, base_ref, "push.repository_base"))
    claimed = store.claim_authority(owner, 60)
    assert claimed is not None and set(dict(claimed.target_base_refs)) == set(base_refs)
    return claimed


def branch_listings(github: Any, pulls: dict[str, list[dict[str, Any]] | None]) -> AsyncMock:
    async def list_branch(
        _installation: int, _repository: str, base_ref: str
    ) -> list[dict[str, Any]] | None:
        return pulls[base_ref]

    mock = AsyncMock(side_effect=list_branch)
    github.list_authority_branch_pulls = mock
    return mock


def repository_listing(github: Any, pulls: list[dict[str, Any]]) -> AsyncMock:
    mock = AsyncMock(return_value=AuthorityPullPage(pulls, next_page=0, last_number=0))
    github.list_authority_pull_page = mock
    return mock


def considered(github: Any) -> list[int]:
    """Pull request numbers the pass looked at for revocation, in number order."""
    return sorted(call.args[2] for call in github.get_pull.await_args_list)


def listing_counts() -> dict[str, float]:
    return {
        label: float(AUTHORITY_PULL_LISTINGS.labels(label)._value.get()) for label in LISTING_LABELS
    }


def counted(before: dict[str, float]) -> dict[str, float]:
    """Listing choices counted since ``before``, without the labels that didn't move."""
    after = listing_counts()
    return {
        label: after[label] - before[label]
        for label in LISTING_LABELS
        if after[label] != before[label]
    }


def pause_at(github: Any, paused_number: int) -> Callable[[], None]:
    """Make the lookup of one pull request pause the pass, and return the undo."""
    real_get_pull = cast(
        Callable[[int, str, int], Awaitable[dict[str, Any]]], github.get_pull._mock_wraps
    )

    async def get_pull(installation: int, name: str, number: int) -> dict[str, Any]:
        if number == paused_number:
            raise RecoveryBudgetDeferredError(600)
        return await real_get_pull(installation, name, number)

    github.get_pull.side_effect = get_pull

    def undo() -> None:
        github.get_pull.reset_mock()
        github.get_pull.side_effect = real_get_pull

    return undo


async def defer_once(store: QueueStore, worker: Worker, job: ClaimedAuthorityJob) -> None:
    assert await worker._process_authority(job) == "budget_deferred"
    with store.session() as session:
        row = session.get(AuthorityJob, job.id)
        assert row is not None
        row.available_at = utcnow() - timedelta(seconds=1)


@pytest.mark.asyncio
async def test_pushed_branch_without_pulls_completes_with_one_listing(tmp_path: Path) -> None:
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    branches = branch_listings(github, {"topic": []})
    repository = repository_listing(github, [summary(3, "main")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    branches.assert_awaited_once_with(2, REPOSITORY, "topic")
    repository.assert_not_awaited()
    assert considered(github) == []
    assert store.pending_count() == 0
    assert counted(before) == {"branch": 1}


@pytest.mark.asyncio
async def test_branch_listings_find_the_same_pulls_as_the_repository_listing(
    tmp_path: Path,
) -> None:
    history = [
        summary(3, "main"),
        summary(5, "release/1.2"),
        summary(8, "topic"),
        summary(13, "release/1.2"),
        summary(21, "unrelated"),
    ]
    targets = ("release/1.2", "topic", "empty")
    found: dict[str, list[int]] = {}
    for mode in ("branch", "repository"):
        (tmp_path / mode).mkdir()
        store, github, _, worker = authority_fixture(tmp_path / mode)
        job = targeted_job(store, *targets)
        branches = branch_listings(
            github,
            {
                base_ref: (
                    [pull for pull in history if pull["base"]["ref"] == base_ref]
                    if mode == "branch"
                    else None
                )
                for base_ref in targets
            },
        )
        repository = repository_listing(github, history)

        assert await worker._process_authority(job) == "completed"

        found[mode] = considered(github)
        if mode == "branch":
            assert branches.await_count == 3
            repository.assert_not_awaited()
        else:
            repository.assert_awaited_once()

    assert found["branch"] == found["repository"] == [5, 8, 13]


@pytest.mark.asyncio
async def test_enrolled_pull_on_a_listed_branch_is_queued_for_its_base_recheck(
    tmp_path: Path,
) -> None:
    # The branch listing leads to the same durable follow-up as the repository
    # listing: a recheck bound to the pushed branch.
    store, github, _, worker = authority_fixture(tmp_path)
    github.checks.append({"status": "completed", "conclusion": "success"})
    github.has_reconciliation_check.return_value = True
    github.has_check_run.return_value = True
    job = targeted_job(store, "main")
    branch_listings(github, {"main": [summary(3, "main")]})
    repository = repository_listing(github, [])

    assert await worker._process_authority(job) == "completed"

    repository.assert_not_awaited()
    with store.session() as session:
        queued = session.scalars(select(EvaluationJob)).all()
        assert [(row.pull_number, row.reason, row.base_ref_hint) for row in queued] == [
            (3, "push.repository_base", "main")
        ]


@pytest.mark.asyncio
async def test_real_client_serves_the_worker_branch_listing(
    tmp_path: Path, private_key: str
) -> None:
    requests: list[httpx.Request] = []
    client = github_client(
        private_key,
        listing_handler(
            lambda _request: httpx.Response(200, json=[branch_record(8, "topic")]), requests
        ),
    )
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    github.list_authority_branch_pulls = client.list_authority_branch_pulls
    repository = repository_listing(github, [])
    try:
        assert await worker._process_authority(job) == "completed"
    finally:
        await client.close()

    assert [request.url.params["base"] for request in requests] == ["topic"]
    repository.assert_not_awaited()
    assert considered(github) == [8]


@pytest.mark.asyncio
async def test_unprovable_branch_listing_reads_the_repository_listing(tmp_path: Path) -> None:
    # Verifies XCO-001. Pulls from the usable branch listing aren't acted on
    # twice: everything comes from the repository listing.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "alpha", "main")
    branches = branch_listings(github, {"alpha": [summary(8, "alpha")], "main": None})
    repository = repository_listing(github, [summary(3, "main"), summary(8, "alpha")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    assert [call.args[2] for call in branches.await_args_list] == ["alpha", "main"]
    repository.assert_awaited_once()
    assert considered(github) == [3, 8]
    assert counted(before) == {"repository_fallback": 1}


@pytest.mark.asyncio
async def test_pull_listed_under_two_branches_reads_the_repository_listing(
    tmp_path: Path,
) -> None:
    # Verifies XCO-001. The PR was retargeted between the two requests, so the
    # branch listings don't describe one moment.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "alpha", "beta")
    branch_listings(github, {"alpha": [summary(7, "alpha")], "beta": [summary(7, "beta")]})
    repository = repository_listing(github, [summary(7, "beta")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    repository.assert_awaited_once()
    assert considered(github) == [7]
    assert counted(before) == {"repository_fallback": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize(("second", "listing"), [(40, "branch"), (41, "repository_fallback")])
async def test_branch_listings_together_hold_no_more_than_one_page(
    tmp_path: Path, second: int, listing: str
) -> None:
    # The pass keeps every listed PR until its checkpoint, so the branch
    # listings together stay within what one page of the repository listing
    # holds.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "alpha", "beta", "gamma")
    alpha = [summary(number, "alpha") for number in range(1, 61)]
    beta = [summary(number, "beta") for number in range(61, 61 + second)]
    branches = branch_listings(github, {"alpha": alpha, "beta": beta, "gamma": []})
    repository = repository_listing(github, [*alpha, *beta])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    assert considered(github) == list(range(1, 61 + second))
    assert counted(before) == {listing: 1}
    if listing == "branch":
        assert branches.await_count == 3
        repository.assert_not_awaited()
    else:
        # The pass stops asking once the listings are too large to use.
        assert [call.args[2] for call in branches.await_args_list] == ["alpha", "beta"]
        repository.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        GitHubAPIError(404, "GET", PULLS_PATH, "not found"),
        GitHubAPIError(422, "GET", PULLS_PATH, "validation failed"),
        GitHubError("expected JSON response from GET /repos/example/project/pulls"),
        GitHubListingFilterError("branch pull listing does not match its base and state filter"),
    ],
)
async def test_failed_branch_listing_reads_the_repository_listing(
    tmp_path: Path, error: Exception
) -> None:
    # Verifies XCO-001.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    github.list_authority_branch_pulls = AsyncMock(side_effect=error)
    repository = repository_listing(github, [summary(8, "topic")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    repository.assert_awaited_once()
    assert considered(github) == [8]
    assert counted(before) == {"repository_fallback": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "outcome"),
    [
        (RecoveryBudgetDeferredError(600), "budget_deferred"),
        (GitHubRateLimitError(403, "GET", PULLS_PATH, "rate limited", 600), "rate_limited"),
        (GitHubBackpressureWriteError("could not persist GitHub REST rate limit"), "failed"),
        (GitHubAPIError(401, "GET", PULLS_PATH, "bad credentials"), "failed"),
        (GitHubAPIError(403, "GET", PULLS_PATH, "forbidden"), "failed"),
        (GitHubAPIError(429, "GET", PULLS_PATH, "slow down"), "failed"),
        (GitHubAPIError(502, "GET", PULLS_PATH, "bad gateway"), "failed"),
        (GitHubAPIError(503, "GET", PULLS_PATH, "unavailable"), "failed"),
    ],
)
async def test_limited_refused_or_unavailable_branch_listing_spends_no_repository_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception, outcome: str
) -> None:
    # Verifies XCO-009. The fence stays until a later attempt finishes discovery.
    monkeypatch.setattr("extra_codeowners.service.log.exception", lambda *_args, **_kwargs: None)
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    github.list_authority_branch_pulls = AsyncMock(side_effect=error)
    repository = repository_listing(github, [summary(8, "topic")])
    before = listing_counts()

    assert await worker._process_authority(job) == outcome

    repository.assert_not_awaited()
    assert store.pending_count() == 1
    assert counted(before) == {}
    with store.session() as session:
        row = session.get(AuthorityJob, job.id)
        assert row is not None
        assert row.listing_next_page == 1
        assert dict(row.target_base_refs) == {"topic": "push.repository_base"}


@pytest.mark.asyncio
async def test_attempt_after_a_failure_reads_the_repository_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verifies XCO-009. A fault that only branch listings meet, here one that
    # isn't a GitHub error at all, can't keep the fence up on every retry.
    monkeypatch.setattr("extra_codeowners.service.log.exception", lambda *_args, **_kwargs: None)
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    branches = AsyncMock(side_effect=httpx.ConnectError("fixture transport failure"))
    github.list_authority_branch_pulls = branches
    repository = repository_listing(github, [summary(8, "topic")])

    assert await worker._process_authority(job) == "failed"
    repository.assert_not_awaited()
    with store.session() as session:
        row = session.get(AuthorityJob, job.id)
        assert row is not None
        row.available_at = utcnow() - timedelta(seconds=1)
    retry = store.claim_authority("worker", 60)
    assert retry is not None and retry.attempts == 2
    before = listing_counts()

    assert await worker._process_authority(retry) == "completed"

    assert branches.await_count == 1
    repository.assert_awaited_once()
    assert considered(github) == [8]
    assert counted(before) == {"repository": 1}


@pytest.mark.asyncio
async def test_pass_covering_every_branch_reads_the_repository_listing(tmp_path: Path) -> None:
    store, github, _, worker = authority_fixture(tmp_path)
    job = store.claim_authority("worker", 60)
    assert job is not None and job.target_base_refs == ()
    branches = branch_listings(github, {})
    repository = repository_listing(github, [summary(3, "main")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    branches.assert_not_awaited()
    repository.assert_awaited_once()
    assert considered(github) == [3]
    assert counted(before) == {"repository": 1}


@pytest.mark.asyncio
async def test_overflowed_batch_reads_the_repository_listing(tmp_path: Path) -> None:
    store, github, _, worker = authority_fixture(tmp_path)
    initial = store.claim_authority("worker", 60)
    assert initial is not None
    for number in range(101):
        store.enqueue_authority(
            AuthorityRequest(2, REPOSITORY, f"branch-{number:03d}", "push.repository_base")
        )
    assert store.complete_authority(initial, "worker")
    job = store.claim_authority("worker", 60)
    assert job is not None and job.target_base_refs == ()
    branches = branch_listings(github, {})
    repository = repository_listing(github, [summary(3, "branch-000")])

    assert await worker._process_authority(job) == "completed"

    branches.assert_not_awaited()
    repository.assert_awaited_once()
    assert considered(github) == [3]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("limit", "branch_count", "listed"), [(2, 2, True), (2, 3, False), (0, 1, False)]
)
async def test_branch_limit_selects_the_listing(
    tmp_path: Path, limit: int, branch_count: int, listed: bool
) -> None:
    store, github, _, worker = authority_fixture(tmp_path)
    worker = Worker(
        worker.settings.model_copy(update={"authority_branch_listing_max_branches": limit}),
        store,
        worker.evaluator,
        "worker",
    )
    refs = [f"topic-{number}" for number in range(branch_count)]
    job = targeted_job(store, *refs)
    branches = branch_listings(github, {ref: [] for ref in refs})
    repository = repository_listing(github, [])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    assert branches.await_count == (branch_count if listed else 0)
    assert repository.await_count == (0 if listed else 1)
    assert counted(before) == {"branch" if listed else "repository": 1}


@pytest.mark.asyncio
async def test_inexact_branch_name_sends_no_branch_request_for_the_pass(tmp_path: Path) -> None:
    # Verifies XCO-001. Plain names in the same batch aren't requested either,
    # because the repository listing will be read for all of them.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "alpha", "refs/heads/main")
    branches = branch_listings(github, {"alpha": [], "refs/heads/main": []})
    repository = repository_listing(github, [summary(3, "refs/heads/main")])
    before = listing_counts()

    assert await worker._process_authority(job) == "completed"

    branches.assert_not_awaited()
    repository.assert_awaited_once()
    assert considered(github) == [3]
    assert counted(before) == {"repository": 1}


def release_claim(store: QueueStore, job: ClaimedAuthorityJob) -> ClaimedAuthorityJob:
    """Return the job to the queue as a deferral does, and claim it again."""
    with store.session() as session:
        row = session.get(AuthorityJob, job.id)
        assert row is not None
        row.lease_owner = None
        row.lease_until = None
        row.attempts = 0
    resumed = store.claim_authority("worker", 60)
    assert resumed is not None
    return resumed


@pytest.mark.asyncio
async def test_repository_listing_in_progress_is_not_replaced(tmp_path: Path) -> None:
    # Pages before the checkpoint were handled from the repository listing, and
    # the rest must come from the same listing.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    assert store.advance_authority_cursor(job, 0, {}, listing_next_page=2, listing_last_number=100)
    resumed = release_claim(store, job)
    assert resumed.listing_next_page == 2
    branches = branch_listings(github, {"topic": []})
    repository = repository_listing(github, [summary(108, "topic")])

    assert await worker._process_authority(resumed) == "completed"

    branches.assert_not_awaited()
    repository.assert_awaited_once_with(2, REPOSITORY, page=2, after_number=100)
    assert considered(github) == [108]


@pytest.mark.asyncio
async def test_finished_listing_is_not_read_again(tmp_path: Path) -> None:
    # A worker lost its claim after the last checkpoint and before completion.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    assert store.advance_authority_cursor(job, 0, {}, listing_next_page=0, listing_last_number=0)
    resumed = release_claim(store, job)
    branches = branch_listings(github, {"topic": [summary(8, "topic")]})
    repository = repository_listing(github, [summary(8, "topic")])
    before = listing_counts()

    assert await worker._process_authority(resumed) == "completed"

    branches.assert_not_awaited()
    repository.assert_not_awaited()
    assert counted(before) == {}
    assert store.pending_count() == 0


@pytest.mark.asyncio
async def test_retry_skips_handled_pulls_and_reconsiders_changed_ones(tmp_path: Path) -> None:
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    branches = branch_listings(
        github,
        {
            "topic": [
                summary(3, "topic"),
                summary(5, "topic"),
                summary(8, "topic"),
                summary(13, "topic"),
            ]
        },
    )
    repository = repository_listing(github, [])
    undo = pause_at(github, 8)
    await defer_once(store, worker, job)
    with store.session() as session:
        row = session.get(AuthorityJob, job.id)
        assert row is not None
        # Only the contiguous prefix is recorded; 13 finished after 8 paused.
        assert set(row.handled_pull_fingerprints) == {"3", "5"}
        assert row.listing_next_page == 1

    undo()
    branches.side_effect = None
    branches.return_value = [
        summary(3, "topic"),
        summary(5, "topic", "2026-09-02T12:00:00Z"),
        summary(8, "topic"),
        summary(13, "topic"),
    ]
    retry = store.claim_authority("worker", 60)
    assert retry is not None and retry.attempts == 1

    assert await worker._process_authority(retry) == "completed"

    # 3 was handled and is unchanged. 5 was handled but changed since.
    assert considered(github) == [5, 8, 13]
    assert branches.await_count == 2
    repository.assert_not_awaited()
    assert store.pending_count() == 0


@pytest.mark.asyncio
async def test_branch_that_outgrows_one_response_between_attempts_is_reread(
    tmp_path: Path,
) -> None:
    # Verifies XCO-001. The handled prefix carries over, and the rest comes
    # from the repository listing.
    store, github, _, worker = authority_fixture(tmp_path)
    job = targeted_job(store, "topic")
    branches = branch_listings(github, {"topic": [summary(5, "topic"), summary(8, "topic")]})
    undo = pause_at(github, 8)
    await defer_once(store, worker, job)

    undo()
    branches.side_effect = None
    branches.return_value = None
    repository = repository_listing(
        github, [summary(5, "topic"), summary(8, "topic"), summary(144, "topic")]
    )
    retry = store.claim_authority("worker", 60)
    assert retry is not None

    assert await worker._process_authority(retry) == "completed"

    repository.assert_awaited_once_with(2, REPOSITORY, page=1, after_number=0)
    assert considered(github) == [8, 144]
