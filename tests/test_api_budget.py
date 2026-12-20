from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import text, update
from sqlalchemy.engine import make_url

from extra_codeowners.api_budget import (
    REQUEST_LANE,
    CoreQuota,
    ProviderBackpressureActiveError,
    ProviderQuotaExhaustedError,
    RecoveryApiBudget,
    RecoveryBudgetDeferredError,
    request_lane,
)
from extra_codeowners.database import (
    AuthorityRequest,
    Base,
    InstallationApiBudget,
    ProviderBackpressure,
    QueueStore,
    ServiceLease,
    utcnow,
)
from extra_codeowners.github import GitHubAPIError, GitHubClient, GitHubRateLimitError
from extra_codeowners.migrations import upgrade_database
from extra_codeowners.models import OrganizationPolicy, RepositoryPolicy
from extra_codeowners.service import EvaluationService, Reconciler, Worker, _CandidatePolicyScope
from extra_codeowners.settings import Settings
from extra_codeowners.tracing import Tracing


@pytest.fixture(params=["sqlite", "postgresql"])
def budget_store(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[QueueStore]:
    url = f"sqlite:///{tmp_path / 'budget.db'}"
    if request.param == "postgresql":
        request.node.add_marker(pytest.mark.integration)
        url = os.environ.get("TEST_POSTGRES_URL", "")
        if not url:
            pytest.skip("TEST_POSTGRES_URL is not configured")
        database = make_url(url).database
        assert database is not None and database.endswith("_test")
    store = QueueStore(url)
    if request.param == "postgresql":
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade_database(url)
    store.initialize()
    try:
        yield store
    finally:
        store.close()


def quota(remaining: int = 100, limit: int = 100) -> CoreQuota:
    return CoreQuota(limit, remaining, (utcnow() + timedelta(hours=1)).replace(microsecond=0))


def headers(remaining: int = 99) -> dict[str, str]:
    value = quota(remaining)
    return {
        "x-ratelimit-resource": "core",
        "x-ratelimit-limit": str(value.limit),
        "x-ratelimit-remaining": str(value.remaining),
        "x-ratelimit-reset": str(int(value.reset_at.timestamp())),
    }


@pytest.mark.asyncio
async def test_parallel_evidence_failure_drains_an_observed_provider_pause(
    budget_store: QueueStore, private_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verifies XCO-019: one reader's failed outcome cannot discard a pause
    # another reader has already observed, even before it exposes that error.
    record = budget_store.record_provider_backpressure
    loop = asyncio.get_running_loop()
    recording = asyncio.Event()
    checker_started = asyncio.Event()
    checker_cancelled = asyncio.Event()
    finish_record = threading.Event()

    def record_then_release(installation_id: int | None, detail: str, delay: int) -> None:
        loop.call_soon_threadsafe(recording.set)
        if not finish_record.wait(timeout=8):
            raise TimeoutError("test did not release provider pause")
        record(installation_id, detail, delay)

    monkeypatch.setattr(budget_store, "record_provider_backpressure", record_then_release)

    async def provider(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "fictional-token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if path.endswith("/pulls/3/reviews"):
            return httpx.Response(
                429, json={"message": "secondary rate limit"}, headers={"retry-after": "30"}
            )
        if path.endswith("/pulls/3/files"):
            await recording.wait()
            await checker_started.wait()
            return httpx.Response(500, json={"message": "changed files unavailable"})
        if path.endswith("/codeowners/errors"):
            checker_started.set()
            try:
                await asyncio.Future()
            finally:
                checker_cancelled.set()
        raise AssertionError(f"unexpected provider request: {path}")

    async def unexpected_peer_request(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"another replica sent a request during backpressure: {request.url.path}")

    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota())
    peer = QueueStore(budget_store.engine.url.render_as_string(hide_password=False))
    client = GitHubClient(
        7, private_key, recovery_budget=budget, transport=httpx.MockTransport(provider)
    )
    second = GitHubClient(
        7,
        private_key,
        recovery_budget=RecoveryApiBudget(peer),
        transport=httpx.MockTransport(unexpected_peer_request),
    )
    service = EvaluationService(Settings(_env_file=None, environment="test"), client, budget_store)
    monkeypatch.setattr(
        service, "_load_organization_policy", AsyncMock(return_value=OrganizationPolicy())
    )
    monkeypatch.setattr(
        service, "_find_codeowners", AsyncMock(return_value=("CODEOWNERS", "* @owner"))
    )
    result = asyncio.create_task(
        service._evaluate_current(
            _CandidatePolicyScope(17, "example/project", 3, 0),
            {},
            "b" * 40,
            "a" * 40,
            1,
            RepositoryPolicy(enabled=True),
        )
    )
    try:
        await asyncio.wait_for(checker_cancelled.wait(), timeout=6)
        assert not result.done()
        assert not peer.provider_is_backpressured(None)
        finish_record.set()
        with pytest.raises(GitHubAPIError, match="changed files unavailable"):
            await asyncio.wait_for(result, timeout=5)
        assert peer.provider_is_backpressured(None)
        with pytest.raises(ProviderBackpressureActiveError):
            await second.get_pull_files(17, "example/project", 3)
    finally:
        finish_record.set()
        if not result.done():
            result.cancel()
            await asyncio.gather(result, return_exceptions=True)
        await second.close()
        await client.close()
        peer.close()


@pytest.mark.parametrize("reason", ["reserve", "exhausted", "probe_pending"])
def test_deferral_reason_does_not_change_admission_or_balance(
    budget_store: QueueStore, reason: str
) -> None:
    # Verifies XCO-011: diagnostics use fixed operational reasons, not metadata.
    budget = RecoveryApiBudget(budget_store)
    if reason == "probe_pending":
        budget.admit(17, recovery=True)
    else:
        budget.observe(17, quota(0 if reason == "exhausted" else 20))
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None
        before = (row.remaining, row.reset_at, row.probe_after, row.accounting_revision)
    with pytest.raises(RecoveryBudgetDeferredError) as deferred:
        budget.admit(17, recovery=True)
    assert deferred.value.reason == reason
    assert deferred.value.retry_after_seconds > 0
    assert isinstance(deferred.value, ProviderQuotaExhaustedError) == (reason == "exhausted")
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None
        assert (row.remaining, row.reset_at, row.probe_after, row.accounting_revision) == before


def test_unclassified_deferral_remains_backward_compatible() -> None:
    error = RecoveryBudgetDeferredError(0)
    assert error.reason == "unspecified"
    assert error.retry_after_seconds == 1
    assert str(error) == "recovery is preserving the installation's REST core quota"


# Verifies XCO-019.
@pytest.mark.parametrize("scope", [None, 17])
def test_shared_provider_guard_neither_renews_pause_nor_charges_quota(
    budget_store: QueueStore, scope: int | None
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota())
    budget_store.record_provider_backpressure(scope, "provider pause", 30)
    with budget_store.session() as session:
        circuit = session.get(ProviderBackpressure, 0 if scope is None else scope)
        balance = session.get(InstallationApiBudget, 17)
        assert circuit is not None and balance is not None
        before = (circuit.blocked_until, balance.remaining, balance.accounting_revision)
    for _ in range(3):
        with pytest.raises(ProviderBackpressureActiveError) as denied:
            budget.check_provider_backpressure(17)
        assert denied.value.reason == "provider_backpressure"
        assert 1 <= denied.value.retry_after_seconds <= 30
    with budget_store.session() as session:
        circuit = session.get(ProviderBackpressure, 0 if scope is None else scope)
        balance = session.get(InstallationApiBudget, 17)
        assert circuit is not None and balance is not None
        assert (circuit.blocked_until, balance.remaining, balance.accounting_revision) == before
    if scope is not None:
        budget.check_provider_backpressure(None)
        budget.check_provider_backpressure(18)
    with budget_store.session() as session:
        circuit = session.get(ProviderBackpressure, 0 if scope is None else scope)
        assert circuit is not None
        circuit.blocked_until = utcnow() - timedelta(seconds=1)
    budget.check_provider_backpressure(17)


# Verifies XCO-019.
@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["rest", "stream", "graphql", "app"])
@pytest.mark.parametrize("lane", ["interactive", "recovery", "authority"])
async def test_peer_observed_provider_pause_prevents_every_subsequent_physical_request(
    budget_store: QueueStore, private_key: str, kind: str, lane: str
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota())
    sent: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "fictional-token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        return httpx.Response(200, json={}, headers=headers())

    client = GitHubClient(
        7, private_key, recovery_budget=budget, transport=httpx.MockTransport(handle)
    )
    peer = QueueStore(budget_store.engine.url.render_as_string(hide_password=False))
    try:
        # Warm the client before a different process/store records the pause.
        await client._api_response("GET", "/repos/example/one", installation_id=17)
        before = len(sent)
        peer.record_provider_backpressure(None, "secondary limit observed by peer", 30)
        with request_lane(lane), pytest.raises(ProviderBackpressureActiveError):
            if kind == "stream":
                async with client._authenticated_streaming_response(
                    "GET", "/repos/example/two", 17
                ):
                    pass
            else:
                await client._api_response(
                    "POST" if kind == "graphql" else "GET",
                    "/graphql"
                    if kind == "graphql"
                    else "/app/installations"
                    if kind == "app"
                    else "/repos/example/two",
                    installation_id=None if kind == "app" else 17,
                    app_authenticated=kind == "app",
                )
        assert len(sent) == before
    finally:
        await client.close()
        peer.close()


# Verifies XCO-019.
@pytest.mark.asyncio
async def test_prefetched_limit_stops_current_readers_next_branch_request(
    budget_store: QueueStore, private_key: str
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota())
    observed = asyncio.Event()
    loop = asyncio.get_running_loop()
    record = budget_store.record_provider_backpressure

    def record_and_signal(installation_id: int | None, error: str, delay_seconds: int) -> None:
        record(installation_id, error, delay_seconds)
        loop.call_soon_threadsafe(observed.set)

    budget_store.record_provider_backpressure = record_and_signal  # type: ignore[method-assign]
    sent: list[str] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        sent.append(path)
        if path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "fictional-token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if path == "/app/installations":
            return httpx.Response(200, json=[{"id": 17, "suspended_at": None}])
        if path == "/installation/repositories":
            return httpx.Response(
                200,
                json={
                    "total_count": 2,
                    "repositories": [
                        {"id": 101, "full_name": "example/a", "archived": False},
                        {"id": 102, "full_name": "example/b", "archived": False},
                    ],
                },
                headers=headers(),
            )
        if path == "/repos/example/b/pulls":
            return httpx.Response(
                429, json={"message": "secondary rate limit"}, headers={"retry-after": "30"}
            )
        if path == "/repos/example/a/pulls":
            await asyncio.wait_for(observed.wait(), 5)
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 1,
                        "head": {"sha": "a" * 40},
                        "base": {"ref": "main"},
                    }
                ],
                headers=headers(),
            )
        raise AssertionError(f"request was not stopped after sibling backoff: {path}")

    configuration = Settings(_env_file=None, environment="test", github_max_in_flight_requests=4)
    client = GitHubClient(
        7, private_key, recovery_budget=budget, transport=httpx.MockTransport(handle)
    )
    try:
        result = await asyncio.wait_for(
            Reconciler(configuration, client, budget_store, "one").reconcile_once(), 10
        )
        assert result is not None and result.deferred and not result.complete
        assert budget_store.provider_is_backpressured(None)
        assert not any("/git/ref/" in path or "/contents/" in path for path in sent)
    finally:
        await client.close()


@pytest.mark.parametrize("reason", ["example/private", "token=fictional", "", "RESERVE"])
def test_deferral_rejects_unbounded_diagnostic_values(reason: str) -> None:
    with pytest.raises(ValueError, match="deferral reason"):
        raise RecoveryBudgetDeferredError(60, reason=reason)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("reason", ["reserve", "exhausted", "probe_pending"])
async def test_guard_reason_is_on_the_finished_request_span_without_sending_a_request(
    budget_store: QueueStore, private_key: str, streaming: bool, reason: str
) -> None:
    budget = RecoveryApiBudget(budget_store)
    if reason == "probe_pending":
        budget.admit(17, recovery=True)
    else:
        budget.observe(17, quota(0 if reason == "exhausted" else 20))
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/access_tokens")
        return httpx.Response(
            201,
            json={
                "token": "fictional-secret-token",
                "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
            },
        )

    client = GitHubClient(
        7,
        private_key,
        recovery_budget=budget,
        tracing=tracing,
        transport=httpx.MockTransport(handle),
    )
    expected_error = GitHubRateLimitError if reason == "exhausted" else RecoveryBudgetDeferredError
    try:
        with request_lane("recovery"), pytest.raises(expected_error):
            if streaming:
                async with client._authenticated_streaming_response(
                    "GET", "/repos/example/private", 17
                ):
                    pass
            else:
                await client._api_response("GET", "/repos/example/private", installation_id=17)
    finally:
        await client.close()
        tracing.shutdown()
    spans = [
        span
        for span in exporter.get_finished_spans()
        if span.attributes and span.attributes.get("github.authentication") == "installation"
    ]
    assert len(spans) == 1
    attributes = dict(spans[0].attributes or {})
    assert attributes["github.quota.deferred_reason"] == reason
    assert "example/private" not in repr(attributes)
    assert "fictional-secret-token" not in repr(attributes)


@pytest.mark.asyncio
@pytest.mark.parametrize("known_budget", [False, True])
async def test_discovery_disconnect_keeps_its_debit_and_readmits_retry(
    budget_store: QueueStore, private_key: str, known_budget: bool
) -> None:
    budget = RecoveryApiBudget(budget_store)
    if known_budget:
        budget.observe(17, quota(90))
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "fictional-token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        requests.append(request)
        if len(requests) == 1:
            raise httpx.RemoteProtocolError("fictional transport detail", request=request)
        # A higher response balance must not refund the disconnected request.
        return httpx.Response(200, json=[], headers=headers(99))

    client = GitHubClient(7, private_key, transport=httpx.MockTransport(respond))
    client._recovery_budget = budget
    try:
        with request_lane("recovery"):
            if known_budget:
                assert await client.list_open_pulls(17, "example/project") == []
            else:
                # The failed initial probe did not establish a quota balance.
                with pytest.raises(RecoveryBudgetDeferredError):
                    await client.list_open_pulls(17, "example/project")
        assert len(requests) == (2 if known_budget else 1)
        assert client._discovery_cache.entry_count == 0
        with budget_store.session() as session:
            row = session.get(InstallationApiBudget, 17)
            assert row is not None
            assert row.remaining == (88 if known_budget else 0)
        assert not client._request_semaphore.locked()
    finally:
        await client.close()


@pytest.mark.parametrize(
    "key,value",
    [
        ("x-ratelimit-resource", "graphql"),
        ("x-ratelimit-resource", ""),
        ("x-ratelimit-limit", "0"),
        ("x-ratelimit-limit", "NaN"),
        ("x-ratelimit-limit", "9" * 100),
        ("x-ratelimit-remaining", "101"),
        ("x-ratelimit-remaining", "-1"),
        ("x-ratelimit-remaining", " 2"),
        ("x-ratelimit-reset", "0"),
        ("x-ratelimit-reset", "999999999999"),
    ],
)
def test_invalid_quota_is_not_a_refill(key: str, value: str) -> None:
    candidate = headers()
    candidate[key] = value
    assert CoreQuota.from_headers(candidate) is None


def test_valid_core_headers() -> None:
    observed = CoreQuota.from_headers(headers(42))
    assert observed is not None
    assert (observed.limit, observed.remaining) == (100, 42)


def test_missing_headers_are_not_quota() -> None:
    assert CoreQuota.from_headers({}) is None


def test_conditional_receipt_refunds_once(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    observed = quota()
    budget.observe(17, observed)
    receipt = budget.admit(17, recovery=True)
    assert receipt is not None
    budget.observe(17, observed, not_modified_receipt=receipt)
    budget.observe(17, observed, not_modified_receipt=receipt)
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 100


def test_peer_debit_prevents_conditional_refund(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    peer = RecoveryApiBudget(budget_store)
    observed = quota()
    budget.observe(17, observed)
    receipt = budget.admit(17, recovery=True)
    peer.admit(17, recovery=False)
    budget.observe(17, observed, not_modified_receipt=receipt)
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 98


def test_explicit_zero_fences_receipt_even_when_balance_already_zero(
    budget_store: QueueStore,
) -> None:
    budget = RecoveryApiBudget(budget_store)
    observed = quota(1)
    budget.observe(17, observed)
    receipt = budget.admit(17, recovery=False)
    budget.observe(17, CoreQuota(observed.limit, 0, observed.reset_at))
    budget.observe(17, observed, not_modified_receipt=receipt)
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 0


def test_two_peers_cannot_refund_same_receipt_twice(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    observed = quota(90)
    budget.observe(17, observed)
    receipt = budget.admit(17, recovery=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(budget.observe, 17, observed, not_modified_receipt=receipt)
            for _ in range(2)
        ]
        for future in futures:
            future.result()
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 90


async def test_direct_discovery_preserves_capacity_for_reviews_and_revocations(
    budget_store: QueueStore,
) -> None:
    # Verifies XCO-019. Local admission isn't a provider-wide pause.
    first = RecoveryApiBudget(budget_store)
    first.observe(17, quota(11))
    peer = QueueStore(budget_store.engine.url.render_as_string(hide_password=False))
    second = RecoveryApiBudget(peer)
    try:
        with request_lane("authority", direct_discovery=True):
            await asyncio.to_thread(first.admit, 17, recovery=False)
            with pytest.raises(RecoveryBudgetDeferredError) as denied:
                await asyncio.to_thread(second.admit, 17, recovery=False)
            assert denied.value.reason == "interactive_reserve"
            with request_lane("authority"):  # identified revocation
                second.admit(17, recovery=False)
            with pytest.raises(RecoveryBudgetDeferredError):
                first.admit(17, recovery=False)
        first.admit(17, recovery=False)
        assert not peer.provider_is_backpressured(17)
    finally:
        peer.close()


def test_two_replicas_share_atomic_reserve(budget_store: QueueStore) -> None:
    peer = QueueStore(budget_store.engine.url.render_as_string(hide_password=False))
    first, second = RecoveryApiBudget(budget_store), RecoveryApiBudget(peer)
    first.observe(17, quota(21))

    def attempt(index: int) -> bool:
        try:
            (first if index % 2 else second).admit(17, recovery=True)
            return True
        except RecoveryBudgetDeferredError:
            return False

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            assert sum(pool.map(attempt, range(16))) == 1
        first.admit(17, recovery=False)
        second.admit(18, recovery=True)
        assert not budget_store.provider_is_backpressured(17)
        with budget_store.session() as session:
            row = session.get(InstallationApiBudget, 17)
            assert row is not None and row.remaining == 19
    finally:
        peer.close()


def test_unknown_budget_allows_one_probe_across_replicas(budget_store: QueueStore) -> None:
    budgets = [RecoveryApiBudget(budget_store), RecoveryApiBudget(budget_store)]

    def attempt(index: int) -> bool:
        try:
            budgets[index % 2].admit(17, recovery=True)
            return True
        except RecoveryBudgetDeferredError as error:
            assert 1 <= error.retry_after_seconds <= 60
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(16))) == 1
    budgets[0].admit(17, recovery=False)
    with budget_store.session() as session:
        session.execute(
            update(InstallationApiBudget).values(probe_after=utcnow() - timedelta(seconds=1))
        )
    budgets[1].admit(17, recovery=True)


def test_late_observations_cannot_refund_spending(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    observed = quota(23)
    budget.observe(17, observed)
    budget.admit(17, recovery=True)
    budget.observe(17, observed)
    budget.observe(17, CoreQuota(100, 100, observed.reset_at - timedelta(seconds=1)))
    budget.observe(17, CoreQuota(100, 100, observed.reset_at + timedelta(seconds=1)))
    budget.admit(17, recovery=True)
    budget.admit(17, recovery=True)
    with pytest.raises(RecoveryBudgetDeferredError):
        budget.admit(17, recovery=True)
    budget.observe(17, CoreQuota(100, 10, observed.reset_at + timedelta(seconds=1)))
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 10


def test_reset_requires_observed_quota_not_an_assumed_refill(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota(0))
    with pytest.raises(ProviderQuotaExhaustedError):
        budget.admit(17, recovery=False)
    with budget_store.session() as session:
        session.execute(
            update(InstallationApiBudget).values(reset_at=utcnow() - timedelta(seconds=1))
        )
    budget.admit(17, recovery=True)
    with pytest.raises(RecoveryBudgetDeferredError):
        budget.admit(17, recovery=True)
    budget.observe(17, quota(50))
    budget.admit(17, recovery=True)


def test_shifted_nonzero_observations_do_not_postpone_recovery_forever(
    budget_store: QueueStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    start = utcnow().replace(microsecond=0)
    now = start
    monkeypatch.setattr("extra_codeowners.api_budget.utcnow", lambda: now)
    peer = QueueStore(budget_store.engine.url.render_as_string(hide_password=False))
    first, second = RecoveryApiBudget(budget_store), RecoveryApiBudget(peer)
    original_reset = start + timedelta(seconds=60)
    try:
        first.observe(17, CoreQuota(100, 20, original_reset))
        for index, elapsed in enumerate((5, 15, 45), start=1):
            now = start + timedelta(seconds=elapsed)
            second.observe(17, CoreQuota(100, 99, now + timedelta(hours=1)))
            first.admit(17, recovery=False)
            with budget_store.session() as session:
                row = session.get(InstallationApiBudget, 17)
                assert row is not None and row.remaining == 20 - index
                assert row.reset_at.replace(tzinfo=start.tzinfo) == original_reset
            with pytest.raises(RecoveryBudgetDeferredError) as deferred:
                second.admit(17, recovery=True)
            assert deferred.value.retry_after_seconds == 61 - elapsed

        now = original_reset + timedelta(seconds=1)

        def probe(index: int) -> bool:
            try:
                (first if index % 2 else second).admit(17, recovery=True)
                return True
            except RecoveryBudgetDeferredError:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            assert sum(pool.map(probe, range(16))) == 1
        with budget_store.session() as session:
            row = session.get(InstallationApiBudget, 17)
            assert row is not None and row.remaining == 17
        second.observe(17, CoreQuota(100, 80, now + timedelta(hours=1)))
        first.admit(17, recovery=True)
        with budget_store.session() as session:
            row = session.get(InstallationApiBudget, 17)
            assert row is not None and row.remaining == 79
    finally:
        peer.close()


@pytest.mark.parametrize("recovery", [False, True])
def test_shifted_zero_observation_preserves_provider_exhaustion_deadline(
    budget_store: QueueStore, monkeypatch: pytest.MonkeyPatch, recovery: bool
) -> None:
    start = utcnow().replace(microsecond=0)
    now = start
    monkeypatch.setattr("extra_codeowners.api_budget.utcnow", lambda: now)
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, CoreQuota(100, 20, start + timedelta(seconds=60)))
    provider_reset = start + timedelta(seconds=180)
    budget.observe(17, CoreQuota(100, 0, provider_reset))

    now = start + timedelta(seconds=61)
    with pytest.raises(ProviderQuotaExhaustedError) as exhausted:
        budget.admit(17, recovery=recovery)
    assert exhausted.value.retry_after_seconds == 120
    with budget_store.session() as session:
        row = session.get(InstallationApiBudget, 17)
        assert row is not None and row.remaining == 0
        assert row.reset_at.replace(tzinfo=start.tzinfo) == provider_reset


def test_repository_cursor_requires_live_owner(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    assert budget.repository_cursor(17) == ""
    assert budget_store.acquire_service_lease("open-pr-reconciler", "one", 60)
    budget.advance_repository(17, "Example/One", "one")
    budget.advance_repository(17, "example/two", "other")
    assert budget.repository_cursor(17) == "example/one"
    with budget_store.session() as session:
        session.execute(update(ServiceLease).values(lease_until=utcnow() - timedelta(seconds=1)))
    budget.advance_repository(17, "example/three", "one")
    assert budget.repository_cursor(17) == "example/one"


def test_pull_cursor_survives_handoff_and_requires_live_owner(budget_store: QueueStore) -> None:
    budget = RecoveryApiBudget(budget_store)
    assert budget.pull_cursor(17) == ("", 0)
    assert budget_store.acquire_service_lease("open-pr-reconciler", "one", 60)
    budget.advance_pull(17, "Example/One", 12, "one")
    budget.advance_pull(17, "example/other", 99, "other")
    assert budget.pull_cursor(17) == ("example/one", 12)
    with budget_store.session() as session:
        session.execute(update(ServiceLease).values(lease_until=utcnow() - timedelta(seconds=1)))
    budget.advance_pull(17, "example/one", 13, "one")
    budget.clear_pull_cursor(17, "one")
    budget.advance_repository(17, "example/one", "one")
    assert budget.pull_cursor(17) == ("example/one", 12)
    assert budget_store.acquire_service_lease("open-pr-reconciler", "two", 60)
    peer = RecoveryApiBudget(budget_store)
    assert peer.pull_cursor(17) == ("example/one", 12)
    peer.advance_pull(17, "example/one", 14, "two")
    assert budget.pull_cursor(17) == ("example/one", 14)
    peer.advance_repository(17, "example/one", "two")
    assert budget.pull_cursor(17) == ("", 0)
    assert budget.repository_cursor(17) == "example/one"


@pytest.mark.asyncio
async def test_request_lane_is_task_local_and_restored() -> None:
    async def observe() -> str:
        return REQUEST_LANE.get()

    with request_lane("recovery"):
        child = asyncio.create_task(observe())
        with request_lane("authority"):
            assert await observe() == "authority"
        assert await child == "recovery"
    assert REQUEST_LANE.get() == "interactive"
    with pytest.raises(ValueError), request_lane("repository-name"):
        pass


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("rejected_remaining", [0, 1, 60])
async def test_client_counts_retry_and_reserves_next_request(
    budget_store: QueueStore,
    private_key: str,
    streaming: bool,
    rejected_remaining: int,
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota(22))
    attempts = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        attempts += 1
        if attempts == 1:
            rejected_headers = {
                **headers(),
                "x-ratelimit-limit": "60",
                "x-ratelimit-remaining": str(rejected_remaining),
            }
            return httpx.Response(401, json={}, headers=rejected_headers)
        return httpx.Response(200, json={}, headers=headers(21))

    client = GitHubClient(
        1, private_key, recovery_budget=budget, transport=httpx.MockTransport(handle)
    )
    try:
        with request_lane("recovery"):
            if streaming:
                async with client._authenticated_streaming_response("GET", "/repos/o/r", 17):
                    pass
            else:
                await client._api_response("GET", "/repos/o/r", installation_id=17)
            with pytest.raises(RecoveryBudgetDeferredError):
                await client._api_response("GET", "/repos/o/r", installation_id=17)
        assert attempts == 2
        await client._api_response("GET", "/repos/o/r", installation_id=17)
        assert attempts == 3
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_client_stops_all_lanes_at_known_zero(
    budget_store: QueueStore, private_key: str
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota(0))
    client = GitHubClient(
        1,
        private_key,
        recovery_budget=budget,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                201,
                json={
                    "token": "token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        ),
    )
    try:
        with pytest.raises(GitHubRateLimitError, match="quota is exhausted"):
            await client._api_response("GET", "/repos/o/r", installation_id=17)
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("exhausted", [True, False])
async def test_authority_logs_real_client_quota_and_secondary_limit(
    budget_store: QueueStore,
    private_key: str,
    monkeypatch: pytest.MonkeyPatch,
    exhausted: bool,
) -> None:
    budget = RecoveryApiBudget(budget_store)
    budget.observe(17, quota(0 if exhausted else 100))
    requests: list[str] = []
    events: list[tuple[str, dict[str, object]]] = []

    def response(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={"token": "token", "expires_at": (utcnow() + timedelta(hours=1)).isoformat()},
            )
        return httpx.Response(429, headers={"retry-after": "61"}, json={"message": "limited"})

    monkeypatch.setattr(
        "extra_codeowners.service.log.info", lambda event, **fields: events.append((event, fields))
    )
    client = GitHubClient(
        1, private_key, recovery_budget=budget, transport=httpx.MockTransport(response)
    )
    runtime = Settings(
        _env_file=None, environment="test", worker_enabled=False, reconcile_enabled=False
    )
    worker = Worker(
        runtime, budget_store, EvaluationService(runtime, client, budget_store), "worker"
    )
    budget_store.enqueue_authority(AuthorityRequest(17, None, None, "push.organization_policy"))
    claimed = budget_store.claim_authority("worker", 60)
    assert claimed is not None
    try:
        assert await worker._process_authority(claimed) == "rate_limited"
        diagnostic = [
            fields
            for event, fields in events
            if event == "authority_discovery_deferred_for_provider_rate_limit"
        ]
        assert len(diagnostic) == 1
        assert diagnostic[0]["provider_quota_exhausted"] is exhausted
        assert diagnostic[0]["global_scope"] is not exhausted
        assert diagnostic[0]["installation_id"] == 17
        assert diagnostic[0]["scope"] == "installation"
        assert budget_store.claim_authority("retry", 60) is None
        if exhausted:
            assert "/installation/repositories" not in requests
        else:
            assert "/installation/repositories" in requests
            assert diagnostic[0]["retry_after_seconds"] == 61
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_each_pagination_page_uses_the_shared_budget(
    budget_store: QueueStore,
    private_key: str,
) -> None:
    pages: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        pages.append(str(request.url))
        return httpx.Response(
            200,
            json=[{"number": 1}],
            headers={
                **headers(20),
                "link": f'<{request.url.copy_set_param("page", "2")}>; rel="next"',
            },
        )

    client = GitHubClient(
        1,
        private_key,
        recovery_budget=RecoveryApiBudget(budget_store),
        transport=httpx.MockTransport(handle),
    )
    try:
        with request_lane("recovery"), pytest.raises(RecoveryBudgetDeferredError):
            await client.list_open_pulls(17, "example/project")
        assert len(pages) == 1
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_quota_traces_explain_lane_and_reset_without_repository_metadata(
    private_key: str,
    streaming: bool,
) -> None:
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )
    observed = headers(31)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "secret-test-token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        return httpx.Response(200, json={}, headers=observed)

    client = GitHubClient(1, private_key, tracing=tracing, transport=httpx.MockTransport(handle))
    try:
        with request_lane("recovery"):
            if streaming:
                async with client._authenticated_streaming_response(
                    "GET", "/repos/private/repo", 17
                ):
                    pass
            else:
                await client._api_response("GET", "/repos/private/repo", installation_id=17)
    finally:
        await client.close()
        tracing.shutdown()
    spans = [
        span
        for span in exporter.get_finished_spans()
        if span.attributes and span.attributes.get("github.authentication") == "installation"
    ]
    assert len(spans) == 1
    attributes = dict(spans[0].attributes or {})
    assert attributes["queue.work_class"] == "recovery"
    assert attributes["github.quota.remaining"] == 31
    assert attributes["github.quota.limit"] == 100
    assert attributes["github.quota.reset_at"] == int(observed["x-ratelimit-reset"])
    assert "private/repo" not in str(attributes)
    assert "secret-test-token" not in str(attributes)


@pytest.mark.asyncio
async def test_stream_closes_if_quota_recording_fails(
    budget_store: QueueStore,
    private_key: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    budget = RecoveryApiBudget(budget_store)
    responses: list[httpx.Response] = []

    class Body(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"{}"

        async def aclose(self) -> None:
            self.closed = True

    body = Body()

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "token",
                    "expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        response = httpx.Response(200, stream=body, headers=headers())
        responses.append(response)
        return response

    def failed_observation(*args: object) -> None:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(budget, "observe", failed_observation)
    client = GitHubClient(
        1, private_key, recovery_budget=budget, transport=httpx.MockTransport(handle)
    )
    try:
        with pytest.raises(RuntimeError, match="database unavailable"):
            async with client._authenticated_streaming_response("GET", "/repos/o/r", 17):
                pytest.fail("unaccounted response escaped")
        assert len(responses) == 1 and responses[0].is_closed
        assert body.closed
    finally:
        await client.close()
