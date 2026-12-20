"""Exercise enrollment discovery through real HTTP and queue interfaces."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from extra_codeowners.api_budget import RecoveryApiBudget
from extra_codeowners.database import InstallationApiBudget, JobRequest, QueueStore
from extra_codeowners.github import GitHubClient, GitHubError, GitHubRateLimitError
from extra_codeowners.migrations import upgrade_database
from extra_codeowners.service import Reconciler, ReconciliationOutcome
from extra_codeowners.settings import Settings


class DiscoveryProvider:
    def __init__(self, count: int = 3) -> None:
        self.count = count
        self.base = "b" * 40
        self.reported_base: str | None = None
        self.bases: dict[int, str] = {}
        self.policies: dict[str, tuple[int, str]] = {}
        self.policy_status = 404
        self.policy_body = "enabled = true"
        self.managed: set[str] = set()
        self.requests: Counter[str] = Counter()
        self.limit = 15000
        self.remaining = 15000
        self.reset = int((datetime.now(UTC) + timedelta(hours=1)).timestamp())
        self.store: QueueStore | None = None
        self.inject_direct_event = False
        self.empty_tail_repository = False
        self.reverse_pulls = False
        self.repository_visible = True
        self.repo_id: int | None = None
        self.first_head = f"{1:040x}"
        self.repository_archived = False
        self.installation_suspended = False

    def respond(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests[path] += 1
        if path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "test-token",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        if path == "/app/installations":
            suspended_at = datetime.now(UTC).isoformat() if self.installation_suspended else None
            return httpx.Response(200, json=[{"id": 17, "suspended_at": suspended_at}])
        headers: dict[str, str] = {}
        status = 200
        body: Any
        if path == "/installation/repositories":
            repositories = (
                [
                    {
                        "full_name": "example/project",
                        "archived": self.repository_archived,
                        "id": self.repo_id,
                    }
                ]
                if self.repository_visible
                else []
            )
            if self.empty_tail_repository:
                repositories.append({"full_name": "example/zempty", "archived": False})
            body = {
                "total_count": len(repositories),
                "repositories": repositories,
            }
            headers["ETag"] = f'"repos-{self.repo_id}"'
        elif path.endswith("/pulls"):
            count = 0 if "/example/zempty/" in path else self.count
            page = int(request.url.params["page"])
            start = (page - 1) * 100 + 1
            end = min(start + 100, count + 1)
            body = [
                {
                    "number": n,
                    "head": {"sha": self.first_head if n == 1 else f"{n:040x}"},
                    "base": {
                        "sha": self.reported_base or self.bases.get(n, self.base),
                        "ref": f"branch-{self.bases[n]}" if n in self.bases else "main",
                    },
                }
                for n in range(start, end)
            ]
            headers["ETag"] = f'"pulls-{self.reported_base or self.base}-{page}-{self.first_head}"'
            if self.reverse_pulls:
                body.reverse()
            if end <= count:
                headers["Link"] = f'<{request.url.copy_set_param("page", page + 1)}>; rel="next"'
            elif page > 1:
                headers["Link"] = f'<{request.url.copy_set_param("page", page - 1)}>; rel="prev"'
        elif "/git/ref/heads/" in path:
            branch = path.split("/git/ref/heads/", 1)[1]
            sha = self.base if branch == "main" else branch.removeprefix("branch-")
            body = {"ref": f"refs/heads/{branch}", "object": {"type": "commit", "sha": sha}}
            headers["ETag"] = f'"branch-{sha}"'
        elif "/contents/" in path:
            ref = request.url.params["ref"]
            assert ref in {self.base, *self.bases.values()}
            status, body = self.policies.get(ref, (self.policy_status, self.policy_body))
        elif path.endswith("/check-runs"):
            head = path.split("/")[-2]
            assert request.url.params["check_name"] == "Extra CODEOWNERS / approval"
            assert request.url.params["app_id"] == "7"
            body = {
                "total_count": int(head in self.managed),
                "check_runs": [{"id": 123}] if head in self.managed else [],
            }
            headers["ETag"] = f'"check-{head}-{int(head in self.managed)}"'
            if self.inject_direct_event:
                assert self.store is not None
                self.store.enqueue_shared_head_trigger(
                    JobRequest(17, "example/project", int(head, 16), "pull_request.opened", head)
                )
                self.inject_direct_event = False
        else:
            raise AssertionError(f"unexpected request: {request.method} {path}")
        if headers.get("ETag") and request.headers.get("if-none-match") == headers["ETag"]:
            status = 304
        else:
            self.remaining -= 1
        headers.update(
            {
                "x-ratelimit-resource": "core",
                "x-ratelimit-limit": str(self.limit),
                "x-ratelimit-remaining": str(self.remaining),
                "x-ratelimit-reset": str(self.reset),
            }
        )
        if status == 304:
            return httpx.Response(status, headers=headers)
        if isinstance(body, str):
            return httpx.Response(status, text=body, headers=headers)
        return httpx.Response(status, json=body, headers=headers)


def store_at(tmp_path: Path) -> QueueStore:
    url = f"sqlite:///{tmp_path / 'discovery.db'}"
    upgrade_database(url)
    store = QueueStore(url)
    store.initialize()
    return store


def reconciler_for(
    provider: DiscoveryProvider,
    store: QueueStore,
    private_key: str,
    owner: str,
    *,
    max_in_flight_requests: int = 8,
) -> tuple[Reconciler, GitHubClient]:
    github = GitHubClient(
        7,
        private_key,
        transport=httpx.MockTransport(provider.respond),
        recovery_budget=RecoveryApiBudget(store),
        max_in_flight_requests=max_in_flight_requests,
    )
    settings = Settings(
        _env_file=None,
        environment="test",
        worker_enabled=False,
        reconcile_enabled=False,
        github_max_in_flight_requests=max_in_flight_requests,
    )
    return Reconciler(settings, github, store, owner), github


def next_poll(reconciler: Reconciler) -> None:
    """Advance only polling time; HTTP validator/accounting clocks stay separate."""
    now = reconciler._cadence._clock() + reconciler.settings.reconcile_interval_seconds
    reconciler._cadence._clock = lambda: now


async def scan(reconciler: Reconciler, stop: asyncio.Event | None = None) -> ReconciliationOutcome:
    result = await reconciler.reconcile_once(stop)
    assert result is not None
    return result


@pytest.mark.asyncio
async def test_bounded_negative_enrollment(tmp_path: Path, private_key: str) -> None:
    # Verifies XCO-014. The cache never supplies authorization evidence.
    provider = DiscoveryProvider(count=1)
    provider.repo_id = 101
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    now = 0.0
    reconciler._work_clock = lambda: now

    async def reads(count: int, queued: int = 0) -> None:
        provider.requests.clear()
        next_poll(reconciler)
        assert (await scan(reconciler)).queued == queued
        assert sum(v for k, v in provider.requests.items() if "/contents/" in k) == min(count, 1)
        assert sum(v for k, v in provider.requests.items() if k.endswith("/check-runs")) == count
        assert sum(v for k, v in provider.requests.items() if "/git/ref/" in k) == 1

    try:
        await reads(1)
        await reads(0)
        provider.count = 2
        provider.first_head = f"{2:040x}"
        await reads(2)
        await reads(2)
        provider.count = 1
        provider.first_head = f"{1:040x}"
        await reads(1)
        await reads(0)
        now = 900
        await reads(1)
        provider.first_head = "f" * 40
        await reads(1)
        provider.repo_id = 102
        await reads(1)
        provider.base = "c" * 40
        await reads(1)
        provider.base = "d" * 40
        provider.policy_status = 200
        next_poll(reconciler)
        assert (await scan(reconciler)).queued == 1
        provider.policy_status = 404
        provider.managed.add(provider.first_head)
        provider.base = "c" * 40
        await reads(1)
    finally:
        await github.close()
        store.close()


async def test_batch_rate_limit_does_not_start_rest_fallback(private_key: str) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "test",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        assert request.url.path == "/graphql"
        return httpx.Response(
            200, json={"errors": [{"type": "RATE_LIMITED", "message": "rate limit"}]}
        )

    client = GitHubClient(7, private_key, transport=httpx.MockTransport(respond))
    try:
        with pytest.raises(GitHubRateLimitError):
            await client.heads_without_app_suites(17, "example/project", 101, ("a" * 40, "b" * 40))
    finally:
        await client.close()


@pytest.mark.parametrize(
    ("case", "rest", "queued"),
    [
        ("empty", 0, 0),
        ("empty_suite", 0, 0),
        ("incomplete_runs", 22, 0),
        ("has_runs", 22, 0),
        ("managed", 1, 1),
        ("partial", 22, 0),
        ("identity", 22, 0),
        ("wrong_oid", 2, 0),
        ("page", 2, 0),
        ("low_budget", 2, 0),
        ("shared", 2, 0),
        ("changed", 2, 0),  # Changed head and the singleton after the 20-head batch.
        ("policy", 0, 22),
    ],
)
async def test_expired_negatives_require_fresh_suite_evidence(
    tmp_path: Path, private_key: str, case: str, rest: int, queued: int
) -> None:
    # Verifies XCO-001, XCO-014 and XCO-019. Old evidence selects probes only.
    batches = []

    class Provider(DiscoveryProvider):
        def respond(self, request: httpx.Request) -> httpx.Response:
            if request.url.path != "/graphql":
                return super().respond(request)
            body = json.loads(request.content)
            variables = body["variables"]
            assert variables["app"] == 7
            assert "checkRuns(first: 1, filterBy: {checkType: ALL})" in body["query"]
            repo: dict[str, Any] = {
                "databaseId": 102 if case == "identity" else 101,
                "nameWithOwner": "example/project",
            }
            heads = {k: v for k, v in variables.items() if k.startswith("h")}
            batches.append(len(heads))
            for k, oid in heads.items():
                assert f"{k}: object(oid: ${k})" in body["query"]
                repo[k] = {
                    "oid": "f" * 40 if case == "wrong_oid" and k == "h0" else oid,
                    "checkSuites": {
                        "totalCount": int(oid in self.managed),
                        "nodes": [],
                        "pageInfo": {"hasNextPage": case == "page" and k == "h0"},
                    },
                }
                if case in {"empty_suite", "incomplete_runs", "has_runs"}:
                    runs = [{"id": "run"}] if case == "has_runs" else []
                    suite = {
                        "id": "suite",
                        "checkRuns": {
                            "totalCount": len(runs),
                            "nodes": runs,
                            "pageInfo": {"hasNextPage": case == "incomplete_runs"},
                        },
                    }
                    repo[k]["checkSuites"].update(totalCount=1, nodes=[suite])
            result: dict[str, Any] = {
                "data": {
                    "repository": repo,
                    "rateLimit": {"limit": 100, "remaining": 20 if case == "low_budget" else 95},
                }
            }
            if case == "partial":
                result["errors"] = [{"message": "incomplete query"}]
            return httpx.Response(200, json=result)

    provider = Provider(count=22)
    provider.repo_id = 101
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "leader")
    now = 0.0
    reconciler._work_clock = lambda: now
    try:
        assert (await scan(reconciler)).complete
        assert not batches
        provider.requests.clear()
        if case == "managed":
            provider.managed.add(f"{3:040x}")
        if case == "shared":
            provider.first_head = f"{2:040x}"
        if case == "changed":
            provider.first_head = "e" * 40
        if case == "policy":
            provider.policy_status = 200
        now = 1800
        next_poll(reconciler)
        result = await scan(reconciler)
        assert result.complete and result.queued == queued
        assert sum(v for k, v in provider.requests.items() if k.endswith("/check-runs")) == rest
        assert sum(v for k, v in provider.requests.items() if "/contents/" in k) == 1
        if case == "policy":
            assert not batches
        elif case in {"shared", "changed", "low_budget"}:
            assert batches == [20]
        else:
            assert batches == [20, 2]
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
async def test_large_unenrolled_installation_revalidates_without_refilling_queue(
    tmp_path: Path, private_key: str
) -> None:
    provider = DiscoveryProvider(count=2500)
    store = store_at(tmp_path)
    clients: list[GitHubClient] = []
    try:
        for owner in ("replica-one", "replica-two"):
            reconciler, github = reconciler_for(provider, store, private_key, owner)
            clients.append(github)
            for cycle in range(2):
                if cycle:
                    next_poll(reconciler)
                before = provider.remaining
                result = await scan(reconciler)
                assert result.complete and result.queued == 0
                assert store.pending_count() == 0
                # Each cold replica fetches pages and check absence once.
                # A warm scan still contacts GitHub for every head/page, but
                # only its one absent-policy read consumes primary quota.
                assert before - provider.remaining == (2528 if cycle == 0 else 1)
            assert store.release_service_lease("open-pr-reconciler", owner)
        assert (
            provider.requests["/repos/example/project/contents/.github/extra-codeowners.toml"] == 4
        )
        assert sum(v for k, v in provider.requests.items() if k.endswith("/check-runs")) == 10000
        with store.session() as session:
            budget = session.get(InstallationApiBudget, 17)
            assert budget is not None and budget.remaining == provider.remaining
    finally:
        for github in clients:
            await github.close()
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("gap_seconds", [3601, 7199, 7200])
async def test_discovery_validators_survive_a_quota_window_but_still_expire(
    tmp_path: Path, private_key: str, gap_seconds: int
) -> None:
    # Verifies XCO-014: even a retained representation needs a fresh API request.
    provider = DiscoveryProvider(count=25)
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    clock = 0.0
    github._discovery_cache._clock = lambda: clock
    github._compact_discovery_cache._clock = lambda: clock
    try:
        assert (await scan(reconciler)).complete
        before = provider.remaining
        checks_before = sum(v for k, v in provider.requests.items() if k.endswith("/check-runs"))
        clock = float(gap_seconds)
        next_poll(reconciler)
        result = await scan(reconciler)
        assert result.complete and result.queued == 0
        # A slow scan plus a quota pause can revisit after one idle hour.
        # Only the uncached absent-policy read is charged while validators live.
        assert before - provider.remaining == (1 if gap_seconds < 7200 else 29)
        checks_after = sum(v for k, v in provider.requests.items() if k.endswith("/check-runs"))
        assert checks_after - checks_before == 25
        assert provider.requests["/repos/example/project/pulls"] == 2
        assert store.pending_count() == 0
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["policy", "unreadable_policy", "managed_check"])
async def test_retained_validators_do_not_hide_new_policy_or_managed_checks(
    tmp_path: Path, private_key: str, change: str
) -> None:
    # Verifies XCO-001 and XCO-014: old absence never substitutes for revalidation.
    provider = DiscoveryProvider(count=3)
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    clock = 0.0
    github._discovery_cache._clock = lambda: clock
    github._compact_discovery_cache._clock = lambda: clock
    try:
        assert (await scan(reconciler)).queued == 0
        clock = 3601.0
        if change == "managed_check":
            provider.managed.add(f"{1:040x}")
        else:
            provider.base = "c" * 40
            provider.policy_status = 200 if change == "policy" else 403
        next_poll(reconciler)
        result = await scan(reconciler)
        assert result.complete and result.queued == (1 if change == "managed_check" else 3)
        assert store.claim_shared_head_invalidation("head-worker", 60) is not None
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("max_requests", [1, 8])
async def test_cold_replicas_resume_inside_repository_across_quota_windows(
    tmp_path: Path, private_key: str, monkeypatch: pytest.MonkeyPatch, max_requests: int
) -> None:
    now = datetime.now(UTC)
    monkeypatch.setattr("extra_codeowners.api_budget.utcnow", lambda: now)
    monkeypatch.setattr("extra_codeowners.database.utcnow", lambda: now)
    provider = DiscoveryProvider(count=140)
    provider.limit = 60
    provider.empty_tail_repository = True
    provider.reverse_pulls = True
    store = store_at(tmp_path)
    previous_number = 0
    try:
        for cycle in range(8):
            owner = f"cold-replica-{cycle}"
            provider.remaining = provider.limit
            provider.reset = int((now + timedelta(hours=1)).timestamp())
            reconciler, github = reconciler_for(
                provider, store, private_key, owner, max_in_flight_requests=max_requests
            )
            try:
                result = await scan(reconciler)
            finally:
                await github.close()
            assert store.release_service_lease("open-pr-reconciler", owner)
            assert result.queued == 0 and store.pending_count() == 0
            budget = RecoveryApiBudget(store)
            if result.complete:
                assert cycle > 0
                assert budget.repository_cursor(17) == "example/zempty"
                assert budget.pull_cursor(17) == ("", 0)
                break
            assert result.deferred
            repository, number = budget.pull_cursor(17)
            assert repository == "example/project"
            assert number > previous_number
            previous_number = number
            now += timedelta(hours=1, seconds=1)
        else:
            pytest.fail("cold scans repeated a prefix instead of finishing the repository")
        checks = {
            path: count for path, count in provider.requests.items() if path.endswith("/check-runs")
        }
        assert len(checks) == 140
        assert set(checks.values()) == {1}
        # Serial discovery reads the tail only after the partial repository
        # finishes. Parallel discovery spends one speculative tail read per
        # cold attempt, but never commits it past the earlier deferral. The
        # per-head assertions above still forbid replay of all 140 PRs.
        assert provider.requests["/repos/example/zempty/pulls"] == (
            1 if max_requests == 1 else cycle + 1
        )
    finally:
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["removed", "archived", "suspended"])
async def test_ineligible_partial_repository_clears_progress_before_access_returns(
    tmp_path: Path, private_key: str, change: str
) -> None:
    provider = DiscoveryProvider()
    store = store_at(tmp_path)
    owner = "worker"
    assert store.acquire_service_lease("open-pr-reconciler", owner, 600)
    budget = RecoveryApiBudget(store)
    budget.advance_pull(17, "example/project", 3, owner)
    provider.repository_visible = change != "removed"
    provider.repository_archived = change == "archived"
    provider.installation_suspended = change == "suspended"
    reconciler, github = reconciler_for(provider, store, private_key, owner)
    try:
        assert (await scan(reconciler)).complete
        assert budget.pull_cursor(17) == ("", 0)
    finally:
        await github.close()
    provider.repository_visible = True
    provider.repository_archived = False
    provider.installation_suspended = False
    # A fresh client prevents this fixture's deliberately fixed ETag from
    # masking the membership change. Production GitHub changes that validator.
    reconciler, github = reconciler_for(provider, store, private_key, owner)
    try:
        assert (await scan(reconciler)).complete
        assert sum(v for k, v in provider.requests.items() if k.endswith("/check-runs")) == 3
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 403, 503])
async def test_policy_appearing_or_unreadable_is_not_skipped(
    tmp_path: Path, private_key: str, status: int
) -> None:
    provider = DiscoveryProvider()
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    try:
        assert (await scan(reconciler)).queued == 0
        provider.reported_base = provider.base
        provider.base = "c" * 40
        provider.policy_status = status
        # Even malformed or disabled policy needs ordinary evaluation.
        provider.policy_body = "enabled = false"
        next_poll(reconciler)
        result = await scan(reconciler)
        assert result.complete and result.queued == 3
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
async def test_removed_policy_cannot_hide_existing_managed_check(
    tmp_path: Path, private_key: str
) -> None:
    provider = DiscoveryProvider()
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    try:
        assert (await scan(reconciler)).queued == 0
        provider.managed.add(f"{1:040x}")
        next_poll(reconciler)
        result = await scan(reconciler)
        assert result.complete and result.queued == 1
        invalidation = store.claim_shared_head_invalidation("head-worker", 60)
        assert invalidation is not None and invalidation.head_sha == f"{1:040x}"
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
async def test_skip_does_not_remove_a_direct_event_accepted_during_discovery(
    tmp_path: Path, private_key: str
) -> None:
    provider = DiscoveryProvider(count=1)
    store = store_at(tmp_path)
    provider.store = store
    provider.inject_direct_event = True
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    try:
        assert (await scan(reconciler)).queued == 0
        # One evaluation and its separate exact-head invalidation remain.
        assert store.pending_count() == 2
        invalidation = store.claim_shared_head_invalidation("head-worker", 60)
        assert invalidation is not None and invalidation.work_class == "interactive"
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
async def test_policy_is_read_per_current_target_branch_not_default_branch(
    tmp_path: Path, private_key: str
) -> None:
    provider = DiscoveryProvider(count=4)
    provider.bases = {3: "c" * 40, 4: "c" * 40}
    provider.policies["c" * 40] = (200, "invalid TOML still needs evaluation")
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    try:
        result = await scan(reconciler)
        assert result.complete and result.queued == 2
        assert (
            provider.requests["/repos/example/project/contents/.github/extra-codeowners.toml"] == 2
        )
        assert sum(v for k, v in provider.requests.items() if k.endswith("/check-runs")) == 2
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
async def test_stop_during_policy_read_does_not_queue_or_report_complete(
    tmp_path: Path, private_key: str
) -> None:
    provider = DiscoveryProvider()
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "worker")
    stop = asyncio.Event()
    original = provider.respond

    def respond(request: httpx.Request) -> httpx.Response:
        if "/contents/" in request.url.path:
            stop.set()
        return original(request)

    await github.close()
    github = GitHubClient(7, private_key, transport=httpx.MockTransport(respond))
    reconciler.github = github
    try:
        result = await scan(reconciler, stop)
        assert result.stopped and not result.complete and result.queued == 0
        assert not any(k.endswith("/check-runs") for k in provider.requests)
    finally:
        await github.close()
        store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [{}, [], {"total_count": False, "check_runs": []}, {"total_count": 0, "check_runs": None}],
)
async def test_check_absence_requires_a_valid_response(private_key: str, payload: Any) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                201,
                json={
                    "token": "test-token",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        return httpx.Response(200, json=payload)

    github = GitHubClient(7, private_key, transport=httpx.MockTransport(respond))
    try:
        with pytest.raises(GitHubError):
            await github.has_reconciliation_check(17, "example/project", "a" * 40, "approval")
    finally:
        await github.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["server", "disconnect"])
async def test_one_transient_check_listing_does_not_abort_the_scan(
    tmp_path: Path, private_key: str, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    # Verifies XCO-014: successful recovery still requires current GitHub evidence.
    provider = DiscoveryProvider(count=3)
    original = provider.respond
    failures = 0

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal failures
        if request.url.path.endswith("/check-runs") and failures == 0:
            failures += 1
            if failure == "disconnect":
                raise httpx.RemoteProtocolError("fictional transport detail", request=request)
            return httpx.Response(500, json={"message": "temporary failure"})
        return original(request)

    monkeypatch.setattr(provider, "respond", respond)
    store = store_at(tmp_path)
    reconciler, github = reconciler_for(provider, store, private_key, "replica-one")
    try:
        result = await scan(reconciler)
        assert failures == 1
        assert result.complete and result.queued == 0
        assert (
            sum(count for path, count in provider.requests.items() if path.endswith("/check-runs"))
            == 3
        )
    finally:
        await github.close()
        store.close()
