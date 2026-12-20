from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Generator, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from functools import partial
from time import monotonic
from typing import Any, cast

import pytest
from alembic.config import Config
from sqlalchemy import Connection, create_engine, delete, inspect, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

import extra_codeowners.migrations as migrations
from extra_codeowners.database import (
    BASE_RECHECK_REASON,
    DATABASE_MIGRATION_HEAD,
    AuthorityJob,
    AuthorityRequest,
    Base,
    ClaimedJob,
    EvaluationJob,
    JobRequest,
    QueueStore,
    ReconciliationState,
    SharedHeadEpoch,
    utcnow,
)
from extra_codeowners.merge_group_work import ClaimedMergeGroup, MergeGroupQueue
from extra_codeowners.merge_queue import MergeCandidateIdentity, MergeGroupTrigger

BASELINE_REVISION = migrations.BASELINE_REVISION
MIGRATION_LOCK_KEY = migrations.MIGRATION_LOCK_KEY
current_revision = migrations.current_revision
upgrade_database = migrations.upgrade_database

pytestmark = pytest.mark.integration


async def test_commit_hints_wake_peer_without_bypassing_fences(postgres_store: QueueStore) -> None:
    # Verifies XCO-009, XCO-010 and XCO-013.
    peer = QueueStore(postgres_url())
    try:
        async with postgres_store.wakeups.active(listen=False), peer.wakeups.active(listen=True):
            await asyncio.wait_for(peer.wakeups.listening.wait(), 5)
            changed = peer.wakeups.snapshot("invalidation")
            postgres_store.accept_delivery("delivery", "pull_request", request())
            await asyncio.wait_for(changed.wait(), 2)
            assert peer.claim("early", 60, require_shared_head_ready=True) is None
            head = peer.claim_shared_head_invalidation("head", 60, "interactive")
            assert head is not None
            ready = peer.wakeups.snapshot("evaluation")
            assert postgres_store.complete_shared_head_invalidation(head)
            await asyncio.wait_for(ready.wait(), 2)
            assert peer.claim("ready", 60, require_shared_head_ready=True) is not None
            assert postgres_store.claim("late", 60) is None
    finally:
        peer.close()


def test_branch_fence_across_batches(postgres_store: QueueStore) -> None:
    # Verifies XCO-009.
    store = postgres_store
    store.enqueue_authority(AuthorityRequest(17, "example/project", "x", "push.repository_base"))
    first = store.claim_authority("one", 60)
    assert first is not None
    store.enqueue_authority(AuthorityRequest(17, "example/project", "next", "push.repository_base"))
    for number, base in enumerate(("x", "next", None, "main"), 1):
        store.enqueue(JobRequest(17, "example/project", number, "review", base_ref_hint=base))
    job = store.claim("second", 60)
    assert job is not None and job.pull_number == 4
    assert not store.has_blocking_authority(job, "main")
    assert store.has_blocking_authority(job, "x")
    assert store.has_blocking_authority(job, "next")
    assert store.claim("third", 60) is None
    assert store.complete_authority(first, "one")
    released = store.claim("third", 60)
    assert released is not None and released.pull_number == 1
    assert store.claim("fourth", 60) is None


@pytest.mark.parametrize("recheck", [False, True])
def test_postgres_merge_group_claim_is_exclusive_and_revoked_across_replicas(
    postgres_store: QueueStore, monkeypatch: pytest.MonkeyPatch, recheck: bool
) -> None:
    # Verifies XCO-001 and XCO-013 across two independent production-style pools.
    trigger = MergeGroupTrigger(
        "checks_requested",
        23,
        9876543210,
        "example/queue-lab",
        "refs/heads/main",
        "a" * 40,
        "refs/heads/gh-readonly-queue/main/pr-7-fictional",
        "b" * 40,
    )
    destroyed = MergeGroupTrigger(
        "destroyed",
        trigger.installation_id,
        trigger.repository_id,
        trigger.repository,
        trigger.base_ref,
        trigger.base_sha,
        trigger.head_ref,
        trigger.head_sha,
    )
    peer = QueueStore(postgres_url())
    try:
        assert postgres_store.accept_delivery("queued", "merge_group", trigger)
        assert peer.pending_work_class_snapshot()[("candidate", "event")][0] == 1
        first, second = MergeGroupQueue(postgres_store), MergeGroupQueue(peer)
        if recheck:
            publication = first.claim("original-publication", 60)
            assert publication is not None
            assert first.bind(
                publication,
                MergeCandidateIdentity(
                    trigger,
                    "R_fictional",
                    "MQ_fictional",
                    "MQE_fictional",
                    "PR_fictional",
                    7,
                    "c" * 40,
                ),
            )
            assert first.complete(publication, check_id=88, recheck_seconds=5)
            assert not peer.pending_work_class_snapshot()
            due = utcnow() + timedelta(seconds=6)
            monkeypatch.setattr("extra_codeowners.merge_group_work.utcnow", lambda: due)
            monkeypatch.setattr("extra_codeowners.database.utcnow", lambda: due)
            assert peer.pending_work_class_snapshot()[("candidate", "recheck")][0] == 1
        start = threading.Barrier(2)

        def claim(queue: MergeGroupQueue, owner: str) -> ClaimedMergeGroup | None:
            start.wait(timeout=5)
            return queue.claim(owner, 60, recheck=recheck)

        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(claim, first, "replica-a")
            b = pool.submit(claim, second, "replica-b")
            claimed = [result for result in (a.result(), b.result()) if result is not None]
        assert len(claimed) == 1
        running = claimed[0]
        assert second.is_current(running)
        assert (running.published is not None) == recheck
        if recheck:
            assert second.complete(running, check_id=88, recheck_seconds=5)
            next_due = due + timedelta(seconds=6)
            monkeypatch.setattr("extra_codeowners.merge_group_work.utcnow", lambda: next_due)
            next_claim = first.claim(running.lease_owner, 60, recheck=True)
            assert next_claim is not None and next_claim.attempts == running.attempts == 1
            assert next_claim.generation == running.generation + 1
            assert not second.is_current(running)
            running = next_claim
        assert peer.accept_delivery("cancelled", "merge_group", destroyed)
        assert not first.complete(running)
        assert first.claim("obsolete-recheck", 60, recheck=True) is None
        revocation = second.claim("revocation", 60)
        assert revocation is not None and revocation.trigger == destroyed
        assert revocation.generation == running.generation + 1
        assert peer.pending_work_class_snapshot()[("candidate", "withdrawal")][0] == 1
        assert first.complete(revocation, retire=True)
        assert not peer.pending_work_class_snapshot()
    finally:
        peer.close()


# Verifies XCO-009, XCO-010, XCO-018.
@pytest.mark.parametrize(
    ("conclusion", "proof"),
    [("success", {"fingerprint": "f" * 64}), ("failure", {"failure_published": True})],
)
def test_postgres_base_refresh_and_dismissal_keep_stronger_work_across_replicas(
    postgres_store: QueueStore, conclusion: str, proof: dict[str, Any]
) -> None:
    store = postgres_store
    peer = QueueStore(postgres_url())
    head = "a" * 40
    base = JobRequest(
        17,
        "example/project",
        41,
        "push.repository_base",
        head,
        work_class="recovery",
        base_ref_hint="main",
    )
    try:
        store.enqueue(JobRequest(17, "example/project", 41, "pull_request.opened", head))
        invalidation = store.claim_shared_head_invalidation("initial-head", 60)
        assert invalidation is not None and store.complete_shared_head_invalidation(invalidation)
        initial = store.claim("initial-worker", 60, require_shared_head_ready=True)
        assert initial is not None and store.complete(initial, "initial-worker")
        store.record_audit(
            "example/project", 41, head, conclusion, {"base_evidence_fingerprint": "f" * 64}
        )
        assert peer.enqueue_base_recheck(base, 900, **proof)
        old = store.claim("old-worker", 60, "recovery", require_shared_head_ready=True)
        assert old is not None and old.reason == BASE_RECHECK_REASON
        start = threading.Barrier(2)

        def refresh() -> None:
            start.wait(timeout=5)
            store.enqueue_base_recheck(base, 900, **proof)

        def dismiss() -> None:
            start.wait(timeout=5)
            peer.accept_delivery(
                "review-dismissed",
                "pull_request_review",
                JobRequest(
                    17,
                    "example/project",
                    41,
                    "pull_request_review.dismissed",
                    head,
                    base_ref_hint="main",
                ),
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(refresh), executor.submit(dismiss)]
            for future in futures:
                future.result(timeout=10)
        assert not peer.is_current_claim(old)
        with store.session() as session:
            row = session.scalar(select(EvaluationJob))
            assert row is not None and row.reason == "pull_request_review.dismissed"
            assert row.work_class == "interactive" and row.last_delivery_id == "review-dismissed"
        invalidation = peer.claim_shared_head_invalidation("new-head", 60, "interactive")
        assert invalidation is not None and peer.complete_shared_head_invalidation(invalidation)
        latest = peer.claim("new-worker", 60, "interactive", require_shared_head_ready=True)
        assert latest is not None and not latest.keeps_published_check
        assert store.shared_head_generation_is_publishable(latest, head)
    finally:
        peer.close()


# Verifies XCO-010, XCO-017, XCO-018.
def test_postgres_base_refresh_keeps_a_published_failure_across_replicas(
    postgres_store: QueueStore,
) -> None:
    store = postgres_store
    peer = QueueStore(postgres_url())
    head = "a" * 40
    base = JobRequest(
        17,
        "example/project",
        41,
        "push.repository_base",
        head,
        work_class="recovery",
        base_ref_hint="main",
    )
    try:
        store.enqueue(JobRequest(17, "example/project", 41, "pull_request.opened", head))
        invalidation = store.claim_shared_head_invalidation("initial-head", 60)
        assert invalidation is not None and store.complete_shared_head_invalidation(invalidation)
        initial = store.claim("initial-worker", 60, require_shared_head_ready=True)
        assert initial is not None and store.complete(initial, "initial-worker")
        store.record_audit("example/project", 41, head, "failure", {})
        generation = store.shared_head_generation(17, "example/project", head)

        assert peer.base_recheck_failure_recorded(base)
        assert peer.enqueue_base_recheck(base, 900, failure_published=True)
        recheck = store.claim("recheck-worker", 60, "recovery", require_shared_head_ready=True)
        assert recheck is not None and recheck.reason == BASE_RECHECK_REASON
        assert recheck.keeps_published_check
        assert recheck.shared_head_generation == generation
        assert peer.claim_shared_head_invalidation("head-worker", 60) is None

        # A second push supersedes the in-flight evidence without a reset.
        assert store.enqueue_base_recheck(base, 900, failure_published=True)
        assert not peer.is_current_claim(recheck)
        assert store.shared_head_generation(17, "example/project", head) == generation
        latest = peer.claim("latest-worker", 60, "recovery", require_shared_head_ready=True)
        assert latest is not None and latest.keeps_published_check
        assert store.complete(latest, "latest-worker")

        # Once another replica records a success, a failure read is no proof.
        peer.record_audit(
            "example/project", 41, head, "success", {"base_evidence_fingerprint": "f" * 64}
        )
        assert not store.base_recheck_failure_recorded(base)
        assert not store.enqueue_base_recheck(base, 900, failure_published=True)
        revocation = peer.claim_shared_head_invalidation("head-worker", 60)
        assert revocation is not None and revocation.head_sha == head
        assert store.shared_head_generation(17, "example/project", head) == generation + 1
    finally:
        peer.close()


def postgres_url() -> str:
    value = os.environ.get("TEST_POSTGRES_URL")
    if value is None:
        pytest.skip("TEST_POSTGRES_URL is not configured")
    database = make_url(value).database
    if database is None or not database.endswith("_test"):
        pytest.fail("TEST_POSTGRES_URL must target a database whose name ends in '_test'")
    return value


@pytest.mark.parametrize("in_flight", [False, True])
def test_postgres_recovery_preserves_invalidation_for_pending_direct_evaluation(
    postgres_store: QueueStore, in_flight: bool
) -> None:
    store = postgres_store
    store.enqueue(JobRequest(17, "example/project", 41, "pull_request.opened", "a" * 40))
    invalidation = store.claim_shared_head_invalidation("head-worker", 60, "interactive")
    assert invalidation is not None and store.complete_shared_head_invalidation(invalidation)
    if in_flight:
        assert store.claim("foreground", 60, "interactive", require_shared_head_ready=True)
    store.enqueue(
        JobRequest(17, "example/project", 41, "member.removed", "a" * 40, work_class="recovery")
    )
    assert store.claim_shared_head_invalidation("background", 60, "recovery") is None
    current = store.claim_shared_head_invalidation("foreground", 60, "interactive")
    assert current is not None and current.generation > invalidation.generation


def test_postgres_first_recovery_epoch_preserves_unknown_direct_head(
    postgres_store: QueueStore,
) -> None:
    store = postgres_store
    store.enqueue(JobRequest(17, "example/project", 41, "pull_request.opened"))
    store.enqueue(
        JobRequest(17, "example/project", 41, "member.removed", "a" * 40, work_class="recovery")
    )
    invalidation = store.claim_shared_head_invalidation("foreground", 60, "interactive")
    assert invalidation is not None and invalidation.head_sha == "a" * 40


def test_postgres_prioritizes_direct_authority_without_double_claim(
    postgres_store: QueueStore,
) -> None:
    store = postgres_store
    store.enqueue_authority(AuthorityRequest(17, "example/older", None, "installation.created"))
    store.enqueue_authority(AuthorityRequest(17, "example/active", "main", "push.repository_base"))
    store.accept_delivery(
        "direct-event",
        "pull_request",
        JobRequest(
            17,
            "example/active",
            1,
            "pull_request.opened",
            head_sha_hint="a" * 40,
            base_ref_hint="main",
        ),
    )
    first = store.claim_authority("replica-one", 60)
    assert first is not None and first.repository_full_name == "example/active"
    second = store.claim_authority("replica-two", 60)
    assert second is not None and second.repository_full_name == "example/older"
    assert second.id != first.id
    assert store.claim_authority("replica-three", 60) is None
    assert store.claim("evaluation", 60) is None
    assert store.complete_authority(first, "replica-one")
    assert store.claim("evaluation", 60) is not None


@pytest.mark.parametrize("winner", ["enqueue", "complete"])
def test_postgres_authority_completion_and_narrow_enqueue_interleave_without_gap(
    postgres_store: QueueStore, winner: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = postgres_store
    peer = QueueStore(postgres_url())
    release_winner = threading.Event()
    try:
        store.enqueue_authority(AuthorityRequest(17, "example/project", None, "member.removed"))
        broad = store.claim_authority("broad-worker", 60)
        assert broad is not None
        assert store.advance_authority_cursor(
            broad,
            17,
            {"17": "e" * 64},
            listing_next_page=2,
            listing_last_number=100,
        )
        winner_store = store if winner == "complete" else peer
        loser_store = peer if winner == "complete" else store
        transaction_held = threading.Event()
        loser_pid_ready = threading.Event()
        loser_pid: list[int] = []

        original_winner_session = winner_store.session

        @contextmanager
        def held_winner_session() -> Iterator[Session]:
            with original_winner_session() as session:
                yield session
                transaction_held.set()
                if not release_winner.wait(timeout=5):
                    raise TimeoutError("test did not release PostgreSQL winner transaction")

        monkeypatch.setattr(winner_store, "session", held_winner_session)
        original_loser_session = loser_store.session

        @contextmanager
        def tracked_loser_session() -> Iterator[Session]:
            with original_loser_session() as session:
                pid = session.scalar(text("SELECT pg_backend_pid()"))
                assert isinstance(pid, int)
                loser_pid.append(pid)
                loser_pid_ready.set()
                yield session

        monkeypatch.setattr(loser_store, "session", tracked_loser_session)

        def enqueue_narrow() -> None:
            store_to_enqueue = winner_store if winner == "enqueue" else loser_store
            store_to_enqueue.enqueue_authority(
                AuthorityRequest(17, "example/project", "main", "push.repository_base")
            )

        def complete_broad() -> None:
            completing_store = winner_store if winner == "complete" else loser_store
            assert completing_store.complete_authority(broad, "broad-worker")

        winner_action = complete_broad if winner == "complete" else enqueue_narrow
        loser_action = enqueue_narrow if winner == "complete" else complete_broad
        with ThreadPoolExecutor(max_workers=2) as executor:
            winner_future = executor.submit(winner_action)
            assert transaction_held.wait(timeout=5)
            loser_future = executor.submit(loser_action)
            assert loser_pid_ready.wait(timeout=5)
            deadline = monotonic() + 5
            blocked = False
            with store.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as observer:
                while monotonic() < deadline:
                    activity = observer.execute(
                        text(
                            """
                            SELECT wait_event_type, pg_blocking_pids(pid)
                            FROM pg_stat_activity
                            WHERE pid = :pid
                            """
                        ),
                        {"pid": loser_pid[0]},
                    ).one_or_none()
                    if (
                        activity is not None
                        and activity.wait_event_type == "Lock"
                        and activity.pg_blocking_pids
                    ):
                        blocked = True
                        break
                    threading.Event().wait(0.01)
            assert blocked, "loser transaction did not block on the held authority row"
            release_winner.set()
            winner_future.result(timeout=5)
            loser_future.result(timeout=5)

        with store.session() as session:
            rows = session.query(AuthorityJob).all()
            assert len(rows) == 1
            assert rows[0].scope_key == "example/project"
            assert rows[0].base_ref == ""
            assert rows[0].target_base_refs == {"main": "push.repository_base"}
            assert rows[0].reason == "push.repository_base"
        followup = store.claim_authority("followup", 60)
        assert followup is not None and dict(followup.target_base_refs) == {
            "main": "push.repository_base"
        }
        assert store.claim_authority("unexpected-extra", 60) is None
    finally:
        release_winner.set()
        peer.close()


@pytest.mark.parametrize("arrival", ["before_defer", "after_defer"])
@pytest.mark.parametrize("scope", ["example/project", None])
def test_postgres_direct_delivery_wakes_reserved_quota_fence_across_replicas(
    postgres_store: QueueStore, arrival: str, scope: str | None
) -> None:
    store = postgres_store
    peer = QueueStore(postgres_url())
    try:
        store.enqueue_authority(AuthorityRequest(17, scope, None, "push.organization_policy"))
        claimed = store.claim_authority("replica-one", 60)
        assert claimed is not None

        def deliver() -> None:
            peer.accept_delivery(
                "direct-event",
                "pull_request_review",
                request(),
            )

        if arrival == "before_defer":
            deliver()
        assert store.defer_authority(
            claimed, "replica-one", "reserve pause", 600, preserve_direct_wakeup=True
        )
        if arrival == "after_defer":
            assert peer.claim_authority("replica-two", 60) is None
            deliver()
        resumed = peer.claim_authority("replica-two", 60)
        assert resumed is not None and resumed.generation == claimed.generation
        assert peer.authority_has_direct_waiter(resumed)
        assert store.claim_authority("replica-three", 60) is None
        assert store.claim("evaluation", 60) is None
        assert not store.provider_is_backpressured(17)
        assert peer.complete_authority(resumed, "replica-two")
        assert store.claim("evaluation", 60) is not None
    finally:
        peer.close()


def test_postgres_direct_delivery_cannot_bypass_provider_backpressure(
    postgres_store: QueueStore,
) -> None:
    store = postgres_store
    store.enqueue_authority(
        AuthorityRequest(17, "example/project", None, "push.organization_policy")
    )
    claimed = store.claim_authority("worker", 60)
    assert claimed is not None
    assert store.defer_authority(claimed, "worker", "provider rate limit", 600)
    store.record_provider_backpressure(17, "provider rate limit", 600)
    store.accept_delivery("direct", "pull_request_review", request())
    assert store.claim_authority("another-replica", 60) is None


@pytest.fixture
def postgres_store() -> Generator[QueueStore]:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade_database(url)
    store.initialize()
    try:
        yield store
    finally:
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        store.close()


def request(pull_number: int = 42) -> JobRequest:
    return JobRequest(
        installation_id=17,
        repository_full_name="example/project",
        pull_number=pull_number,
        reason="integration-test",
        head_sha_hint="a" * 40,
        base_ref_hint="main",
    )


@pytest.mark.parametrize("old_writer_updates_existing", [False, True])
def test_old_worker_completions_do_not_suppress_recovery(
    postgres_store: QueueStore, old_writer_updates_existing: bool
) -> None:
    recovery = JobRequest(
        17,
        "example/project",
        42,
        "periodic_reconciliation",
        "a" * 40,
        observed_at=utcnow(),
    )
    if old_writer_updates_existing:
        postgres_store.enqueue(recovery)
        claimed = postgres_store.claim("new-worker", 60, "recovery")
        assert claimed is not None
        assert postgres_store.complete(claimed, "new-worker")
        assert not postgres_store.enqueue_reconciliation_if_due(recovery, 604800)

    with postgres_store.engine.begin() as connection:
        if old_writer_updates_existing:
            connection.execute(
                text("UPDATE reconciliation_states SET completed_at = :now"),
                {"now": utcnow() + timedelta(seconds=1)},
            )
        else:
            connection.execute(
                text("""
                    INSERT INTO reconciliation_states
                    (installation_id, repository_full_name, pull_number,
                     head_sha, completed_at, observed_at)
                    VALUES (17, 'example/project', 42, :head, :now, :now)
                """),
                {"head": recovery.head_sha_hint, "now": utcnow()},
            )
    assert postgres_store.enqueue_reconciliation_if_due(recovery, 604800)
    claimed = postgres_store.claim("new-worker", 60, "recovery")
    assert claimed is not None
    assert postgres_store.complete(claimed, "new-worker")
    with postgres_store.session() as session:
        state = session.get(ReconciliationState, (17, "example/project", 42))
        assert state is not None
        assert state.confirmed_completed_at == state.completed_at
    assert not postgres_store.enqueue_reconciliation_if_due(recovery, 604800)


def test_concurrent_delivery_generations_are_not_lost(postgres_store: QueueStore) -> None:
    workers = 12
    barrier = threading.Barrier(workers)

    def accept(index: int) -> bool:
        barrier.wait()
        return postgres_store.accept_delivery(
            f"delivery-{index}",
            "pull_request",
            request(),
        ).accepted

    with ThreadPoolExecutor(max_workers=workers) as executor:
        accepted = list(executor.map(accept, range(workers)))

    with postgres_store.session() as session:
        generation = session.scalar(select(EvaluationJob.generation))
        shared_generation = session.scalar(select(EvaluationJob.shared_head_generation))
        epoch = session.scalar(select(SharedHeadEpoch.generation))

    assert accepted == [True] * workers
    assert generation == workers
    assert shared_generation == workers
    assert epoch == workers
    assert postgres_store.pending_count() == 2


def test_concurrent_same_delivery_advances_shared_head_once(
    postgres_store: QueueStore,
) -> None:
    workers = 12
    barrier = threading.Barrier(workers)

    def accept(_: int) -> bool:
        barrier.wait()
        return postgres_store.accept_delivery(
            "same-delivery",
            "pull_request",
            request(),
        ).accepted

    with ThreadPoolExecutor(max_workers=workers) as executor:
        accepted = list(executor.map(accept, range(workers)))

    with postgres_store.session() as session:
        evaluation = session.scalar(select(EvaluationJob))
        epoch = session.scalar(select(SharedHeadEpoch))

    assert accepted.count(True) == 1
    assert accepted.count(False) == workers - 1
    assert evaluation is not None
    assert evaluation.generation == 1
    assert evaluation.shared_head_generation == 1
    assert epoch is not None
    assert epoch.generation == 1
    assert epoch.invalidated_generation == 0
    assert postgres_store.pending_count() == 2


def test_postgres_serializes_an_absent_shared_head_before_a_pull_row(
    postgres_store: QueueStore,
) -> None:
    pending = request(43)
    started = threading.Event()
    completed = threading.Event()

    def enqueue_direct() -> None:
        started.set()
        postgres_store.enqueue_shared_head_trigger(pending)
        completed.set()

    with ThreadPoolExecutor(max_workers=1) as executor:
        with postgres_store.session() as session:
            QueueStore._lock_shared_head_epoch_in_session(session, pending)
            future = executor.submit(enqueue_direct)
            assert started.wait(timeout=1)
            assert completed.wait(timeout=0.1) is False
        future.result(timeout=2)

    assert completed.is_set()
    assert postgres_store.shared_head_generation(17, "example/project", "a" * 40) == 1


def test_new_generation_fences_prior_postgres_invalidation_lease(
    postgres_store: QueueStore,
) -> None:
    first_acceptance = postgres_store.accept_delivery(
        "first-generation",
        "pull_request",
        request(),
    )
    assert first_acceptance.shared_head_generation == 1
    first = postgres_store.claim_shared_head_invalidation("old-worker", 60)
    assert first is not None

    second_acceptance = postgres_store.accept_delivery(
        "second-generation",
        "pull_request",
        request(),
    )

    assert second_acceptance.shared_head_generation == 2
    assert postgres_store.complete_shared_head_invalidation(first) is False
    second = postgres_store.claim_shared_head_invalidation("new-worker", 60)
    assert second is not None
    assert second.generation == 2
    assert postgres_store.complete_shared_head_invalidation(second) is True


def test_reclaimed_postgres_invalidation_lease_rejects_old_owner(
    postgres_store: QueueStore,
) -> None:
    assert postgres_store.accept_delivery("lease-reclaim", "pull_request", request())
    first = postgres_store.claim_shared_head_invalidation("old-worker", 60)
    assert first is not None
    with postgres_store.engine.begin() as connection:
        connection.execute(
            update(SharedHeadEpoch).values(
                lease_until=utcnow() - timedelta(seconds=1),
            )
        )

    replacement = postgres_store.claim_shared_head_invalidation("new-worker", 60)

    assert replacement is not None
    assert replacement.generation == first.generation
    assert postgres_store.complete_shared_head_invalidation(first) is False
    assert postgres_store.complete_shared_head_invalidation(replacement) is True


def test_postgres_shared_head_fanout_preserves_concurrent_new_head(
    postgres_store: QueueStore,
) -> None:
    accepted = postgres_store.accept_delivery(
        "fanout-source",
        "pull_request",
        request(pull_number=41),
    )
    assert accepted.shared_head_generation == 1
    old_head = "a" * 40

    for round_number in range(12):
        pull_number = 100 + round_number
        new_head = f"{round_number + 2:040x}"
        barrier = threading.Barrier(2)

        def fan_out(
            sync: threading.Barrier = barrier,
            number: int = pull_number,
        ) -> bool:
            sync.wait()
            return postgres_store.enqueue_for_shared_head_generation(
                JobRequest(
                    17,
                    "example/project",
                    number,
                    "shared_head_invalidation",
                    old_head,
                ),
                1,
            )

        def accept_new_head(
            sync: threading.Barrier = barrier,
            delivery_number: int = round_number,
            number: int = pull_number,
            head: str = new_head,
        ) -> bool:
            sync.wait()
            return postgres_store.accept_delivery(
                f"new-head-{delivery_number}",
                "pull_request",
                JobRequest(
                    17,
                    "example/project",
                    number,
                    "pull_request.synchronize",
                    head,
                ),
            ).accepted

        with ThreadPoolExecutor(max_workers=2) as executor:
            fanout_future = executor.submit(fan_out)
            delivery_future = executor.submit(accept_new_head)
            assert fanout_future.result(timeout=5) is True
            assert delivery_future.result(timeout=5) is True

        with postgres_store.session() as session:
            evaluation = session.scalar(
                select(EvaluationJob).where(EvaluationJob.pull_number == pull_number)
            )
        assert evaluation is not None
        assert evaluation.head_sha_hint == new_head
        assert evaluation.shared_head_generation == 1


def test_postgres_prune_cannot_orphan_hintless_binding(
    postgres_store: QueueStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    head_sha = "d" * 40
    assert postgres_store.accept_delivery(
        "prune-bind-seed",
        "pull_request",
        JobRequest(17, "example/project", 70, "seed", head_sha),
    )
    seed_invalidation = postgres_store.claim_shared_head_invalidation("seed-worker", 60)
    assert seed_invalidation is not None
    assert postgres_store.complete_shared_head_invalidation(seed_invalidation)
    with postgres_store.engine.begin() as connection:
        connection.execute(delete(EvaluationJob).where(EvaluationJob.pull_number == 70))
        connection.execute(
            update(SharedHeadEpoch)
            .where(SharedHeadEpoch.head_sha == head_sha)
            .values(changed_at=utcnow() - timedelta(days=90))
        )

    postgres_store.enqueue(JobRequest(17, "example/project", 71, "hintless-reconciliation"))
    claimed = postgres_store.claim("binding-worker", 60)
    assert claimed is not None
    advanced = threading.Event()
    allow_binding = threading.Event()
    original_advance = postgres_store._advance_shared_head_epoch_in_session

    def pause_after_epoch_lock(session: object, bind_request: JobRequest) -> int:
        generation = original_advance(session, bind_request)  # type: ignore[arg-type]
        advanced.set()
        assert allow_binding.wait(timeout=5)
        return generation

    monkeypatch.setattr(
        postgres_store,
        "_advance_shared_head_epoch_in_session",
        pause_after_epoch_lock,
    )
    boundary = utcnow() - timedelta(days=30)
    with ThreadPoolExecutor(max_workers=2) as executor:
        bound_future = executor.submit(postgres_store.bind_claim_to_head, claimed, head_sha)
        assert advanced.wait(timeout=5)
        prune_future = executor.submit(postgres_store.prune_shared_head_epochs, boundary)
        assert prune_future.done() is False
        allow_binding.set()
        bound = bound_future.result(timeout=5)
        pruned = prune_future.result(timeout=5)

    assert bound is not None
    assert pruned == 0
    with postgres_store.session() as session:
        epoch = session.scalar(select(SharedHeadEpoch).where(SharedHeadEpoch.head_sha == head_sha))
        evaluation = session.scalar(select(EvaluationJob).where(EvaluationJob.pull_number == 71))
    assert epoch is not None
    assert evaluation is not None
    assert epoch.generation == bound.shared_head_generation
    assert epoch.invalidated_generation < epoch.generation
    assert evaluation.shared_head_generation == epoch.generation


def test_postgres_prune_cannot_orphan_known_head_enqueue(
    postgres_store: QueueStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    head_sha = "e" * 40
    assert postgres_store.accept_delivery(
        "prune-enqueue-seed",
        "pull_request",
        JobRequest(17, "example/project", 72, "seed", head_sha),
    )
    seed_invalidation = postgres_store.claim_shared_head_invalidation("seed-worker", 60)
    assert seed_invalidation is not None
    assert postgres_store.complete_shared_head_invalidation(seed_invalidation)
    with postgres_store.engine.begin() as connection:
        connection.execute(delete(EvaluationJob).where(EvaluationJob.pull_number == 72))
        connection.execute(
            update(SharedHeadEpoch)
            .where(SharedHeadEpoch.head_sha == head_sha)
            .values(changed_at=utcnow() - timedelta(days=90))
        )

    advanced = threading.Event()
    allow_enqueue = threading.Event()
    original_advance = postgres_store._advance_shared_head_epoch_in_session

    def pause_after_epoch_lock(session: object, enqueue_request: JobRequest) -> int:
        generation = original_advance(session, enqueue_request)  # type: ignore[arg-type]
        advanced.set()
        assert allow_enqueue.wait(timeout=5)
        return generation

    monkeypatch.setattr(
        postgres_store,
        "_advance_shared_head_epoch_in_session",
        pause_after_epoch_lock,
    )
    boundary = utcnow() - timedelta(days=30)
    enqueue_request = JobRequest(
        17,
        "example/project",
        73,
        "authority-fanout",
        head_sha,
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        enqueue_future = executor.submit(postgres_store.enqueue, enqueue_request)
        assert advanced.wait(timeout=5)
        prune_future = executor.submit(postgres_store.prune_shared_head_epochs, boundary)
        deadline = monotonic() + 5
        prune_waiting = False
        while monotonic() < deadline:
            with postgres_store.engine.connect() as observer:
                prune_waiting = bool(
                    observer.scalar(
                        text(
                            """
                            SELECT count(*)
                            FROM pg_stat_activity
                            WHERE datname = current_database()
                              AND pid <> pg_backend_pid()
                              AND state = 'active'
                              AND wait_event_type = 'Lock'
                              AND lower(query) LIKE
                                  '%delete from shared_head_epochs%'
                            """
                        )
                    )
                )
            if prune_waiting:
                break
            threading.Event().wait(0.01)
        assert prune_waiting, "prune DELETE did not reach the epoch row lock"
        assert prune_future.done() is False
        allow_enqueue.set()
        enqueue_future.result(timeout=5)
        pruned = prune_future.result(timeout=5)

    assert pruned == 0
    with postgres_store.session() as session:
        epoch = session.scalar(select(SharedHeadEpoch).where(SharedHeadEpoch.head_sha == head_sha))
        evaluation = session.scalar(select(EvaluationJob).where(EvaluationJob.pull_number == 73))
    assert epoch is not None
    assert evaluation is not None
    assert epoch.generation == 2
    assert epoch.invalidated_generation == 1
    assert evaluation.shared_head_generation == epoch.generation
    assert postgres_store.pending_shared_head_invalidation_count() == 1
    claimed_view = cast(ClaimedJob, evaluation)
    assert postgres_store.shared_head_generation_is_current(claimed_view, head_sha) is True
    assert postgres_store.shared_head_generation_is_publishable(claimed_view, head_sha) is False


def test_concurrent_delivery_and_reconciliation_compose_without_phantom_epoch(
    postgres_store: QueueStore,
) -> None:
    workers = 16

    def race(
        index: int,
        *,
        barrier: threading.Barrier,
        delivery_id: str,
        reconciliation: JobRequest,
    ) -> tuple[str, bool]:
        barrier.wait()
        if index % 2 == 0:
            return (
                "delivery",
                postgres_store.accept_delivery(
                    delivery_id,
                    "pull_request",
                    reconciliation,
                ).accepted,
            )
        return (
            "reconciliation",
            postgres_store.enqueue_if_absent(reconciliation),
        )

    for round_number in range(10):
        barrier = threading.Barrier(workers)
        head_sha = f"{round_number + 1:040x}"
        reconciliation = JobRequest(
            installation_id=17,
            repository_full_name="example/project",
            pull_number=100 + round_number,
            reason="integration-test",
            head_sha_hint=head_sha,
        )
        race_round = partial(
            race,
            barrier=barrier,
            delivery_id=f"composed-delivery-{round_number}",
            reconciliation=reconciliation,
        )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            outcomes = list(executor.map(race_round, range(workers)))

        accepted = [result for kind, result in outcomes if kind == "delivery"]
        reconciled = [result for kind, result in outcomes if kind == "reconciliation"]
        with postgres_store.session() as session:
            evaluation = session.scalar(
                select(EvaluationJob).where(EvaluationJob.pull_number == 100 + round_number)
            )
            epoch = session.scalar(
                select(SharedHeadEpoch).where(SharedHeadEpoch.head_sha == head_sha)
            )

        assert accepted.count(True) == 1
        assert reconciled.count(True) <= 1
        expected_generation = 1 + reconciled.count(True)
        assert evaluation is not None
        assert evaluation.generation == expected_generation
        assert evaluation.shared_head_generation == expected_generation
        assert epoch is not None
        assert epoch.generation == expected_generation


def test_existing_job_reconciliation_rolls_back_tentative_postgres_epoch(
    postgres_store: QueueStore,
) -> None:
    reconciliation = request()
    postgres_store.enqueue(reconciliation)

    assert postgres_store.shared_head_generation(17, "example/project", "a" * 40) == 1
    assert postgres_store.enqueue_if_absent(reconciliation) is False
    assert postgres_store.shared_head_generation(17, "example/project", "a" * 40) == 1


def test_internal_head_trigger_stales_prior_postgres_shared_head_claim(
    postgres_store: QueueStore,
) -> None:
    head = "a" * 40
    assert postgres_store.accept_delivery(
        "other-pull",
        "pull_request",
        JobRequest(17, "example/project", 41, "pull_request.opened", head),
    )
    prior = postgres_store.claim("worker", 60)
    assert prior is not None

    postgres_store.enqueue_shared_head_trigger(
        JobRequest(17, "example/project", 42, "head_changed_before_evaluation", head)
    )

    assert postgres_store.shared_head_generation(17, "example/project", head) == 2
    assert postgres_store.shared_head_generation_is_current(prior, head) is False


def test_claim_and_service_lease_election_are_atomic(postgres_store: QueueStore) -> None:
    workers = 8
    for pull_number in range(1, workers + 1):
        postgres_store.enqueue(request(pull_number))

    barrier = threading.Barrier(workers)

    def claim(index: int) -> ClaimedJob | None:
        barrier.wait()
        return postgres_store.claim(f"worker-{index}", 60)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        claims = list(executor.map(claim, range(workers)))

    assert all(claimed is not None for claimed in claims)
    assert len({claimed.id for claimed in claims if claimed is not None}) == workers

    lease_barrier = threading.Barrier(workers)

    def elect(index: int) -> bool:
        lease_barrier.wait()
        return postgres_store.acquire_service_lease(
            "integration-reconciler", f"candidate-{index}", 60
        )

    with ThreadPoolExecutor(max_workers=workers) as executor:
        elected = list(executor.map(elect, range(workers)))

    assert elected.count(True) == 1
    winner = f"candidate-{elected.index(True)}"
    assert postgres_store.release_service_lease("integration-reconciler", "outsider") is False
    assert (
        postgres_store.acquire_service_lease("integration-reconciler", "replacement", 60) is False
    )
    assert postgres_store.release_service_lease("integration-reconciler", winner) is True
    assert postgres_store.acquire_service_lease("integration-reconciler", "replacement", 60) is True
    assert postgres_store.release_service_lease("integration-reconciler", winner) is False


def test_independent_postgres_stores_do_not_claim_the_same_ready_work(
    postgres_store: QueueStore,
) -> None:
    """Two pods use independent engines but coordinate through PostgreSQL."""
    peer = QueueStore(postgres_store.engine.url.render_as_string(hide_password=False))
    peer.initialize()
    try:
        for pull_number in range(1, 9):
            postgres_store.enqueue(request(pull_number))
        while True:
            invalidation = postgres_store.claim_shared_head_invalidation("seed", 60)
            if invalidation is None:
                break
            assert postgres_store.complete_shared_head_invalidation(invalidation)

        stores = (postgres_store, peer)
        barrier = threading.Barrier(2)

        def claim_from(index: int) -> ClaimedJob | None:
            barrier.wait()
            return stores[index].claim(f"pod-{index}", 60, require_shared_head_ready=True)

        with ThreadPoolExecutor(max_workers=2) as executor:
            claims = list(executor.map(claim_from, range(2)))

        assert all(claim is not None for claim in claims)
        assert len({claim.id for claim in claims if claim is not None}) == 2
    finally:
        peer.close()


def test_postgres_advisory_guard_orders_writers_and_survives_connection_loss(
    postgres_store: QueueStore,
) -> None:
    first = postgres_store.acquire_check_write_guard("example/project", 42, 2)
    assert first is not None

    with ThreadPoolExecutor(max_workers=1) as executor:
        waiting = executor.submit(
            postgres_store.acquire_check_write_guard,
            "example/project",
            42,
            2,
        )
        assert waiting.done() is False
        postgres_store.release_check_write_guard(first)
        second = waiting.result(timeout=3)

    assert second is not None
    postgres_store.release_check_write_guard(second)

    lost = postgres_store.acquire_check_write_guard("example/project", 42, 2)
    assert lost is not None and lost.connection is not None
    lost.connection.invalidate()
    lost.connection.close()

    recovered = postgres_store.acquire_check_write_guard("example/project", 42, 2)
    assert recovered is not None
    postgres_store.release_check_write_guard(recovered)


def test_postgres_authority_guards_are_shared_and_do_not_hold_idle_transactions(
    postgres_store: QueueStore,
) -> None:
    first = postgres_store.acquire_authority_guard(17, shared=True, timeout_seconds=2)
    second = postgres_store.acquire_authority_guard(17, shared=True, timeout_seconds=2)
    assert first is not None and first.connection is not None
    assert second is not None

    driver_connection = first.connection.connection.driver_connection
    assert driver_connection is not None
    backend_pid = driver_connection.info.backend_pid
    with postgres_store.engine.connect() as observer:
        state = observer.scalar(
            text("SELECT state FROM pg_stat_activity WHERE pid = :pid"),
            {"pid": backend_pid},
        )
    assert state == "idle"

    try:
        with pytest.raises(DBAPIError):
            postgres_store.acquire_authority_guard(17, shared=False, timeout_seconds=0.05)
    finally:
        postgres_store.release_check_write_guard(second)
        postgres_store.release_check_write_guard(first)

    exclusive = postgres_store.acquire_authority_guard(17, shared=False, timeout_seconds=2)
    assert exclusive is not None
    postgres_store.release_check_write_guard(exclusive)


def test_concurrent_migrations_create_one_valid_schema() -> None:
    url = postgres_url()
    cleanup = QueueStore(url)
    Base.metadata.drop_all(cleanup.engine)
    with cleanup.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    cleanup.close()
    stores = [QueueStore(url), QueueStore(url)]
    barrier = threading.Barrier(len(stores))

    def migrate(store: QueueStore) -> None:
        barrier.wait()
        upgrade_database(url, lock_timeout_seconds=5)
        store.initialize()

    try:
        with ThreadPoolExecutor(max_workers=len(stores)) as executor:
            list(executor.map(migrate, stores))
        assert all(store.database_available() for store in stores)
        assert current_revision(url) == DATABASE_MIGRATION_HEAD
    finally:
        Base.metadata.drop_all(stores[0].engine)
        with stores[0].engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        for store in stores:
            store.close()


def test_postgres_baseline_upgrade_reactivates_representative_dead_jobs() -> None:
    url = postgres_url()
    cleanup = QueueStore(url)
    Base.metadata.drop_all(cleanup.engine)
    with cleanup.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    cleanup.close()
    engine = create_engine(url)
    try:
        upgrade_database(url, revision="0001_initial_schema")
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO evaluation_jobs (
                        installation_id, repository_full_name, pull_number, reason,
                        generation, authority_generation, state, attempts,
                        requested_at, available_at, lease_owner, lease_until, last_error
                    ) VALUES (
                        17, 'example/project', 42, 'postgres-upgrade', 1, 0,
                        'dead', 9, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
                        'old-worker', CURRENT_TIMESTAMP, 'old error'
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO authority_jobs (
                        installation_id, scope_key, base_ref, reason, generation,
                        state, attempts, requested_at, available_at, lease_owner,
                        lease_until, last_error
                    ) VALUES (
                        17, 'example/project', 'main', 'postgres-upgrade', 1,
                        'dead', 8, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
                        'old-worker', CURRENT_TIMESTAMP, 'old error'
                    )
                    """
                )
            )

        upgrade_database(url)

        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    """
                    SELECT 'authority', state, attempts, lease_owner, lease_until, last_error
                    FROM authority_jobs
                    UNION ALL
                    SELECT 'evaluation', state, attempts, lease_owner, lease_until, last_error
                    FROM evaluation_jobs
                    ORDER BY 1
                    """
                )
            ).all()
        assert [tuple(row) for row in rows] == [
            ("authority", "pending", 0, None, None, None),
            ("evaluation", "pending", 0, None, None, None),
        ]
    finally:
        Base.metadata.drop_all(engine)
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        engine.dispose()


def test_postgres_0002_existing_row_is_fenced_after_0003_upgrade() -> None:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    try:
        upgrade_database(url, revision="0002_retry_dead_jobs")
        with store.engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO evaluation_jobs (
                        installation_id, repository_full_name, pull_number, reason,
                        head_sha_hint, generation, authority_generation, state, attempts,
                        requested_at, available_at
                    ) VALUES (
                        17, 'example/project', 41, 'before-shared-head-fence',
                        :head_sha, 1, 0, 'pending', 0,
                        TIMESTAMPTZ '2000-01-01 00:00:00+00',
                        TIMESTAMPTZ '2000-01-01 00:00:00+00'
                    )
                    """
                ),
                {"head_sha": "a" * 40},
            )

        upgrade_database(url)
        store.initialize()
        assert current_revision(url) == DATABASE_MIGRATION_HEAD
        with store.session() as session:
            backfilled = session.scalar(
                select(EvaluationJob).where(EvaluationJob.pull_number == 41)
            )
            backfilled_epoch = session.scalar(select(SharedHeadEpoch))
        assert backfilled is not None
        assert backfilled.shared_head_generation == 1
        assert backfilled_epoch is not None
        assert backfilled_epoch.generation == 1
        assert backfilled_epoch.invalidated_generation == 0
        assert store.accept_delivery(
            "post-upgrade-other-pull",
            "pull_request",
            request(pull_number=42),
        )
        assert store.shared_head_generation(17, "example/project", "a" * 40) == 2
        assert store.shared_head_invalidation_generation(17, "example/project", "a" * 40) == 0

        migrated = store.claim("migration-test-worker", 60)
        assert migrated is not None
        assert migrated.pull_number == 41
        assert migrated.shared_head_generation == 1
        assert store.shared_head_generation_is_current(migrated, "a" * 40) is False
    finally:
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        store.close()


def test_interrupted_postgres_migration_rolls_back_and_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = postgres_url()
    cleanup = QueueStore(url)
    Base.metadata.drop_all(cleanup.engine)
    with cleanup.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    cleanup.close()
    real_upgrade = migrations._apply_upgrade

    def interrupt(config: Config, revision: str) -> None:
        del revision
        connection = cast(Connection, config.attributes["connection"])
        connection.execute(text("CREATE TABLE interrupted_migration (id INTEGER)"))
        raise RuntimeError("simulated process interruption")

    monkeypatch.setattr(migrations, "_apply_upgrade", interrupt)
    with pytest.raises(RuntimeError, match="simulated process interruption"):
        upgrade_database(url, lock_timeout_seconds=1)

    observer = create_engine(url)
    assert inspect(observer).has_table("interrupted_migration") is False
    observer.dispose()

    monkeypatch.setattr(migrations, "_apply_upgrade", real_upgrade)
    upgrade_database(url, lock_timeout_seconds=1)
    assert current_revision(url) == DATABASE_MIGRATION_HEAD

    final = QueueStore(url)
    Base.metadata.drop_all(final.engine)
    with final.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    final.close()


def test_postgres_migration_lock_timeout_is_bounded() -> None:
    url = postgres_url()
    engine = create_engine(url)
    with engine.connect() as holder:
        assert holder.scalar(text("SELECT pg_try_advisory_lock(:key)"), {"key": MIGRATION_LOCK_KEY})
        holder.commit()
        started = monotonic()
        with pytest.raises(TimeoutError, match="database migration lock"):
            upgrade_database(url, lock_timeout_seconds=0.1)
        assert monotonic() - started < 1
        holder.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": MIGRATION_LOCK_KEY})
        holder.commit()
    engine.dispose()


def test_postgres_pre_alembic_schema_adoption_is_strict_and_usable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade_database(url, revision=BASELINE_REVISION)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE alembic_version"))

    monkeypatch.setattr(migrations, "__version__", migrations.PRE_ALEMBIC_ADOPTION_RELEASE)
    upgrade_database(url, adopt_pre_alembic_schema=True)

    store.initialize()
    assert store.database_available() is True
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    store.close()


def test_postgres_revision_0001_matches_immutable_adoption_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    try:
        upgrade_database(url, revision=BASELINE_REVISION)
        with store.engine.connect() as connection:
            sequences = tuple(
                connection.execute(
                    text(
                        "SELECT sequence_name FROM information_schema.sequences "
                        "WHERE sequence_schema = current_schema() ORDER BY sequence_name"
                    )
                ).scalars()
            )
        assert sequences == (
            "authority_epochs_installation_id_seq",
            "authority_jobs_id_seq",
            "evaluation_audits_id_seq",
            "evaluation_jobs_id_seq",
        )
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE alembic_version"))

        monkeypatch.setattr(migrations, "__version__", migrations.PRE_ALEMBIC_ADOPTION_RELEASE)
        upgrade_database(url, adopt_pre_alembic_schema=True)

        store.initialize()
        assert current_revision(url) == DATABASE_MIGRATION_HEAD
    finally:
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        store.close()


@pytest.mark.parametrize(
    ("alter_statements", "error_match"),
    [
        (
            ("ALTER TABLE evaluation_jobs ALTER COLUMN id DROP DEFAULT",),
            "owned sequence",
        ),
        (
            ("ALTER SEQUENCE evaluation_jobs_id_seq INCREMENT BY 2 CYCLE",),
            "owned sequence",
        ),
        (
            (
                "ALTER TABLE evaluation_jobs ALTER COLUMN requested_at "
                "TYPE TIMESTAMP WITHOUT TIME ZONE",
            ),
            "timezone",
        ),
        (
            (
                "DROP INDEX ix_evaluation_jobs_claim",
                "CREATE INDEX ix_evaluation_jobs_claim ON evaluation_jobs "
                "(state, lease_until, available_at)",
            ),
            "incompatible indexes",
        ),
        (
            (
                "DROP INDEX ix_shared_head_epochs_claim",
                "CREATE INDEX ix_shared_head_epochs_claim ON shared_head_epochs "
                "(available_at, lease_until) WHERE generation > 0",
            ),
            "incompatible indexes",
        ),
        (
            (
                "ALTER TABLE evaluation_jobs DROP CONSTRAINT uq_evaluation_job_pr",
                "ALTER TABLE evaluation_jobs ADD CONSTRAINT uq_evaluation_job_pr "
                "UNIQUE (installation_id, repository_full_name, head_sha_hint)",
            ),
            "incompatible unique constraints",
        ),
        (
            (
                "ALTER TABLE shared_head_epochs DROP CONSTRAINT "
                "ck_shared_head_epochs_generation_positive",
                "ALTER TABLE shared_head_epochs ADD CONSTRAINT "
                "ck_shared_head_epochs_generation_positive CHECK (generation >= 0)",
            ),
            "incompatible check constraints",
        ),
        (
            (
                "ALTER TABLE evaluation_jobs DROP CONSTRAINT uq_evaluation_job_pr",
                "ALTER TABLE evaluation_jobs ADD CONSTRAINT uq_evaluation_job_pr "
                "UNIQUE (installation_id, repository_full_name, pull_number) "
                "DEFERRABLE INITIALLY DEFERRED",
            ),
            "unsafe PostgreSQL constraint state",
        ),
        (
            (
                "ALTER TABLE schema_metadata DROP CONSTRAINT schema_metadata_pkey",
                "ALTER TABLE schema_metadata ADD CONSTRAINT schema_metadata_pkey "
                "PRIMARY KEY (singleton_id) DEFERRABLE INITIALLY DEFERRED",
            ),
            "unsafe PostgreSQL constraint state",
        ),
        (
            (
                "ALTER TABLE shared_head_epochs DROP CONSTRAINT "
                "ck_shared_head_epochs_generation_positive",
                "ALTER TABLE shared_head_epochs ADD CONSTRAINT "
                "ck_shared_head_epochs_generation_positive CHECK (generation >= 1) NOT VALID",
            ),
            "unsafe PostgreSQL constraint state",
        ),
    ],
    ids=(
        "missing-serial-default",
        "unsafe-sequence-configuration",
        "timestamp-without-timezone",
        "reordered-index",
        "wrong-partial-index",
        "wrong-unique-columns",
        "wrong-check-expression",
        "deferrable-unique",
        "deferrable-primary-key",
        "unvalidated-check",
    ),
)
def test_postgres_runtime_schema_validation_rejects_behavior_changes(
    alter_statements: tuple[str, ...],
    error_match: str,
) -> None:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    try:
        upgrade_database(url)
        with store.engine.begin() as connection:
            for statement in alter_statements:
                connection.execute(text(statement))

        with pytest.raises(RuntimeError, match=error_match):
            store.initialize()
    finally:
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        store.close()


@pytest.mark.parametrize(
    ("alter_statements", "error_match"),
    [
        (
            ("ALTER TABLE evaluation_jobs ALTER COLUMN id DROP DEFAULT",),
            "default, owned sequence",
        ),
        (
            (
                "ALTER TABLE evaluation_jobs ALTER COLUMN requested_at "
                "TYPE TIMESTAMP WITHOUT TIME ZONE",
            ),
            "timezone",
        ),
        (
            (
                "DROP INDEX ix_evaluation_jobs_claim",
                "CREATE INDEX ix_evaluation_jobs_claim ON evaluation_jobs "
                "(state, available_at, lease_until) WHERE state = 'pending'",
            ),
            "predicates",
        ),
    ],
    ids=("missing-serial-default", "timestamp-without-timezone", "partial-index"),
)
def test_postgres_pre_alembic_adoption_rejects_behavior_changes(
    alter_statements: tuple[str, ...], error_match: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = postgres_url()
    store = QueueStore(url)
    Base.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade_database(url, revision=BASELINE_REVISION)
    try:
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE alembic_version"))
            for statement in alter_statements:
                connection.execute(text(statement))

        monkeypatch.setattr(migrations, "__version__", migrations.PRE_ALEMBIC_ADOPTION_RELEASE)
        with pytest.raises(RuntimeError, match=error_match):
            upgrade_database(url, adopt_pre_alembic_schema=True)
    finally:
        Base.metadata.drop_all(store.engine)
        with store.engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        store.close()
