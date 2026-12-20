"""Installation-wide REST core budget for background recovery requests."""

from __future__ import annotations

import math
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from extra_codeowners.database import (
    InstallationApiBudget,
    ProviderBackpressure,
    QueueStore,
    ServiceLease,
    utcnow,
)

REQUEST_LANE: ContextVar[str] = ContextVar("github_request_lane", default="interactive")
_DIRECT_DISCOVERY: ContextVar[bool] = ContextVar("direct_discovery", default=False)
BudgetDeferralReason = Literal[
    "reserve",
    "interactive_reserve",
    "exhausted",
    "probe_pending",
    "provider_backpressure",
    "unspecified",
]
QuotaHeaderIssue = Literal[
    "missing_resource",
    "other_resource",
    "missing_numbers",
    "malformed_numbers",
    "invalid_balance",
    "stale_reset",
    "reset_too_far",
]


@contextmanager
def request_lane(lane: str, *, direct_discovery: bool = False) -> Iterator[None]:
    """Carry the worker lane into paginated requests and child tasks."""
    if lane not in {"interactive", "recovery", "authority"}:
        raise ValueError("unknown GitHub request lane")
    token = REQUEST_LANE.set(lane)
    discovery = _DIRECT_DISCOVERY.set(direct_discovery)
    try:
        yield
    finally:
        _DIRECT_DISCOVERY.reset(discovery)
        REQUEST_LANE.reset(token)


class RecoveryBudgetDeferredError(Exception):
    """Shared admission paused work without making a new provider request."""

    def __init__(
        self, retry_after_seconds: int, *, reason: BudgetDeferralReason = "unspecified"
    ) -> None:
        if reason not in {
            "reserve",
            "interactive_reserve",
            "exhausted",
            "probe_pending",
            "provider_backpressure",
            "unspecified",
        }:
            raise ValueError("unknown recovery budget deferral reason")
        self.reason = reason
        self.retry_after_seconds = max(1, retry_after_seconds)
        super().__init__("recovery is preserving the installation's REST core quota")


class ProviderQuotaExhaustedError(RecoveryBudgetDeferredError):
    """GitHub reported zero remaining requests in the current core window."""


class ProviderBackpressureActiveError(RecoveryBudgetDeferredError):
    """An already recorded provider pause applies to every request lane."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(retry_after_seconds, reason="provider_backpressure")
        self.args = ("GitHub provider backpressure is active",)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


@dataclass(frozen=True)
class CoreQuota:
    limit: int
    remaining: int
    reset_at: datetime

    @classmethod
    def from_headers(cls, headers: Mapping[str, str]) -> CoreQuota | None:
        """Ignore other resources and incomplete, stale, or malformed headers."""
        return cls.inspect_headers(headers)[0]

    @classmethod
    def inspect_headers(
        cls, headers: Mapping[str, str]
    ) -> tuple[CoreQuota | None, QuotaHeaderIssue | None]:
        """Classify rejection without exposing any response-header values."""
        resource = headers.get("x-ratelimit-resource")
        if resource != "core":
            return None, "missing_resource" if resource is None else "other_resource"
        values = [
            headers.get(f"x-ratelimit-{name}", "") for name in ("limit", "remaining", "reset")
        ]
        if any(value == "" for value in values):
            return None, "missing_numbers"
        if not all(re.fullmatch(r"[0-9]{1,12}", value) for value in values):
            return None, "malformed_numbers"
        limit, remaining, reset = map(int, values)
        now = utcnow()
        if not (0 <= remaining <= limit <= 1_000_000_000 and limit > 0):
            return None, "invalid_balance"
        if reset <= now.timestamp():
            return None, "stale_reset"
        if reset > now.timestamp() + 86_400:
            return None, "reset_too_far"
        return cls(limit, remaining, datetime.fromtimestamp(reset, UTC)), None


@dataclass(frozen=True)
class BudgetReceipt:
    """Identify one debit; later accounting makes its refund ineligible."""

    installation_id: int
    reset_at: datetime
    revision: int


class RecoveryApiBudget:
    """Reserve part of a shared installation quota for direct events.

    Every transaction writes before reading. The insert takes SQLite's writer
    lock, including on conflict; PostgreSQL additionally locks the row. Do not
    replace this with an unlocked read followed by a Python decrement.
    """

    def __init__(self, store: QueueStore, reserve_percent: int = 20) -> None:
        if type(reserve_percent) is not int or not 1 <= reserve_percent <= 90:
            raise ValueError("recovery reserve must be from 1 through 90 percent")
        self.store = store
        self.reserve_percent = reserve_percent

    def check_provider_backpressure(self, installation_id: int | None) -> None:
        """Honor shared pauses before each physical request, without renewing them."""
        if installation_id is not None and (
            type(installation_id) is not int or installation_id <= 0
        ):
            raise ValueError("installation_id must be positive or None")
        scopes = (0,) if installation_id is None else (0, installation_id)
        now = utcnow()
        with self.store.session() as session:
            deadline = session.scalar(
                select(ProviderBackpressure.blocked_until)
                .where(
                    ProviderBackpressure.installation_id.in_(scopes),
                    ProviderBackpressure.blocked_until > now,
                )
                .order_by(ProviderBackpressure.blocked_until.desc())
                .limit(1)
            )
        if deadline is not None:
            raise ProviderBackpressureActiveError(
                max(1, math.ceil((_utc(deadline) - now).total_seconds()))
            )

    def _locked_row(self, session: Session, installation_id: int) -> InstallationApiBudget:
        if installation_id <= 0:
            raise ValueError("installation_id must be positive")
        insert = (
            postgresql_insert if self.store.engine.dialect.name == "postgresql" else sqlite_insert
        )
        now = utcnow()
        session.execute(
            insert(InstallationApiBudget)
            .values(
                installation_id=installation_id,
                request_limit=0,
                remaining=0,
                reset_at=now,
                probe_after=now,
                repository_cursor="",
            )
            .on_conflict_do_nothing(index_elements=["installation_id"])
        )
        row = session.get(InstallationApiBudget, installation_id, with_for_update=True)
        assert row is not None
        return row

    def admit(self, installation_id: int, *, recovery: bool) -> BudgetReceipt | None:
        """Charge before each physical request, including retries and pages."""
        delay = 0
        exhausted = False
        reason: BudgetDeferralReason = "unspecified"
        receipt = None
        with self.store.session() as session:
            row = self._locked_row(session, installation_id)
            now = utcnow()
            if _utc(row.reset_at) > now and row.request_limit > 0:
                reserve = math.ceil(row.request_limit * self.reserve_percent / 100)
                # A direct waiter can promote a whole repository scan. Give it
                # half the reserve, keeping the rest for reviews and revocations.
                # asyncio.to_thread propagates the lane context to admission.
                direct = _DIRECT_DISCOVERY.get() and not recovery
                floor = reserve if recovery else (reserve // 2 if direct else 0)
                if row.remaining <= floor:
                    delay = math.ceil((_utc(row.reset_at) - now).total_seconds()) + 1
                    exhausted = row.remaining == 0
                    reason = (
                        "exhausted"
                        if exhausted
                        else ("interactive_reserve" if direct else "reserve")
                    )
                else:
                    row.remaining = max(0, row.remaining - 1)
                    row.accounting_revision += 1
                    receipt = BudgetReceipt(
                        installation_id, _utc(row.reset_at), row.accounting_revision
                    )
            elif recovery:
                if _utc(row.probe_after) > now:
                    delay = math.ceil((_utc(row.probe_after) - now).total_seconds())
                    reason = "probe_pending"
                else:
                    # A new/reset budget gets one probe, not a guessed refill.
                    # Missing headers or a lost response permit at most one
                    # further recovery request per minute across all replicas.
                    row.probe_after = now + timedelta(seconds=60)
        if delay:
            if exhausted:
                raise ProviderQuotaExhaustedError(delay, reason=reason)
            raise RecoveryBudgetDeferredError(delay, reason=reason)
        return receipt

    def observe(
        self,
        installation_id: int,
        quota: CoreQuota,
        *,
        not_modified_receipt: BudgetReceipt | None = None,
    ) -> None:
        with self.store.session() as session:
            row = self._locked_row(session, installation_id)
            previous_reset = _utc(row.reset_at)
            if quota.reset_at < previous_reset:
                return
            receipt = not_modified_receipt
            if (
                receipt is not None
                and receipt.installation_id == installation_id
                and receipt.reset_at == previous_reset
                and previous_reset > utcnow()
                and receipt.revision == row.accounting_revision
                and quota.remaining >= row.remaining + 1
                and row.remaining < row.request_limit
            ):
                # GitHub does not charge authenticated 304 responses. Refund
                # only the latest debit: a peer's newer debit or stricter
                # observation must never be undone by an older response.
                row.remaining += 1
            if row.request_limit == 0 or previous_reset <= utcnow():
                row.request_limit = quota.limit
                row.remaining = quota.remaining
                row.reset_at = quota.reset_at
            else:
                # A late response must not refund requests spent by peers.
                # A shifted future reset is not proof the window reset early.
                row.remaining = min(row.remaining, quota.remaining)
                row.request_limit = max(row.request_limit, quota.limit)
                # Keep the accounting deadline fixed so repeated shifted
                # headers cannot carry an old balance forward indefinitely.
                # An explicit zero is different: honor the provider's full
                # exhaustion deadline before allowing another probe.
                if quota.remaining == 0:
                    row.reset_at = quota.reset_at
            # Even an equal balance can be new evidence (notably an explicit
            # zero after the last debit reached zero). Fence every observation,
            # not only observations that change the stored number.
            row.accounting_revision += 1

    def repository_cursor(self, installation_id: int) -> str:
        with self.store.session() as session:
            return self._locked_row(session, installation_id).repository_cursor

    def pull_cursor(self, installation_id: int) -> tuple[str, int]:
        """Return the last fully handled PR within an unfinished repository."""
        with self.store.session() as session:
            row = self._locked_row(session, installation_id)
            return row.pull_cursor_repository, row.pull_cursor_number

    def advance_pull(self, installation_id: int, full_name: str, number: int, owner: str) -> None:
        """Keep completed PR progress across quota windows and cold replicas."""
        with self.store.session() as session:
            row = self._locked_row(session, installation_id)
            lease = session.scalar(
                select(ServiceLease)
                .where(
                    ServiceLease.name == "open-pr-reconciler",
                    ServiceLease.owner == owner,
                    ServiceLease.lease_until > utcnow(),
                )
                .with_for_update()
            )
            if lease is not None:
                row.pull_cursor_repository = full_name.lower()
                row.pull_cursor_number = number

    def advance_repository(self, installation_id: int, full_name: str, owner: str) -> None:
        """Persist only completed repositories while the caller owns discovery."""
        with self.store.session() as session:
            row = self._locked_row(session, installation_id)
            lease = session.scalar(
                select(ServiceLease)
                .where(
                    ServiceLease.name == "open-pr-reconciler",
                    ServiceLease.owner == owner,
                    ServiceLease.lease_until > utcnow(),
                )
                .with_for_update()
            )
            if lease is not None:
                row.repository_cursor = full_name.lower()
                row.pull_cursor_repository = ""
                row.pull_cursor_number = 0

    def clear_pull_cursor(self, installation_id: int, owner: str) -> None:
        """Discard partial progress when fresh membership makes it ineligible."""
        self.advance_pull(installation_id, "", 0, owner)
