"""Best-effort, data-free worker hints. Only the durable claim decides eligibility."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any, Literal

import psycopg
import structlog
from sqlalchemy import Engine, text

log = structlog.get_logger(__name__)
Lane = Literal["invalidation", "evaluation", "authority"]
_CHANNELS: dict[Lane, str] = {
    "invalidation": "xco_invalidation",
    "evaluation": "xco_evaluation",
    "authority": "xco_authority",
}


class WorkerWakeups:
    def __init__(self, engine: Engine, connect_args: dict[str, Any]) -> None:
        self._engine = engine
        self._connect_args = connect_args
        self._loop: asyncio.AbstractEventLoop | None = None
        self._events = {lane: asyncio.Event() for lane in _CHANNELS}
        self._pending: set[Lane] = set()
        self._send = asyncio.Event()
        self.listening = asyncio.Event()

    def snapshot(self, lane: Lane) -> asyncio.Event:
        """Take before attempting a claim so a concurrent commit can't be missed."""
        return self._events[lane]

    def _signal(self, lane: Lane, broadcast: bool) -> None:
        self._events[lane].set()
        self._events[lane] = asyncio.Event()
        if broadcast and self._engine.dialect.name == "postgresql":
            self._pending.add(lane)
            self._send.set()

    def committed(self, lane: Lane) -> None:
        """Called by the store thread only after its transaction has committed."""
        loop = self._loop
        if loop is not None:
            with suppress(RuntimeError):  # loop shutting down
                loop.call_soon_threadsafe(self._signal, lane, True)

    def _notify(self, lanes: set[Lane]) -> None:
        # A broken notification connection must not abort the queue transaction.
        with self._engine.begin() as connection:
            for lane in lanes:
                connection.execute(
                    text("SELECT pg_notify(:channel, '')"), {"channel": _CHANNELS[lane]}
                )

    async def _publish(self) -> None:
        while True:
            await self._send.wait()
            self._send.clear()
            lanes, self._pending = self._pending, set()
            try:
                await asyncio.to_thread(self._notify, lanes)
            except Exception:
                log.warning("worker_notification_failed")
                await asyncio.sleep(1)

    async def _listen(self) -> None:
        channels = {channel: lane for lane, channel in _CHANNELS.items()}
        while True:
            try:
                async with await psycopg.AsyncConnection.connect(
                    autocommit=True, **self._connect_args
                ) as connection:
                    for channel in channels:
                        await connection.execute(
                            psycopg.sql.SQL("LISTEN {}").format(psycopg.sql.Identifier(channel))
                        )
                    self.listening.set()
                    async for notice in connection.notifies():
                        if notice.channel in channels and not notice.payload:
                            self._signal(channels[notice.channel], False)
            except Exception:
                log.warning("worker_listener_disconnected")
            finally:
                self.listening.clear()
            await asyncio.sleep(5)

    @asynccontextmanager
    async def active(self, *, listen: bool) -> AsyncIterator[None]:
        self._loop = asyncio.get_running_loop()
        tasks = []
        if self._engine.dialect.name == "postgresql":
            tasks.append(asyncio.create_task(self._publish()))
            if listen:
                tasks.append(asyncio.create_task(self._listen()))
        try:
            yield
        finally:
            self._loop = None
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
