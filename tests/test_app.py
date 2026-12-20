import asyncio
import hashlib
import hmac
import json
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

import extra_codeowners.app as app_module
import extra_codeowners.webhook_ingress as webhook_ingress
from extra_codeowners import __version__
from extra_codeowners.build_identity import BuildIdentity
from extra_codeowners.database import PostgresTlsMode, QueueStore
from extra_codeowners.github import GitHubRateLimitError, RegularFileRead
from extra_codeowners.manifest import ManifestService
from extra_codeowners.merge_group_work import MergeGroupQueue
from extra_codeowners.migrations import upgrade_database
from extra_codeowners.service import Reconciler, Worker
from extra_codeowners.settings import Settings
from extra_codeowners.tracing import Tracing

HEAD = "a" * 40


class StubGitHub:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.fail_next_check = False
        self.head_sha = HEAD

    async def close(self) -> None:
        pass

    async def verify_app_identity(
        self,
        *,
        stop: asyncio.Event | None = None,
    ) -> None:
        _ = stop

    async def list_installations(
        self,
        *,
        stop: asyncio.Event | None = None,
    ) -> list[dict[str, Any]]:
        _ = stop
        return []

    async def get_pull(self, installation_id: int, repository: str, number: int) -> dict[str, Any]:
        return {
            "number": number,
            "state": "open",
            "html_url": f"https://github.com/{repository}/pull/{number}",
            "head": {"sha": self.head_sha},
            "base": {"sha": "base123", "ref": "main"},
            "labels": [],
        }

    async def get_branch_head(self, installation_id: int, repository: str, branch: str) -> str:
        return "b" * 40

    async def get_file_text(
        self,
        installation_id: int,
        repository: str,
        path: str,
        *,
        ref: str | None = None,
        max_bytes: int = 1_000_000,
    ) -> str | None:
        return "schema_version = 1\nenabled = false\n"

    get_regular_file_text = get_file_text

    def regular_files_at(
        self, installation_id: int, repository: str, ref: str, *, retain: tuple[str, ...] = ()
    ) -> RegularFileRead:
        return partial(self.get_regular_file_text, installation_id, repository, ref=ref)

    async def upsert_check_run(self, *args: Any, **values: Any) -> int:
        if self.fail_next_check:
            self.fail_next_check = False
            raise RuntimeError("temporary GitHub failure")
        self.checks.append(values)
        return 99

    async def has_check_run(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> bool:
        return bool(self.checks)

    async def existing_check_run_id(
        self,
        installation_id: int,
        repository: str,
        head_sha: str,
        check_name: str,
    ) -> int | None:
        return 99 if self.checks else None

    async def reset_check_run(
        self,
        installation_id: int,
        repository: str,
        check_run_id: int,
        check_name: str,
        **values: Any,
    ) -> None:
        if self.fail_next_check:
            self.fail_next_check = False
            raise RuntimeError("temporary GitHub failure")
        self.checks.append({"status": "in_progress", **values})


class SequencedIdentityGitHub(StubGitHub):
    def __init__(
        self,
        outcomes: list[Exception | None],
        *,
        fallback: Exception | None = None,
    ) -> None:
        super().__init__()
        self.identity_outcomes = outcomes
        self.identity_fallback = fallback
        self.identity_attempts = 0

    async def verify_app_identity(
        self,
        *,
        stop: asyncio.Event | None = None,
    ) -> None:
        _ = stop
        self.identity_attempts += 1
        index = self.identity_attempts - 1
        outcome = (
            self.identity_outcomes[index]
            if index < len(self.identity_outcomes)
            else self.identity_fallback
        )
        if outcome is not None:
            raise outcome


def configured_settings() -> Settings:
    return Settings(
        _env_file=None,
        environment="test",
        github_app_id=123,
        github_private_key="not-used-by-injected-client",
        github_webhook_secret="webhook-secret",
        worker_enabled=False,
        reconcile_enabled=False,
    )


def migrated_store(database_url: str) -> QueueStore:
    upgrade_database(database_url)
    store = QueueStore(database_url)
    store.initialize()
    return store


@pytest.mark.asyncio
async def test_lifespan_closes_an_owned_store_when_initialization_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instances: list[Any] = []

    class FailingStore:
        def __init__(self, database_url: str, *, postgres_tls_mode: PostgresTlsMode) -> None:
            del database_url
            assert postgres_tls_mode == "verify-full"
            self.closed = False
            self.engine = SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))
            instances.append(self)

        def initialize(self) -> None:
            raise RuntimeError("database initialization failed")

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(app_module, "QueueStore", FailingStore)
    app = app_module.create_app(configured_settings(), github=StubGitHub())  # type: ignore[arg-type]

    with pytest.raises(RuntimeError, match="database initialization failed"):
        async with app.router.lifespan_context(app):
            pass

    assert len(instances) == 1
    assert instances[0].closed is True


@pytest.mark.asyncio
async def test_lifespan_rejects_sqlite_when_postgresql_is_required(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'ha-requires-postgresql.db'}")
    settings = configured_settings().model_copy(update={"require_postgresql": True})
    app = app_module.create_app(settings, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with pytest.raises(RuntimeError, match=r"require_postgresql.*not PostgreSQL"):
        async with app.router.lifespan_context(app):
            pass

    store.close()


@pytest.mark.asyncio
async def test_lifespan_startup_failure_stops_tasks_and_closes_owned_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cleanup: list[str] = []
    stores: list[Any] = []
    github_clients: list[Any] = []
    manifests: list[Any] = []

    @asynccontextmanager
    async def notifications(*, listen: bool) -> AsyncIterator[None]:
        assert not listen  # This process accepts webhooks but has no workers.
        try:
            yield
        finally:
            cleanup.append("notifications")

    class OwnedStore:
        def __init__(self, database_url: str, *, postgres_tls_mode: PostgresTlsMode) -> None:
            del database_url
            assert postgres_tls_mode == "verify-full"
            self.engine = SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))
            self.wakeups = SimpleNamespace(active=notifications)
            stores.append(self)

        def initialize(self) -> None:
            pass

        def close(self) -> None:
            cleanup.append("store")

    class OwnedGitHub:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            del args, kwargs
            github_clients.append(self)

        async def verify_app_identity(
            self,
            *,
            stop: asyncio.Event | None = None,
        ) -> None:
            _ = stop

        async def close(self) -> None:
            cleanup.append("github")

    class OwnedManifest:
        def __init__(self, settings: Settings) -> None:
            del settings
            manifests.append(self)

        async def close(self) -> None:
            cleanup.append("manifest")

    class FailingEvaluationService:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            del args, kwargs
            raise RuntimeError("evaluation service startup failed")

    monkeypatch.setattr(app_module, "QueueStore", OwnedStore)
    monkeypatch.setattr(app_module, "GitHubClient", OwnedGitHub)
    monkeypatch.setattr(app_module, "ManifestService", OwnedManifest)
    monkeypatch.setattr(app_module, "EvaluationService", FailingEvaluationService)
    settings = Settings(
        _env_file=None,
        environment="test",
        github_app_id=123,
        github_private_key="private-key",
        github_webhook_secret="webhook-secret",
        worker_enabled=False,
        reconcile_enabled=False,
        setup_enabled=True,
        setup_state_secret="setup-state-secret-at-least-32-bytes-long",
        public_url="https://extra-codeowners.example.com",
    )
    app = app_module.create_app(settings)

    with pytest.raises(RuntimeError, match="evaluation service startup failed"):
        async with app.router.lifespan_context(app):
            pass

    assert len(stores) == len(github_clients) == len(manifests) == 1
    assert app.state.stop.is_set()
    assert app.state.github_identity_task.done()
    assert cleanup == ["notifications", "manifest", "github", "store"]


def webhook_headers(body: bytes, delivery: str = "delivery-1") -> dict[str, str]:
    digest = hmac.new(b"webhook-secret", body, hashlib.sha256).hexdigest()
    return {
        "X-Hub-Signature-256": f"sha256={digest}",
        "X-GitHub-Delivery": delivery,
        "X-GitHub-Event": "pull_request",
        "Content-Type": "application/json",
    }


@pytest.mark.parametrize(
    ("configured", "repo_id", "valid_signature", "queued"),
    [
        (True, 24, True, True),
        (True, 25, True, False),
        (False, 24, True, False),
        (True, 24, False, False),
    ],
)
def test_candidate_ingress_requires_signature_and_exact_opt_in_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    configured: bool,
    repo_id: int,
    valid_signature: bool,
    queued: bool,
) -> None:
    # Verifies XCO-013. Claimable work exists after the successful response.
    async def idle(_worker: Worker, stop: asyncio.Event) -> None:
        await stop.wait()

    monkeypatch.setattr(Worker, "run", idle)
    settings = configured_settings().model_copy(
        update={
            "worker_enabled": True,
            "experimental_merge_queue_repository": "example/project" if configured else None,
            "experimental_merge_queue_repository_id": 24 if configured else None,
        }
    )
    with_store = migrated_store(f"sqlite:///{tmp_path / 'queue-ingress.db'}")
    app = app_module.create_app(settings, github=StubGitHub(), store=with_store)  # type: ignore[arg-type]
    payload = {
        "action": "checks_requested",
        "installation": {"id": 10},
        "repository": {"id": repo_id, "full_name": "Example/Project"},
        "merge_group": {
            "head_sha": HEAD,
            "base_sha": "b" * 40,
            "base_ref": "refs/heads/main",
            "head_ref": "refs/heads/gh-readonly-queue/main/pr-7-fictional",
        },
    }
    body = json.dumps(payload).encode()
    headers = {**webhook_headers(body), "X-GitHub-Event": "merge_group"}
    if not valid_signature:
        headers["X-Hub-Signature-256"] = "sha256=" + "0" * 64
    try:
        with TestClient(app) as client:
            response = client.post("/webhooks/github", content=body, headers=headers)
        assert response.status_code == (202 if valid_signature else 401)
        if valid_signature:
            assert response.json() == {"accepted": True, "queued": queued}
        claim = MergeGroupQueue(with_store).claim("observer", 60)
        if queued:
            assert claim is not None and claim.trigger.repository_id == repo_id
            assert claim.trigger.head_sha == HEAD
        else:
            assert claim is None
    finally:
        with_store.close()


# Verifies XCO-013.
def test_health_and_signed_webhook_ingestion(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "action": "opened",
        "installation": {"id": 10},
        "repository": {"full_name": "example/project"},
        "number": 7,
        "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
    }
    body = json.dumps(payload).encode()

    with TestClient(app) as client:
        index = client.get("/")
        live = client.get("/health/live")
        ready = client.get("/health/ready")
        metrics = client.get("/metrics")
        first = client.post("/webhooks/github", content=body, headers=webhook_headers(body))
        duplicate = client.post("/webhooks/github", content=body, headers=webhook_headers(body))

    assert index.status_code == 200
    assert index.headers["cache-control"] == "no-store, max-age=0"
    assert live.status_code == 200
    assert live.headers["cache-control"] == "no-store, max-age=0"
    assert live.json() == {
        "status": "alive",
        "worker_enabled": False,
        "reconciler_enabled": False,
        "worker": True,
        "reconciler": True,
    }
    assert ready.status_code == 200
    assert ready.headers["cache-control"] == "no-store, max-age=0"
    assert ready.json() == {
        "status": "ready",
        "github_credentials": True,
        "setup_bootstrap": False,
        "database": True,
        "worker_enabled": False,
        "reconciler_enabled": False,
        "worker": True,
        "reconciler": True,
    }
    assert metrics.status_code == 200
    assert metrics.headers["cache-control"] == "no-store, max-age=0"
    assert first.status_code == 202
    assert first.json() == {"accepted": True, "queued": True}
    assert duplicate.json() == {"accepted": False, "queued": False}
    assert store.pending_count() == 2
    assert [check["status"] for check in github.checks] == ["in_progress"]


@pytest.mark.parametrize(
    "external_traceparent",
    [
        f"00-{'f' * 32}-{'e' * 16}-01",
        f"01-{'f' * 32}-{'e' * 16}-01-" + " " * 4096 + "\nx",
    ],
    ids=["valid-parent", "oversized-newline-carrier"],
)
def test_verified_webhook_persists_a_local_trace_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    external_traceparent: str,
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app-trace-link.db'}")
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )

    def tracing_from_settings(_: type[Tracing], __: Settings) -> Tracing:
        return tracing

    monkeypatch.setattr(Tracing, "from_settings", classmethod(tracing_from_settings))

    def reject_external_extraction(*_: Any, **__: Any) -> None:
        raise AssertionError("webhook ingress must not parse external trace context")

    monkeypatch.setattr(TraceContextTextMapPropagator, "extract", reject_external_extraction)
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]
    body = json.dumps(
        {
            "action": "opened",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "number": 7,
            "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
            "_meta": {"traceparent": external_traceparent},
        }
    ).encode()
    headers = webhook_headers(body, "trace-context-delivery")
    # ASGI also lets this fixture inject header values real HTTP would reject.
    headers["traceparent"] = external_traceparent

    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=body, headers=headers)

    assert response.status_code == 202
    claimed = store.claim("trace-observer", 60)
    assert claimed is not None
    assert claimed.webhook_trace_context is not None
    [webhook_span] = [
        span for span in exporter.get_finished_spans() if span.name == "webhook.accept"
    ]
    assert claimed.webhook_trace_context.trace_id == f"{webhook_span.context.trace_id:032x}"
    assert claimed.webhook_trace_context.span_id == f"{webhook_span.context.span_id:016x}"
    assert webhook_span.context.trace_id != int("f" * 32, 16)


def test_check_run_re_evaluate_action_only_queues_this_apps_check(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "action": "requested_action",
        "installation": {"id": 10},
        "repository": {"full_name": "example/project"},
        "requested_action": {"identifier": "re-evaluate"},
        "check_run": {
            "app": {"id": 123},
            "head_sha": HEAD,
            "pull_requests": [{"number": 7}],
        },
    }
    body = json.dumps(payload).encode()
    headers = webhook_headers(body, "check-action")
    headers["X-GitHub-Event"] = "check_run"

    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=body, headers=headers)

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "queued": True}
    assert store.pending_count() == 2
    assert [check["status"] for check in github.checks] == ["in_progress"]

    payload["check_run"] = {**payload["check_run"], "app": {"id": 456}}
    foreign_body = json.dumps(payload).encode()
    foreign_headers = webhook_headers(foreign_body, "foreign-check-action")
    foreign_headers["X-GitHub-Event"] = "check_run"

    with TestClient(app) as client:
        foreign = client.post("/webhooks/github", content=foreign_body, headers=foreign_headers)

    assert foreign.status_code == 202
    assert foreign.json() == {"accepted": True, "queued": False}
    assert store.pending_count() == 2


def test_health_openapi_publishes_success_and_failure_response_contracts() -> None:
    schema = app_module.create_app(configured_settings()).openapi()
    cases = {
        "/health/live": (
            "LivenessResponse",
            {
                "status",
                "worker_enabled",
                "reconciler_enabled",
                "worker",
                "reconciler",
            },
        ),
        "/health/ready": (
            "ReadinessResponse",
            {
                "status",
                "github_credentials",
                "setup_bootstrap",
                "database",
                "worker_enabled",
                "reconciler_enabled",
                "worker",
                "reconciler",
            },
        ),
    }

    for path, (model_name, fields) in cases.items():
        responses = schema["paths"][path]["get"]["responses"]
        expected_reference = f"#/components/schemas/{model_name}"
        for status_code in ("200", "503"):
            assert responses[status_code]["content"]["application/json"]["schema"] == {
                "$ref": expected_reference
            }
        model = schema["components"]["schemas"][model_name]
        properties = model["properties"]
        assert set(properties) == fields
        assert all(definition.get("description") for definition in properties.values())
        assert set(model["required"]) == fields
        assert model["additionalProperties"] is False


def test_runtime_identity_binds_effective_service_and_baked_build(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    build_identity = BuildIdentity(
        source_revision=HEAD,
    )
    monkeypatch.setattr(app_module, "load_build_identity", lambda: build_identity)
    store = migrated_store(f"sqlite:///{tmp_path / 'runtime-identity.db'}")
    runtime = configured_settings().model_copy(
        update={
            "database_url": "postgresql+psycopg://ignored.example/ignored",
            "check_name": "Beta approval",
            "policy_path": ".github/beta-policy.toml",
            "org_config_repository": "shared-policy",
        }
    )
    app = app_module.create_app(runtime, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        response = client.get("/api/runtime-identity")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.headers["pragma"] == "no-cache"
    assert response.json() == {
        "schema_version": 1,
        "environment": "test",
        "github_api_url": "https://api.github.com/",
        "github_app_id": 123,
        "database_backend": "sqlite",
        "check_name": "Beta approval",
        "policy_path": ".github/beta-policy.toml",
        "organization_policy_repository_name": "shared-policy",
        "application_version": __version__,
        "build_revision": HEAD,
    }


def test_runtime_identity_reports_missing_container_build_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module, "load_build_identity", lambda: None)
    store = migrated_store(f"sqlite:///{tmp_path / 'source-installation.db'}")
    app = app_module.create_app(
        configured_settings(),
        github=StubGitHub(),  # type: ignore[arg-type]
        store=store,
    )

    with TestClient(app) as client:
        response = client.get("/api/runtime-identity")

    assert response.status_code == 200
    assert response.json()["build_revision"] is None


def test_runtime_identity_openapi_contract_is_explicit() -> None:
    schema = app_module.create_app(configured_settings()).openapi()
    response = schema["paths"]["/api/runtime-identity"]["get"]["responses"]["200"]
    assert response["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/RuntimeIdentityResponse"
    }
    model = schema["components"]["schemas"]["RuntimeIdentityResponse"]
    fields = {
        "schema_version",
        "environment",
        "github_api_url",
        "github_app_id",
        "database_backend",
        "check_name",
        "policy_path",
        "organization_policy_repository_name",
        "application_version",
        "build_revision",
    }
    assert set(model["properties"]) == fields
    assert all(definition.get("description") for definition in model["properties"].values())
    assert set(model["required"]) == fields - {"schema_version"}
    assert model["additionalProperties"] is False


def test_new_direct_delivery_enters_fast_invalidation_without_a_second_database_read(
    tmp_path: Path,
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'accepted-fast-path.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "action": "opened",
        "installation": {"id": 10},
        "repository": {"full_name": "example/project"},
        "number": 7,
        "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
    }
    body = json.dumps(payload).encode()

    def unexpected_delivery_read(delivery_id: str) -> bool:
        raise AssertionError(f"accepted delivery {delivery_id} was read again")

    store.delivery_needs_invalidation = unexpected_delivery_read  # type: ignore[method-assign]

    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=body, headers=webhook_headers(body))

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "queued": True}
    assert [check["status"] for check in github.checks] == ["in_progress"]


def test_webhook_fast_path_skips_a_provider_backpressured_installation(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'webhook-backpressure.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    body = json.dumps(
        {
            "action": "opened",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "number": 7,
            "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
        }
    ).encode()

    store.record_provider_backpressure(10, "primary limit", 60)
    invalidation = AsyncMock()
    with TestClient(app) as client:
        evaluator = app.state.evaluator
        assert evaluator is not None
        evaluator.invalidate_for_trigger = invalidation
        response = client.post("/webhooks/github", content=body, headers=webhook_headers(body))

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "queued": True}
    invalidation.assert_not_awaited()
    assert store.delivery_needs_invalidation("delivery-1") is True


def test_webhook_fast_path_records_a_global_rate_limit(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'webhook-rate-limit.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    body = json.dumps(
        {
            "action": "opened",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "number": 7,
            "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
        }
    ).encode()

    with TestClient(app) as client:
        evaluator = app.state.evaluator
        assert evaluator is not None
        evaluator.invalidate_for_trigger = AsyncMock(
            side_effect=GitHubRateLimitError(
                429,
                "PATCH",
                "/check-runs/1",
                "secondary limit",
                60,
                global_scope=True,
            )
        )
        response = client.post("/webhooks/github", content=body, headers=webhook_headers(body))

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "queued": True}
    assert store.provider_is_backpressured(None) is True
    assert store.delivery_needs_invalidation("delivery-1") is True


# Verifies XCO-013.
def test_webhook_fast_path_failure_is_durable_and_replayable(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    github = StubGitHub()
    github.fail_next_check = True
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    body = json.dumps(
        {
            "action": "submitted",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "pull_request": {
                "number": 7,
                "state": "open",
                "head": {"sha": HEAD},
            },
            "review": {"state": "approved"},
        }
    ).encode()
    headers = webhook_headers(body, "delivery-retry")
    headers["X-GitHub-Event"] = "pull_request_review"

    with TestClient(app) as client:
        failed = client.post("/webhooks/github", content=body, headers=headers)
        replay = client.post("/webhooks/github", content=body, headers=headers)

    assert failed.status_code == 202
    assert failed.json() == {"accepted": True, "queued": True}
    assert replay.status_code == 202
    assert replay.json() == {"accepted": False, "queued": True}
    assert store.delivery_needs_invalidation("delivery-retry") is False
    assert store.pending_count() == 2
    assert [check["status"] for check in github.checks] == ["in_progress"]


def test_stale_duplicate_reports_separately_queued_live_head(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'stale-duplicate.db'}")
    github = StubGitHub()
    github.fail_next_check = True
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    body = json.dumps(
        {
            "action": "synchronize",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "pull_request": {
                "number": 7,
                "state": "open",
                "head": {"sha": HEAD},
            },
        }
    ).encode()
    headers = webhook_headers(body, "stale-duplicate")

    with TestClient(app) as client:
        failed = client.post("/webhooks/github", content=body, headers=headers)
        accepted_head = store.claim_shared_head_invalidation("head-worker", 60)
        assert accepted_head is not None
        assert store.complete_shared_head_invalidation(accepted_head)
        assert store.delivery_needs_invalidation("stale-duplicate") is True
        github.head_sha = "b" * 40
        replay = client.post("/webhooks/github", content=body, headers=headers)

    assert failed.json() == {"accepted": True, "queued": True}
    assert replay.json() == {"accepted": False, "queued": True}
    assert store.shared_head_generation(10, "example/project", HEAD) == 1
    assert store.shared_head_generation(10, "example/project", "b" * 40) == 1
    claimed = store.claim("observer", 60)
    assert claimed is not None
    assert claimed.head_sha_hint == "b" * 40
    assert claimed.shared_head_generation == 1
    assert store.pending_shared_head_invalidation_count() == 1


def test_liveness_fails_when_enabled_worker_task_has_died(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    runtime = configured_settings().model_copy(
        update={"worker_enabled": True, "worker_poll_seconds": 0.05}
    )
    app = app_module.create_app(runtime, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    class DeadTask:
        @staticmethod
        def done() -> bool:
            return True

    with TestClient(app) as client:
        app.state.worker_task = DeadTask()
        response = client.get("/health/live")

    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.json() == {
        "status": "not_alive",
        "worker_enabled": True,
        "reconciler_enabled": False,
        "worker": False,
        "reconciler": True,
    }


def test_liveness_fails_when_enabled_reconciler_task_has_died(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    runtime = configured_settings().model_copy(update={"reconcile_enabled": True})
    app = app_module.create_app(runtime, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    class DeadTask:
        @staticmethod
        def done() -> bool:
            return True

    with TestClient(app) as client:
        app.state.reconciler_task = DeadTask()
        response = client.get("/health/live")

    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.json() == {
        "status": "not_alive",
        "worker_enabled": False,
        "reconciler_enabled": True,
        "worker": True,
        "reconciler": False,
    }


def test_readiness_reports_enabled_background_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: set[str] = set()

    async def worker_wait(self: object, stop: asyncio.Event) -> None:
        started.add("worker")
        await stop.wait()

    async def reconciler_wait(self: object, stop: asyncio.Event) -> None:
        started.add("reconciler")
        await stop.wait()

    # This tests health response fields and task lifecycle, not queue polling.
    # Keep real tasks alive without racing SQLite writers against readiness.
    monkeypatch.setattr(Worker, "run", worker_wait)
    monkeypatch.setattr(Reconciler, "run", reconciler_wait)
    store = migrated_store(f"sqlite:///{tmp_path / 'enabled-task-health.db'}")
    runtime = configured_settings().model_copy(
        update={
            "worker_enabled": True,
            "worker_poll_seconds": 0.05,
            "reconcile_enabled": True,
        }
    )
    app = app_module.create_app(runtime, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        response = client.get("/health/ready")

    assert started == {"worker", "reconciler"}
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "github_credentials": True,
        "setup_bootstrap": False,
        "database": True,
        "worker_enabled": True,
        "reconciler_enabled": True,
        "worker": True,
        "reconciler": True,
    }


def test_readiness_fails_closed_when_the_initial_app_identity_probe_fails(
    tmp_path: Path,
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'identity-unavailable.db'}")
    github = SequencedIdentityGitHub(
        [RuntimeError("GitHub is unavailable")],
        fallback=RuntimeError("GitHub is unavailable"),
    )
    app = app_module.create_app(
        configured_settings(),
        github=github,  # type: ignore[arg-type]
        store=store,
    )

    with TestClient(app) as client:
        ready = client.get("/health/ready")
        live = client.get("/health/live")

    assert ready.status_code == 503
    assert ready.headers["cache-control"] == "no-store, max-age=0"
    assert ready.json()["github_credentials"] is False
    assert live.status_code == 200
    assert live.headers["cache-control"] == "no-store, max-age=0"


@pytest.mark.asyncio
async def test_identity_probe_respects_and_records_the_global_rate_limit(
    tmp_path: Path,
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'identity-rate-limit.db'}")
    github = SequencedIdentityGitHub(
        [GitHubRateLimitError(403, "GET", "/app", "limited", 60)],
    )
    probe = app_module.GitHubIdentityProbe(
        github,  # type: ignore[arg-type]
        store,
        interval_seconds=30,
        freshness_seconds=90,
    )

    assert await probe.refresh(stop=asyncio.Event()) is False
    assert store.provider_is_backpressured(None) is True
    assert github.identity_attempts == 1

    assert await probe.refresh(stop=asyncio.Event()) is False
    assert github.identity_attempts == 1


def test_readiness_recovers_after_a_background_app_identity_probe(
    tmp_path: Path,
) -> None:
    class ControlledRecoveryGitHub(StubGitHub):
        def __init__(self) -> None:
            super().__init__()
            self.identity_attempts = 0
            self.second_attempt_started = threading.Event()
            self.allow_second_attempt = threading.Event()

        async def verify_app_identity(
            self,
            *,
            stop: asyncio.Event | None = None,
        ) -> None:
            _ = stop
            self.identity_attempts += 1
            if self.identity_attempts == 1:
                raise RuntimeError("temporary failure")
            if self.identity_attempts == 2:
                self.second_attempt_started.set()
                await asyncio.to_thread(self.allow_second_attempt.wait)

    store = migrated_store(f"sqlite:///{tmp_path / 'identity-recovers.db'}")
    github = ControlledRecoveryGitHub()
    runtime = configured_settings().model_copy(
        update={
            "github_identity_probe_interval_seconds": 0.02,
            "github_identity_freshness_seconds": 0.2,
        }
    )
    app = app_module.create_app(runtime, github=github, store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        try:
            assert github.second_attempt_started.wait(timeout=1)
            assert client.get("/health/ready").status_code == 503
            github.allow_second_attempt.set()
            deadline = time.monotonic() + 1
            response = client.get("/health/ready")
            while response.status_code != 200 and time.monotonic() < deadline:
                time.sleep(0.01)
                response = client.get("/health/ready")
        finally:
            github.allow_second_attempt.set()

    assert github.identity_attempts >= 2
    assert response.status_code == 200
    assert response.json()["github_credentials"] is True


def test_readiness_expires_a_stale_app_identity_proof_without_failing_liveness(
    tmp_path: Path,
) -> None:
    class RevokedIdentityGitHub(SequencedIdentityGitHub):
        def __init__(self) -> None:
            super().__init__([None], fallback=RuntimeError("credentials revoked"))
            self.revoked_attempt_finished = threading.Event()

        async def verify_app_identity(
            self,
            *,
            stop: asyncio.Event | None = None,
        ) -> None:
            try:
                await super().verify_app_identity(stop=stop)
            finally:
                if self.identity_attempts >= 2:
                    self.revoked_attempt_finished.set()

    store = migrated_store(f"sqlite:///{tmp_path / 'identity-stale.db'}")
    github = RevokedIdentityGitHub()
    runtime = configured_settings().model_copy(
        update={
            "github_identity_probe_interval_seconds": 0.02,
            "github_identity_freshness_seconds": 10,
        }
    )
    app = app_module.create_app(runtime, github=github, store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        assert client.get("/health/ready").status_code == 200
        assert github.revoked_attempt_finished.wait(timeout=1)
        assert client.get("/health/ready").status_code == 200
        identity_probe = app.state.github_identity_probe
        identity_probe._last_success_monotonic = (
            time.monotonic() - runtime.github_identity_freshness_seconds - 1
        )
        ready = client.get("/health/ready")
        live = client.get("/health/live")

    assert github.identity_attempts >= 2
    assert ready.status_code == 503
    assert ready.headers["cache-control"] == "no-store, max-age=0"
    assert ready.json()["github_credentials"] is False
    assert live.status_code == 200


@pytest.mark.asyncio
async def test_lifespan_shutdown_stops_reconciliation_before_the_next_api_call(
    tmp_path: Path,
) -> None:
    class StoppingGitHub(StubGitHub):
        def __init__(self) -> None:
            super().__init__()
            self.installation_scan_started = asyncio.Event()
            self.repository_calls = 0

        async def list_installations(
            self,
            *,
            stop: asyncio.Event | None = None,
        ) -> list[dict[str, Any]]:
            assert stop is not None
            self.installation_scan_started.set()
            await stop.wait()
            return [{"id": 2, "suspended_at": None}]

        async def list_installation_repositories(
            self,
            installation_id: int,
            *,
            stop: asyncio.Event | None = None,
        ) -> list[dict[str, Any]]:
            del installation_id, stop
            self.repository_calls += 1
            return []

    store = migrated_store(f"sqlite:///{tmp_path / 'reconciliation-shutdown.db'}")
    github = StoppingGitHub()
    runtime = configured_settings().model_copy(update={"reconcile_enabled": True})
    app = app_module.create_app(runtime, github=github, store=store)  # type: ignore[arg-type]

    async def exercise_lifespan() -> None:
        async with app.router.lifespan_context(app):
            await asyncio.wait_for(github.installation_scan_started.wait(), timeout=0.5)

    await asyncio.wait_for(exercise_lifespan(), timeout=1)

    assert github.repository_calls == 0
    assert store.pending_count() == 0


def test_org_config_repository_webhook_is_acknowledged_but_not_queued(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "action": "opened",
        "installation": {"id": 10},
        "repository": {"full_name": "example/.github"},
        "number": 7,
        "pull_request": {"number": 7, "state": "open", "head": {"sha": HEAD}},
    }
    body = json.dumps(payload).encode()

    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=body, headers=webhook_headers(body))

    assert response.json() == {"accepted": True, "queued": False}
    assert store.pending_count() == 0


# Verifies XCO-013.
def test_authority_webhook_is_durably_queued_without_pr_fast_path(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'authority-app.db'}")
    github = StubGitHub()
    app = app_module.create_app(configured_settings(), github=github, store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "ref": "refs/heads/main",
        "forced": False,
        "installation": {"id": 10},
        "repository": {"full_name": "Example/Project", "default_branch": "main"},
        "commits": [{"added": [], "modified": ["README.md"], "removed": []}],
        "distinct_size": 1,
    }
    body = json.dumps(payload).encode()
    headers = webhook_headers(body, "authority-delivery")
    headers["X-GitHub-Event"] = "push"

    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=body, headers=headers)

    assert response.status_code == 202
    assert response.json() == {"accepted": True, "queued": True}
    authority = store.claim_authority("observer", 60)
    assert authority is not None
    assert authority.repository_full_name == "example/project"
    assert authority.base_ref is None
    assert dict(authority.target_base_refs) == {"main": "push.repository_base"}
    assert github.checks == []


# Verifies XCO-013.
def test_authority_guard_failure_returns_retryable_service_error(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'authority-failure.db'}")
    monkeypatch.setattr(store, "acquire_authority_guard", lambda *args, **kwargs: None)
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]
    payload: dict[str, Any] = {
        "action": "member_removed",
        "installation": {"id": 10},
        "organization": {"login": "example"},
    }
    body = json.dumps(payload).encode()
    headers = webhook_headers(body, "authority-failure")
    headers["X-GitHub-Event"] = "organization"

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.post("/webhooks/github", content=body, headers=headers)

    assert response.status_code == 503
    assert "redeliver" in response.json()["detail"]
    assert store.pending_count() == 0


def test_invalid_signature_returns_unauthorized(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        response = client.post(
            "/webhooks/github",
            content=b"{}",
            headers={
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
                "X-GitHub-Delivery": "delivery-1",
                "X-GitHub-Event": "ping",
            },
        )

    assert response.status_code == 401


def test_streamed_webhook_is_bounded_without_content_length(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setattr(webhook_ingress, "MAX_WEBHOOK_BYTES", 4)
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        response = client.post(
            "/webhooks/github",
            content=(chunk for chunk in (b"123", b"45")),
            headers={
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
                "X-GitHub-Delivery": "delivery-1",
                "X-GitHub-Event": "ping",
            },
        )

    assert response.status_code == 413


def test_webhook_rejects_missing_signature_without_reading_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    read_body = AsyncMock(side_effect=AssertionError("body must not be read"))
    monkeypatch.setattr(webhook_ingress, "_read_verified_webhook", read_body)
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]
    with TestClient(app) as client:
        response = client.post("/webhooks/github", content=b"{}")
    assert response.status_code == 401
    read_body.assert_not_called()


@pytest.mark.asyncio
async def test_webhook_read_timeout_releases_the_only_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verifies XCO-013: neither a busy receiver nor an interrupted body acknowledges work.
    monkeypatch.setattr(webhook_ingress, "BODY_READ_SLOTS", 1)
    monkeypatch.setattr(webhook_ingress, "BODY_READ_TIMEOUT_SECONDS", 0.1)
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    deps = webhook_ingress.WebhookDependencies(
        configured_settings(), store, None, None, Tracing(enabled=False)
    )
    app = FastAPI()
    app.include_router(webhook_ingress.create_webhook_router(lambda _request: deps))
    reading = asyncio.Event()
    headers = {**webhook_headers(b"{}"), "X-GitHub-Event": "ping"}

    async def paused_body() -> AsyncIterator[bytes]:
        reading.set()
        await asyncio.Event().wait()
        yield b"{}"

    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://example.test"
        ) as client:
            first = asyncio.create_task(
                client.post("/webhooks/github", headers=headers, content=paused_body())
            )
            await asyncio.wait_for(reading.wait(), timeout=2)
            busy = await client.post("/webhooks/github", headers=headers, content=b"{}")
            assert busy.status_code == 503
            assert (await first).status_code == 408
            assert (
                await client.post("/webhooks/github", headers=headers, content=b"{}")
            ).status_code == 202
    finally:
        store.close()


def test_setup_routes_are_hidden_when_disabled(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    app = app_module.create_app(configured_settings(), github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        assert client.get("/setup").status_code == 404
        assert client.get("/setup/callback?code=test&state=test").status_code == 404


def test_setup_manifest_flow_is_no_store_and_escapes_credentials(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    settings = Settings(
        _env_file=None,
        environment="test",
        github_app_id=123,
        github_private_key="not-used-by-injected-client",
        github_webhook_secret="webhook-secret",
        worker_enabled=False,
        reconcile_enabled=False,
        setup_enabled=True,
        setup_state_secret="setup-state-secret-at-least-32-bytes-long",
        public_url="https://extra-codeowners.example.com",
    )
    monkeypatch.setattr(
        ManifestService,
        "exchange",
        AsyncMock(return_value={"id": 1, "pem": "<private>", "webhook_secret": "secret"}),
    )
    app = app_module.create_app(settings, github=StubGitHub(), store=store)  # type: ignore[arg-type]

    with TestClient(app) as client:
        setup = client.get("/setup?organization=example")
        callback = client.get("/setup/callback?code=code&state=state")
        complete = client.get("/setup/complete")

    assert setup.status_code == 200
    assert setup.headers["cache-control"].startswith("no-store")
    assert "organizations/example/settings/apps/new" in setup.text
    assert callback.status_code == 200
    assert "&lt;private&gt;" in callback.text
    assert complete.status_code == 404


def test_readiness_fails_without_github_credentials(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'app.db'}")
    settings = Settings(
        _env_file=None,
        environment="test",
    )
    app = app_module.create_app(settings, store=store)

    with TestClient(app) as client:
        live = client.get("/health/live")
        ready = client.get("/health/ready")

    assert live.status_code == 200
    assert live.headers["cache-control"] == "no-store, max-age=0"
    assert live.json() == {
        "status": "alive",
        "worker_enabled": True,
        "reconciler_enabled": True,
        "worker": True,
        "reconciler": True,
    }
    assert ready.status_code == 503
    assert ready.headers["cache-control"] == "no-store, max-age=0"
    assert ready.json() == {
        "status": "not_ready",
        "github_credentials": False,
        "setup_bootstrap": False,
        "database": True,
        "worker_enabled": True,
        "reconciler_enabled": True,
        "worker": False,
        "reconciler": False,
    }


def test_setup_bootstrap_is_ready_without_github_credentials(tmp_path: Path) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'setup-bootstrap.db'}")
    settings = Settings(
        _env_file=None,
        environment="test",
        setup_enabled=True,
        setup_state_secret="setup-state-secret-at-least-32-bytes-long",
        public_url="https://extra-codeowners.example.com",
    )
    app = app_module.create_app(settings, store=store)

    with TestClient(app) as client:
        ready = client.get("/health/ready")
        setup = client.get("/setup?organization=example")

    assert ready.status_code == 200
    assert ready.json() == {
        "status": "ready",
        "github_credentials": False,
        "setup_bootstrap": True,
        "database": True,
        "worker_enabled": True,
        "reconciler_enabled": True,
        "worker": True,
        "reconciler": True,
    }
    assert setup.status_code == 200


def test_authenticated_client_does_not_replace_missing_webhook_credentials(
    tmp_path: Path,
) -> None:
    store = migrated_store(f"sqlite:///{tmp_path / 'missing-webhook-credentials.db'}")
    settings = Settings(
        _env_file=None,
        environment="test",
        worker_enabled=False,
        reconcile_enabled=False,
    )
    app = app_module.create_app(
        settings,
        github=StubGitHub(),  # type: ignore[arg-type]
        store=store,
    )

    with TestClient(app) as client:
        ready = client.get("/health/ready")

    assert ready.status_code == 503
    assert ready.json()["github_credentials"] is False
