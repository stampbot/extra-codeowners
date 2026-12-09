import asyncio
import gzip
import json
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode
from pydantic import ValidationError

from extra_codeowners.dco import (
    MAX_PULL_COMMITS,
    GitHubActor,
    PullRequestSnapshot,
    RepositoryIdentity,
)
from extra_codeowners.github import (
    MAX_JSON_RESPONSE_DEPTH,
    PENDING_CHECK_EXTERNAL_ID_PREFIX,
    GitHubAPIError,
    GitHubClient,
    GitHubError,
    GitHubOperationStoppedError,
    GitHubRateLimitError,
    InstallationRepositoriesChangedError,
    PullRequestTooLargeError,
)
from extra_codeowners.metrics import GITHUB_PAGINATION_ENDPOINT_MISMATCHES
from extra_codeowners.tracing import Tracing


def token_response() -> dict[str, str]:
    return {
        "token": "installation-token",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }


def pull_listing_record(
    number: int,
    state: str | None = "open",
    updated_at: str | None = "now",
    *,
    head: bool = True,
    base: bool = True,
) -> dict[str, Any]:
    record: dict[str, Any] = {"number": number, "state": state}
    if updated_at is not None:
        record["updated_at"] = updated_at
    if head:
        record["head"] = {"sha": "a" * 40}
    if base:
        record["base"] = {"ref": "main"}
    return record


def unexpected_request(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"unexpected request: {request.method} {request.url}")


def pagination_response(
    *links: str,
    request_url: str = "https://api.github.com/app/installations?per_page=100&page=1",
) -> httpx.Response:
    """Build a response with an exact request URL and one or more Link fields."""
    return httpx.Response(
        200,
        request=httpx.Request("GET", request_url),
        headers=[("Link", link) for link in links],
    )


class TrackingStream(httpx.AsyncByteStream):
    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks
        self.chunks_read = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            self.chunks_read += 1
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def commit_sha(number: int) -> str:
    return f"{number:040x}"


@pytest.mark.asyncio
@pytest.mark.parametrize("entry_kind", ["regular", "missing", "unsupported", "incomplete"])
async def test_read_approval_policy_requires_regular_git_entries(
    private_key: str, entry_kind: str
) -> None:
    # Verifies XCO-001 and XCO-003 against immutable policy input.
    revision, root, directory, blob = (commit_sha(number) for number in range(1, 5))
    entries = (
        []
        if entry_kind == "missing"
        else [
            {
                "path": "extra-codeowners.toml",
                "type": "blob",
                "mode": "120000" if entry_kind == "unsupported" else "100644",
                "sha": blob,
            }
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if path.endswith(f"/git/commits/{revision}"):
            return httpx.Response(200, json={"sha": revision, "tree": {"sha": root}})
        if path.endswith(f"/git/trees/{root}"):
            tree = [{"path": ".github", "type": "tree", "mode": "040000", "sha": directory}]
            return httpx.Response(200, json={"sha": root, "truncated": False, "tree": tree})
        if path.endswith(f"/git/trees/{directory}"):
            return httpx.Response(
                200,
                json={"sha": directory, "truncated": entry_kind == "incomplete", "tree": entries},
            )
        if entry_kind == "regular" and path.endswith("/contents/.github/extra-codeowners.toml"):
            assert request.url.params["ref"] == revision
            return httpx.Response(200, text="schema_version = 1\n")
        return unexpected_request(request)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    async def read_policy() -> str | None:
        return await client.get_regular_file_text(
            2, "example/project", ".github/extra-codeowners.toml", ref=revision
        )

    try:
        if entry_kind in {"unsupported", "incomplete"}:
            with pytest.raises(GitHubError, match=r"regular files|Git object type"):
                await read_policy()
        else:
            assert await read_policy() == (
                "schema_version = 1\n" if entry_kind == "regular" else None
            )
    finally:
        await client.close()


def dco_pull_snapshot(
    *,
    count: int = 1,
    base_sha: str = commit_sha(10_000),
    head_sha: str = commit_sha(1),
    head_repository: RepositoryIdentity | None = None,
) -> PullRequestSnapshot:
    repository = RepositoryIdentity(id=100, full_name="example/project")
    return PullRequestSnapshot(
        number=7,
        state="open",
        repository=repository,
        base_repository=repository,
        base_ref="main",
        base_sha=base_sha,
        head_repository=head_repository or repository,
        head_ref="feature/dco",
        head_sha=head_sha,
        author=GitHubActor(login="contributor", id=200, type="User"),
        commit_count=count,
    )


def graphql_pull_page(
    pull: PullRequestSnapshot,
    shas: list[str],
    *,
    total_count: object | None = None,
    has_next_page: object = False,
    end_cursor: object = "final-cursor",
) -> dict[str, object]:
    return {
        "data": {
            "repository": {
                "databaseId": pull.repository.id,
                "nameWithOwner": pull.repository.full_name,
                "pullRequest": {
                    "number": pull.number,
                    "state": pull.state.upper(),
                    "baseRefName": pull.base_ref,
                    "baseRefOid": pull.base_sha,
                    "baseRepository": {
                        "databaseId": pull.base_repository.id,
                        "nameWithOwner": pull.base_repository.full_name,
                    },
                    "headRefName": pull.head_ref,
                    "headRefOid": pull.head_sha,
                    "headRepository": {
                        "databaseId": pull.head_repository.id,
                        "nameWithOwner": pull.head_repository.full_name,
                    },
                    "commits": {
                        "totalCount": (pull.commit_count if total_count is None else total_count),
                        "nodes": [{"id": f"PRC_{sha}", "commit": {"oid": sha}} for sha in shas],
                        "pageInfo": {
                            "hasNextPage": has_next_page,
                            "endCursor": end_cursor,
                        },
                    },
                },
            }
        }
    }


def graphql_commit_detail(
    pull: PullRequestSnapshot,
    sha: str,
    *,
    message: str = "test: change\n\nSigned-off-by: Contributor <contributor@example.com>",
    parents: list[str] | None = None,
) -> dict[str, object]:
    node_id = f"PRC_{sha}"
    parent_shas = parents if parents is not None else [pull.base_sha]
    return {
        "data": {
            "node": {
                "__typename": "PullRequestCommit",
                "id": node_id,
                "pullRequest": {
                    "number": pull.number,
                    "state": pull.state.upper(),
                    "baseRefName": pull.base_ref,
                    "baseRefOid": pull.base_sha,
                    "baseRepository": {
                        "databaseId": pull.base_repository.id,
                        "nameWithOwner": pull.base_repository.full_name,
                    },
                    "headRefName": pull.head_ref,
                    "headRefOid": pull.head_sha,
                    "headRepository": {
                        "databaseId": pull.head_repository.id,
                        "nameWithOwner": pull.head_repository.full_name,
                    },
                    "repository": {
                        "databaseId": pull.repository.id,
                        "nameWithOwner": pull.repository.full_name,
                    },
                },
                "commit": {
                    "oid": sha,
                    "parents": {
                        "totalCount": len(parent_shas),
                        "nodes": [{"oid": parent} for parent in parent_shas],
                        "pageInfo": {"hasNextPage": False, "endCursor": "parent-cursor"},
                    },
                    "message": message,
                    "author": {
                        "name": "Contributor",
                        "email": "contributor@example.com",
                        "user": {"login": "contributor", "databaseId": 200},
                    },
                    "committer": {
                        "name": "Contributor",
                        "email": "contributor@example.com",
                        "user": {"login": "contributor", "databaseId": 200},
                    },
                    "signature": None,
                },
            }
        }
    }


@pytest.mark.asyncio
async def test_app_identity_probe_requires_the_exact_numeric_app_id(
    private_key: str,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"id": 1})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    await client.verify_app_identity()
    await client.close()

    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert requests[0].url.path == "/app"
    authorization = requests[0].headers["authorization"]
    assert authorization.startswith("Bearer ")
    key = serialization.load_pem_private_key(private_key.encode(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    claims = jwt.decode(
        authorization.removeprefix("Bearer "), key.public_key(), algorithms=["RS256"], issuer="1"
    )
    assert claims["exp"] - claims["iat"] == 600


@pytest.mark.asyncio
async def test_github_request_trace_uses_a_safe_operation_name(private_key: str) -> None:
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )
    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"id": 1})),
        tracing=tracing,
    )

    await client.verify_app_identity()
    await client.close()
    tracing.shutdown()

    [span] = exporter.get_finished_spans()
    assert span.name == "github.request"
    assert span.attributes is not None
    assert span.attributes["github.operation"] == "app.identity"
    assert span.attributes["github.authentication"] == "app"
    assert span.attributes["http.request.method"] == "GET"
    assert "github.path" not in span.attributes


@pytest.mark.asyncio
async def test_non_streaming_github_http_errors_mark_the_trace_as_failed(private_key: str) -> None:
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )
    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(
            lambda _: httpx.Response(503, json={"message": "temporarily unavailable"})
        ),
        tracing=tracing,
    )

    with pytest.raises(GitHubAPIError):
        await client.verify_app_identity()
    await client.close()
    tracing.shutdown()

    [span] = exporter.get_finished_spans()
    assert span.status.status_code is StatusCode.ERROR
    assert span.status.description == "HTTP 503"


@pytest.mark.asyncio
async def test_expected_content_not_found_does_not_mark_a_trace_as_failed(private_key: str) -> None:
    exporter = InMemorySpanExporter()
    tracing = Tracing(
        enabled=True,
        endpoint="http://tempo.example.test/v1/traces",
        sample_ratio=1,
        processor=SimpleSpanProcessor(exporter),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(handler),
        tracing=tracing,
    )

    assert await client.get_file_text(2, "private/project", ".github/extra-codeowners.toml") is None
    await client.close()
    tracing.shutdown()

    content_span = next(
        span for span in exporter.get_finished_spans() if span.name == "github.stream_request"
    )
    assert content_span.status.status_code is StatusCode.UNSET


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [{"id": 2}, {"id": "1"}, {"id": True}, {}],
    ids=["wrong-id", "string-id", "boolean-id", "missing-id"],
)
async def test_app_identity_probe_fails_closed_for_an_unexpected_identity(
    private_key: str,
    payload: dict[str, object],
) -> None:
    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=payload)),
    )

    with pytest.raises(GitHubError, match="does not match"):
        await client.verify_app_identity()
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [401, 403, 503])
async def test_app_identity_probe_propagates_revoked_or_unavailable_credentials(
    private_key: str,
    status_code: int,
) -> None:
    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(
            lambda _: httpx.Response(status_code, json={"message": "unavailable"})
        ),
    )

    with pytest.raises(GitHubAPIError) as captured:
        await client.verify_app_identity()
    await client.close()

    assert captured.value.status_code == status_code


@pytest.mark.asyncio
async def test_reads_raw_content_at_exact_ref(private_key: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.headers["accept"] == "application/vnd.github.raw+json"
        return httpx.Response(200, content=b"enabled = true\n")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    content = await client.get_file_text(
        2, "example/project", ".github/extra-codeowners.toml", ref="base-sha"
    )
    await client.close()

    assert content == "enabled = true\n"
    assert requests[-1].url.params["ref"] == "base-sha"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "payload", "expected"),
    [
        (200, {"id": 2}, True),
        (200, {"id": 3}, False),
        (404, {"message": "Not Found"}, False),
    ],
    ids=["selected", "different-installation", "not-selected"],
)
async def test_installation_repository_membership_uses_app_installation_scope(
    private_key: str,
    status_code: int,
    payload: dict[str, int | str],
    expected: bool,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.path == "/repos/example/.github/installation"
        assert request.headers["authorization"].startswith("Bearer ey")
        return httpx.Response(status_code, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert (
        await client.installation_includes_repository(
            2,
            "example/.github",
            authority_generation=3,
        )
        is expected
    )
    await client.close()

    assert requests[-1].headers["accept"] == "application/vnd.github+json"
    assert len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [{}, {"id": 0}, {"id": -1}, {"id": True}])
async def test_installation_repository_membership_rejects_malformed_response(
    private_key: str,
    payload: dict[str, object],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubError, match="omitted its integer ID"):
        await client.installation_includes_repository(
            2,
            "example/.github",
            authority_generation=3,
        )
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_membership_cache_uses_authority_generation(
    private_key: str,
) -> None:
    requests: list[httpx.Request] = []
    responses = iter(({"id": 2}, {"id": 3}))

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=next(responses))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert await client.installation_includes_repository(
        2,
        "example/.github",
        authority_generation=7,
    )
    assert await client.installation_includes_repository(
        2,
        "example/.github",
        authority_generation=7,
    )
    assert not await client.installation_includes_repository(
        2,
        "example/.github",
        authority_generation=8,
    )
    await client.close()

    # A durable authority event advances the generation, invalidating the
    # process-local cache on every replica's next claimed job. The ordinary
    # hot path makes one App-authenticated request, not one per PR.
    assert len(requests) == 2


@pytest.mark.asyncio
async def test_installation_repository_membership_refresh_bypasses_a_warm_cache(
    private_key: str,
) -> None:
    responses = iter(({"id": 2}, {"id": 3}))
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.url.path == "/repos/example/project/installation"
        return httpx.Response(200, json=next(responses))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.installation_includes_repository(2, "example/project")
    assert await client.installation_includes_repository(2, "example/project")
    assert calls == 1
    assert not await client.installation_includes_repository(2, "example/project", refresh=True)
    assert calls == 2
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_membership_redirect_is_unavailable(
    private_key: str,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.path == "/repos/example/.github/installation"
        return httpx.Response(
            301,
            headers={"Location": "https://api.github.com/repos/example/policy/installation"},
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert (
        await client.installation_includes_repository(
            2,
            "example/.github",
            authority_generation=3,
        )
        is False
    )
    await client.close()

    # Do not follow a renamed route to a policy source the configuration did
    # not name.
    assert len(requests) == 1


@pytest.mark.asyncio
async def test_raw_content_enforces_caller_limit(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, content=b"12345")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubError, match="4-byte file limit"):
        await client.get_file_text(2, "example/project", "policy", max_bytes=4)
    await client.close()


@pytest.mark.asyncio
async def test_raw_content_rejects_declared_oversize_before_streaming(
    private_key: str,
) -> None:
    stream = TrackingStream(b"12345")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, headers={"Content-Length": "5"}, stream=stream)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="4-byte file limit"):
        await client.get_file_text(2, "example/project", "policy", max_bytes=4)
    await client.close()

    assert stream.chunks_read == 0
    assert stream.closed is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [{}, {"Transfer-Encoding": "chunked"}],
    ids=["no-content-length", "chunked"],
)
async def test_raw_content_caps_undeclared_streams(
    private_key: str,
    headers: dict[str, str],
) -> None:
    stream = TrackingStream(b"12", b"345")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, headers=headers, stream=stream)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="4-byte file limit"):
        await client.get_file_text(2, "example/project", "policy", max_bytes=4)
    await client.close()

    assert stream.chunks_read == 2
    assert stream.closed is True


@pytest.mark.asyncio
async def test_raw_content_tolerates_malformed_length_and_enforces_stream_limit(
    private_key: str,
) -> None:
    stream = TrackingStream(b"1234", b"5")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            headers={"Content-Length": "not-a-number"},
            stream=stream,
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="4-byte file limit"):
        await client.get_file_text(2, "example/project", "policy", max_bytes=4)
    await client.close()

    assert stream.chunks_read == 2
    assert stream.closed is True


@pytest.mark.asyncio
async def test_raw_content_accepts_malformed_length_with_bounded_body(
    private_key: str,
) -> None:
    stream = TrackingStream(b"1234")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            headers={"Content-Length": "not-a-number"},
            stream=stream,
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.get_file_text(2, "example/project", "policy", max_bytes=4) == "1234"
    await client.close()

    assert stream.chunks_read == 1
    assert stream.closed is True


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", (False, True))
async def test_response_readers_refresh_rejected_installation_token(
    private_key: str, streaming: bool
) -> None:
    token_calls = 0
    content_calls = 0
    rejected = TrackingStream(b'{"message":"Bad credentials"}')

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls, content_calls
        if request.url.path.endswith("/access_tokens"):
            token_calls += 1
            return httpx.Response(
                201,
                json={
                    "token": f"installation-token-{token_calls}",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        content_calls += 1
        if request.headers["authorization"] == "Bearer installation-token-1":
            return httpx.Response(401, stream=rejected)
        return httpx.Response(200, stream=TrackingStream(b'{"state":"open"}'))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    if streaming:
        assert await client.get_file_text(2, "example/project", "policy") == '{"state":"open"}'
    else:
        assert await client.get_pull(2, "example/project", 3) == {"state": "open"}
    await client.close()

    assert token_calls == 2
    assert content_calls == 2
    assert rejected.closed is True


@pytest.mark.asyncio
async def test_raw_content_reads_only_bounded_error_prefix(private_key: str) -> None:
    stream = TrackingStream(b"deny", b"unread error detail")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(500, stream=stream)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="returned 500: deny"):
        await client.get_file_text(2, "example/project", "policy", max_bytes=4)
    await client.close()

    assert stream.chunks_read == 1
    assert stream.closed is True


@pytest.mark.asyncio
async def test_raw_content_does_not_decode_bounded_error_prefix_twice(private_key: str) -> None:
    compressed = gzip.compress(b'{"message":"compressed denial"}')

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            500,
            headers={"Content-Encoding": "gzip"},
            stream=TrackingStream(compressed),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="compressed denial"):
        await client.get_file_text(2, "example/project", "policy")
    await client.close()


@pytest.mark.asyncio
async def test_content_path_url_delimiters_are_percent_encoded(private_key: str) -> None:
    observed_path = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal observed_path
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        observed_path = request.url.raw_path.decode()
        return httpx.Response(200, content=b"enabled = true\n")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    await client.get_file_text(2, "example/project", ".github/a #100%.toml")
    await client.close()

    assert observed_path.endswith("/.github/a%20%23100%25.toml")


@pytest.mark.asyncio
async def test_pull_files_fail_closed_at_github_cap(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        page = int(request.url.params["page"])
        if page > 30:
            return httpx.Response(200, json=[])
        start = (page - 1) * 100
        return httpx.Response(
            200,
            json=[
                {"filename": f"files/{index}", "status": "modified"}
                for index in range(start, start + 100)
            ],
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(PullRequestTooLargeError, match="3,000-file"):
        await client.get_pull_files(2, "example/project", 3)
    await client.close()


@pytest.mark.asyncio
async def test_check_run_is_created_for_current_app(private_key: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(200, json={"total_count": 0, "check_runs": []})
        return httpx.Response(201, json={"id": 99})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    check_id = await client.upsert_check_run(
        2,
        "example/project",
        "a" * 40,
        "Extra CODEOWNERS / approval",
        conclusion="success",
        title="Satisfied",
        summary="All owner sets are satisfied.",
    )
    await client.close()

    assert check_id == 99
    create = requests[-1]
    assert create.method == "POST"
    assert json.loads(create.content)["conclusion"] == "success"


@pytest.mark.asyncio
async def test_completed_check_can_offer_a_re_evaluation_action(private_key: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(200, json={"total_count": 0, "check_runs": []})
        return httpx.Response(201, json={"id": 99})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    await client.upsert_check_run(
        2,
        "example/project",
        "a" * 40,
        "Extra CODEOWNERS / approval",
        conclusion="failure",
        title="Approval required",
        summary="An approval is missing.",
        include_re_evaluate_action=True,
    )
    await client.close()

    payload = json.loads(requests[-1].content)
    assert payload["actions"] == [
        {
            "label": "Re-evaluate",
            "description": "Evaluate current approvals again",
            "identifier": "re-evaluate",
        }
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["queued", "in_progress"])
async def test_existing_check_is_made_explicitly_failing_for_pending_work(
    private_key: str, status: str
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(
                200,
                json={"check_runs": [{"id": 77, "name": "check", "app": {"id": 1}}]},
            )
        return httpx.Response(200, json={"id": 77, **json.loads(request.content)})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    await client.upsert_check_run(
        2,
        "example/project",
        "a" * 40,
        "check",
        status=status,
        title="Evaluating",
        summary="Approval blocked",
    )
    await client.close()

    payload = json.loads(requests[-1].content)
    assert payload["status"] == "completed"
    assert payload["conclusion"] == "failure"
    assert "completed_at" in payload
    assert "started_at" not in payload


# Verifies XCO-017.
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("difference", "patched"),
    [
        ({}, False),
        ({"output": {"title": "Satisfied", "summary": "All set.", "text": None}}, False),
        ({"conclusion": "failure"}, True),
        ({"external_id": "extra-codeowners:pending:example/project#3@" + "a" * 40}, True),
        ({"output": {"title": "Evaluating", "summary": "All set.", "text": ""}}, True),
        ({"output": {"title": "Satisfied", "summary": "All set.", "text": "stale"}}, True),
        ({"details_url": "https://example.test/other"}, True),
        ({"status": "in_progress", "conclusion": None}, True),
    ],
)
async def test_unchanged_completed_check_is_not_rewritten(
    private_key: str, difference: dict[str, Any], patched: bool
) -> None:
    requests: list[httpx.Request] = []
    existing = {
        "id": 77,
        "name": "check",
        "app": {"id": 1},
        "status": "completed",
        "conclusion": "success",
        "external_id": "example/project#3@" + "a" * 40,
        "details_url": "https://example.test/pull/3",
        "output": {"title": "Satisfied", "summary": "All set.", "text": ""},
        **difference,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(200, json={"check_runs": [existing]})
        return httpx.Response(200, json={"id": 77, **json.loads(request.content)})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    check_id = await client.upsert_check_run(
        2,
        "example/project",
        "a" * 40,
        "check",
        conclusion="success",
        title="Satisfied",
        summary="All set.",
        details_url="https://example.test/pull/3",
        external_id="example/project#3@" + "a" * 40,
        skip_if_unchanged=True,
    )
    await client.close()

    assert check_id == 77
    assert any(request.method == "PATCH" for request in requests) is patched


@pytest.mark.asyncio
async def test_only_completed_results_can_skip_an_unchanged_check(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError, match="only completed"):
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            status="in_progress",
            title="Evaluating",
            summary="Approval blocked",
            skip_if_unchanged=True,
        )
    await client.close()


def test_invalid_private_key_is_rejected_at_startup() -> None:
    with pytest.raises(ValueError, match="valid unencrypted PEM"):
        GitHubClient(1, "not-a-private-key")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["queued", "in_progress"])
async def test_new_pending_check_confirms_pending_state(private_key: str, status: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(200, json={"check_runs": []})
        assert request.method == "POST"
        payload = json.loads(request.content)
        assert payload["status"] == status
        assert "conclusion" not in payload
        return httpx.Response(201, json={"id": 99, "conclusion": None, **payload})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert (
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            status=status,
            title="Pending",
            summary="Waiting",
        )
        == 99
    )
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["reset", "update", "create"])
@pytest.mark.parametrize(
    "response_state",
    [
        {},
        {"status": "completed", "conclusion": "success"},
        {"status": "completed", "conclusion": "neutral"},
        {"status": "completed", "conclusion": "skipped"},
        {"status": "completed", "conclusion": None},
        {"status": "in_progress", "conclusion": "success"},
    ],
)
async def test_pending_write_rejects_unconfirmed_blocking_state(
    private_key: str, operation: str, response_state: dict[str, str | None]
) -> None:
    writes: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            checks = (
                [] if operation == "create" else [{"id": 99, "name": "check", "app": {"id": 1}}]
            )
            return httpx.Response(200, json={"check_runs": checks})
        writes.append(request.method)
        return httpx.Response(200, json={"id": 99, **response_state})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="did not confirm the requested blocking state"):
        if operation == "reset":
            await client.reset_check_run(
                2, "example/project", 99, "check", title="Pending", summary="Waiting"
            )
        else:
            await client.upsert_check_run(
                2,
                "example/project",
                "a" * 40,
                "check",
                status="in_progress",
                title="Pending",
                summary="Waiting",
            )
    assert writes == ["POST" if operation == "create" else "PATCH"]
    await client.close()


def test_api_error_truncates_json_message() -> None:
    """A structured API error must not bypass the diagnostic-size limit."""

    response = httpx.Response(500, json={"message": "x" * 1001})

    assert GitHubClient._response_message(response) == "x" * 1000


@pytest.mark.parametrize("retry_after", ["INF", "-INF", "NAN"])
def test_non_finite_retry_after_uses_bounded_default(retry_after: str) -> None:
    response = httpx.Response(429, headers={"Retry-After": retry_after})

    assert GitHubClient._retry_delay(response, "rate limit") == 60


@pytest.mark.asyncio
async def test_installation_token_is_downscoped_without_status_write(private_key: str) -> None:
    token_request: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            token_request.update(json.loads(request.content))
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"state": "open"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    await client.get_pull(2, "example/project", 3)
    await client.close()

    assert token_request["permissions"] == {
        "checks": "write",
        "contents": "read",
        "members": "read",
        "pull_requests": "read",
    }


@pytest.mark.asyncio
async def test_codeowners_validation_404_fails_closed(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="404"):
        await client.get_codeowners_errors(2, "example/project", "base")
    await client.close()


@pytest.mark.asyncio
async def test_read_helpers_share_installation_token_and_validate_shapes(private_key: str) -> None:
    token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        path = request.url.path
        if path.endswith("/access_tokens"):
            token_calls += 1
            return httpx.Response(201, json=token_response())
        if path == "/repos/example/project/pulls/3/reviews":
            return httpx.Response(200, json=[{"id": 1}])
        if path == "/repos/example/project/codeowners/errors":
            return httpx.Response(200, json={"errors": [{"line": 2, "message": "Invalid owner"}]})
        if path.endswith("/memberships/octocat"):
            return httpx.Response(200, json={"state": "active"})
        if path.endswith("/collaborators/octocat/permission"):
            return httpx.Response(200, json={"permission": "write"})
        if path == "/orgs/example/teams/platform":
            return httpx.Response(200, json={"privacy": "closed"})
        if path == "/orgs/example/teams/platform/repos/example/project":
            return httpx.Response(200, json={"permissions": {"push": True}})
        if path.endswith("/contents/missing"):
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(500, json={"message": "unexpected route"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert await client.get_reviews(2, "example/project", 3) == [{"id": 1}]
    assert await client.get_codeowners_errors(2, "example/project", "base") == [
        {"line": 2, "message": "Invalid owner"}
    ]
    assert await client.team_member(2, "example", "platform", "octocat") is True
    assert await client.user_can_own_repository(2, "example/project", "octocat") is True
    assert await client.team_can_own_repository(2, "example", "platform", "example/project") is True
    assert await client.get_file_text(2, "example/project", "missing") is None
    await client.close()

    assert token_calls == 1


@pytest.mark.asyncio
async def test_get_user_uses_the_installation_token_and_escapes_bot_login(
    private_key: str,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.url.raw_path == b"/users/stampbot%5Bbot%5D"
        assert request.headers["authorization"] == "Bearer installation-token"
        return httpx.Response(
            200,
            json={"id": 262871904, "login": "stampbot[bot]", "type": "Bot"},
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    first = await client.get_user(2, "stampbot[bot]")
    first["id"] = 0
    assert await client.get_user(2, "stampbot[bot]") == {
        "id": 262871904,
        "login": "stampbot[bot]",
        "type": "Bot",
    }
    await client.close()

    assert sum(request.url.raw_path == b"/users/stampbot%5Bbot%5D" for request in requests) == 2


@pytest.mark.asyncio
async def test_api_errors_expose_status_without_leaking_headers(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(403, json={"message": "rate limit exceeded"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubAPIError, match="403: rate limit exceeded") as caught:
        await client.get_pull(2, "example/project", 3)
    await client.close()

    assert caught.value.status_code == 403


@pytest.mark.asyncio
async def test_get_repository_uses_installation_authenticated_metadata(private_key: str) -> None:
    metadata = {"full_name": "example/project", "archived": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/2/access_tokens":
            return httpx.Response(201, json=token_response())
        assert request.method == "GET" and request.url.path == "/repos/example/project"
        assert request.headers["authorization"] == "Bearer installation-token"
        return httpx.Response(200, json=metadata)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.get_repository(2, "example/project") == metadata
    await client.close()


@pytest.mark.asyncio
async def test_rejected_cached_installation_token_is_refreshed_once(private_key: str) -> None:
    token_calls = 0
    api_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls, api_calls
        if request.url.path.endswith("/access_tokens"):
            token_calls += 1
            return httpx.Response(
                201,
                json={
                    "token": f"installation-token-{token_calls}",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        api_calls += 1
        if request.headers["authorization"] == "Bearer installation-token-1":
            return httpx.Response(401, json={"message": "Bad credentials"})
        return httpx.Response(200, json={"state": "open"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert await client.get_pull(2, "example/project", 3) == {"state": "open"}
    await client.close()

    assert token_calls == 2
    assert api_calls == 2


@pytest.mark.asyncio
async def test_rate_limit_response_carries_provider_retry_delay(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            429,
            headers={"Retry-After": "37"},
            json={"message": "secondary rate limit"},
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubRateLimitError) as caught:
        await client.get_pull(2, "example/project", 3)
    await client.close()

    assert caught.value.retry_after_seconds == 37
    assert caught.value.global_scope is True


@pytest.mark.asyncio
async def test_app_token_primary_rate_limit_uses_the_global_circuit(private_key: str) -> None:
    reset = int(datetime.now(UTC).timestamp()) + 300

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(
                403,
                headers={
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset),
                },
                json={"message": "API rate limit exceeded"},
            )
        raise AssertionError("an App-token rate limit must stop before an installation call")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    with pytest.raises(GitHubRateLimitError) as caught:
        await client.get_pull(2, "example/project", 3)
    await client.close()

    assert caught.value.global_scope is True
    assert 290 <= caught.value.retry_after_seconds <= 300


@pytest.mark.asyncio
async def test_existing_check_run_is_updated(private_key: str) -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(
                200,
                json={"check_runs": [{"id": 77, "name": "check", "app": {"id": 1}}]},
            )
        return httpx.Response(200, json={"id": 77})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    head_sha = "c" * 40

    check_id = await client.upsert_check_run(
        2,
        "example/project",
        head_sha,
        "check",
        conclusion="failure",
        title="Approval required",
        summary="Missing approval",
        external_id=f"project@{head_sha}",
    )
    await client.close()

    assert check_id == 77
    assert methods[-1] == "PATCH"


@pytest.mark.asyncio
async def test_reconciliation_list_endpoints_paginate(private_key: str) -> None:
    installation_pages: list[int] = []
    pull_pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if path == "/app/installations":
            page = int(request.url.params["page"])
            installation_pages.append(page)
            return httpx.Response(
                200,
                json=(
                    [{"id": index + 1, "suspended_at": None} for index in range(100)]
                    if page == 1
                    else [{"id": 101, "suspended_at": None}]
                ),
            )
        if path == "/installation/repositories":
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "repositories": [{"full_name": "example/project"}],
                },
            )
        if path == "/repos/example/project/pulls":
            page = int(request.url.params["page"])
            pull_pages.append(page)
            return httpx.Response(
                200,
                json=(
                    [{"number": index + 1} for index in range(100)]
                    if page == 1
                    else [{"number": 101}]
                ),
            )
        return httpx.Response(404)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert len(await client.list_installations()) == 101
    assert installation_pages == [1, 2]
    assert await client.list_installation_repositories(2) == [{"full_name": "example/project"}]
    assert len(await client.list_open_pulls(2, "example/project")) == 101
    assert pull_pages == [1, 2]
    await client.close()


@pytest.mark.asyncio
async def test_reconciliation_list_endpoints_honor_short_pages_with_next_links(
    private_key: str,
) -> None:
    requested: list[tuple[str, int]] = []

    def response_with_next(
        request: httpx.Request,
        payload: object,
    ) -> httpx.Response:
        return httpx.Response(
            200,
            json=payload,
            headers={"Link": f'<{request.url.copy_set_param("page", "2")}>; rel="next"'},
        )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        page = int(request.url.params["page"])
        requested.append((path, page))
        payload: object
        if path == "/app/installations":
            payload = [{"id": page, "suspended_at": None}]
            return (
                response_with_next(request, payload)
                if page == 1
                else httpx.Response(200, json=payload)
            )
        if path == "/installation/repositories":
            payload = {
                "total_count": 101,
                "repositories": (
                    [{"full_name": f"example/project-{index}"} for index in range(100)]
                    if page == 1
                    else [{"full_name": "example/project-final"}]
                ),
            }
            return (
                response_with_next(request, payload)
                if page == 1
                else httpx.Response(200, json=payload)
            )
        if path == "/repos/example/project/pulls":
            payload = [{"number": page}]
            return (
                response_with_next(request, payload)
                if page == 1
                else httpx.Response(200, json=payload)
            )
        return httpx.Response(404)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))

    assert len(await client.list_installations()) == 2
    assert len(await client.list_installation_repositories(2)) == 101
    assert len(await client.list_open_pulls(2, "example/project")) == 2
    await client.close()

    assert requested == [
        ("/app/installations", 1),
        ("/app/installations", 2),
        ("/installation/repositories", 1),
        ("/installation/repositories", 2),
        ("/repos/example/project/pulls", 1),
        ("/repos/example/project/pulls", 2),
    ]


@pytest.mark.asyncio
async def test_stable_pull_listing_keeps_created_order_across_state_and_update_changes(
    private_key: str,
) -> None:
    requested: list[tuple[str, str, str, str]] = []
    listing = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal listing
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.url.path != "/repos/example/project/pulls":
            return unexpected_request(request)
        requested.append(
            (
                request.url.params["state"],
                request.url.params["sort"],
                request.url.params["direction"],
                request.url.params["page"],
            )
        )
        page = int(request.url.params["page"])
        if page == 1:
            listing += 1
        snapshots = (
            {
                1: [
                    pull_listing_record(1, "closed", "2026-01-01"),
                    pull_listing_record(2, "open", "2026-01-02"),
                ],
                2: [
                    pull_listing_record(3, "open", "2026-01-03"),
                    pull_listing_record(4, "closed", "2026-01-04"),
                ],
            },
            {
                1: [
                    pull_listing_record(1, "open", "2026-02-01"),
                    pull_listing_record(2, "open", "2026-02-02"),
                ],
                2: [
                    pull_listing_record(3, "closed", "2026-02-03"),
                    pull_listing_record(4, "open", "2026-02-04"),
                ],
            },
        )
        response = httpx.Response(200, json=snapshots[listing - 1][page])
        if page == 1:
            response.headers["Link"] = f'<{request.url.copy_set_param("page", "2")}>; rel="next"'
        return response

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        first = await client.list_open_pulls(2, "example/project", stable=True)
        second = await client.list_open_pulls(2, "example/project", stable=True)
    finally:
        await client.close()

    assert [pull["number"] for pull in first] == [2, 3]
    # PR 1 reopening and PR 4 reopening change only their state/update fields;
    # neither can move an existing PR to another created-order page.
    assert [pull["number"] for pull in second] == [1, 2, 4]
    assert requested == [
        ("all", "created", "asc", "1"),
        ("all", "created", "asc", "2"),
        ("all", "created", "asc", "1"),
        ("all", "created", "asc", "2"),
    ]


@pytest.mark.asyncio
async def test_stable_pull_listing_continues_after_full_closed_page_without_link(
    private_key: str,
) -> None:
    pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.url.path != "/repos/example/project/pulls":
            return unexpected_request(request)
        page = int(request.url.params["page"])
        pages.append(page)
        return httpx.Response(
            200,
            json=(
                [pull_listing_record(number, "closed") for number in range(1, 101)]
                if page == 1
                else [pull_listing_record(101)]
            ),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        pulls = await client.list_open_pulls(2, "example/project", stable=True)
    finally:
        await client.close()

    assert pages == [1, 2]
    assert [pull["number"] for pull in pulls] == [101]


@pytest.mark.asyncio
async def test_authority_pull_page_resumes_at_requested_page_and_number(
    private_key: str,
) -> None:
    requests: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests.append(request.url)
        return httpx.Response(
            200,
            json=[
                pull_listing_record(101, "open"),
                pull_listing_record(102, "closed"),
            ],
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        page = await client.list_authority_pull_page(2, "example/project", page=2, after_number=100)
    finally:
        await client.close()

    assert [pull["number"] for pull in page.pulls] == [101]
    assert page.next_page == 0
    assert page.last_number == 102
    assert len(requests) == 1
    assert dict(requests[0].params) == {
        "state": "all",
        "sort": "created",
        "direction": "asc",
        "per_page": "100",
        "page": "2",
    }


@pytest.mark.asyncio
async def test_authority_pull_page_rejects_malformed_closed_row_after_open_row(
    private_key: str,
) -> None:
    requests: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests.append(request.url)
        return httpx.Response(
            200,
            json=[
                pull_listing_record(101, "open"),
                pull_listing_record(102, "closed", updated_at=None),
            ],
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(GitHubError, match="invalid updated_at"):
            await client.list_authority_pull_page(2, "example/project", page=2, after_number=100)
    finally:
        await client.close()

    assert len(requests) == 1
    assert requests[0].params["page"] == "2"


@pytest.mark.asyncio
async def test_authority_pull_page_rejects_more_than_page_limit(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json=[pull_listing_record(number) for number in range(1, 102)],
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(GitHubError, match="exceeded the 100-item limit"):
            await client.list_authority_pull_page(2, "example/project")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_authority_pull_page_does_not_fetch_when_stopped(private_key: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=[])

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    stop = asyncio.Event()
    stop.set()
    try:
        with pytest.raises(GitHubOperationStoppedError):
            await client.list_authority_pull_page(2, "example/project", stop=stop)
    finally:
        await client.close()

    assert requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("pulls", "expected_last_number"),
    [([], 100), ([pull_listing_record(101, "closed"), pull_listing_record(102, "closed")], 102)],
)
async def test_authority_pull_page_handles_terminal_empty_and_closed_pages(
    private_key: str,
    pulls: list[dict[str, Any]],
    expected_last_number: int,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=pulls)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        page = await client.list_authority_pull_page(2, "example/project", page=3, after_number=100)
    finally:
        await client.close()

    assert page.pulls == []
    assert page.next_page == 0
    assert page.last_number == expected_last_number


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("pulls", "message"),
    [
        (
            [pull_listing_record(1), pull_listing_record(1, "closed")],
            "duplicate",
        ),
        ([pull_listing_record(0)], "invalid pull request number"),
        ([pull_listing_record(True)], "invalid pull request number"),
        ([pull_listing_record(1, "merged")], "invalid pull request state"),
        ([pull_listing_record(1, None)], "invalid pull request state"),
        ([pull_listing_record(1, updated_at=None)], "invalid updated_at"),
        ([pull_listing_record(1, head=False)], "invalid head SHA"),
        ([pull_listing_record(1, base=False)], "invalid base ref"),
    ],
)
async def test_stable_pull_listing_rejects_invalid_full_population(
    private_key: str,
    pulls: list[dict[str, Any]],
    message: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=pulls)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(GitHubError, match=message):
            await client.list_open_pulls(2, "example/project", stable=True)
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "tampered_query",
    [
        "state=open&sort=updated&direction=desc&per_page=50&page=2",
        "state=closed&sort=updated&direction=desc&per_page=100&page=2",
    ],
    ids=["per-page-partition", "filter-partition"],
)
async def test_open_pull_listing_rejects_partition_changing_next_link_before_second_request(
    private_key: str,
    tampered_query: str,
) -> None:
    pull_requests: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.url.path != "/repos/example/project/pulls":
            return unexpected_request(request)
        if pull_requests:
            raise AssertionError("a second pull-list request crossed a changed query partition")
        pull_requests.append(request.url)
        return httpx.Response(
            200,
            json=[{"number": index + 1} for index in range(50)],
            headers={
                "Link": (
                    f"<https://api.github.com/repos/example/project/pulls?{tampered_query}>; "
                    'rel="next"'
                )
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(GitHubError, match="next link changes the request query"):
            await client.list_open_pulls(2, "example/project")
    finally:
        await client.close()

    assert len(pull_requests) == 1
    assert dict(pull_requests[0].params) == {
        "state": "open",
        "sort": "updated",
        "direction": "desc",
        "per_page": "100",
        "page": "1",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["installations", "repositories", "pulls"])
async def test_reconciliation_list_endpoints_reject_malformed_link_headers(
    private_key: str,
    endpoint: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        payload: object = (
            {"total_count": 1, "repositories": [{"full_name": "example/project"}]}
            if endpoint == "repositories"
            else [{"id": 1}]
        )
        return httpx.Response(200, json=payload, headers={"Link": "not-a-link"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="Link header is malformed"):
        if endpoint == "installations":
            await client.list_installations()
        elif endpoint == "repositories":
            await client.list_installation_repositories(2)
        else:
            await client.list_open_pulls(2, "example/project")
    await client.close()


def test_pagination_link_accepts_multiple_fields_and_quoted_commas() -> None:
    response = pagination_response(
        (
            "<https://api.github.com/app/installations?per_page=100&page=1>; "
            'rel="prev"; title="previous, page"'
        ),
        (
            "<https://api.github.com/app/installations?page=2&per_page=100>; "
            'title="next \\"page\\""; rel="NEXT"'
        ),
    )

    assert GitHubClient._response_has_next_page(response, 1, 1) is True


def test_terminal_pagination_link_overrides_the_full_page_fallback() -> None:
    response = pagination_response(
        '<https://api.github.com/app/installations?per_page=100&page=1>; rel="prev first last"'
    )

    assert GitHubClient._response_has_next_page(response, 1, 100) is False


@pytest.mark.parametrize(
    ("request_url", "target"),
    [
        (
            "https://api.github.com/app/installations?per_page=100&page=1",
            "https://api.github.com:443/app/installations?per_page=100&page=2",
        ),
        (
            "http://api.github.com/app/installations?per_page=100&page=1",
            "http://api.github.com:80/app/installations?per_page=100&page=2",
        ),
    ],
)
def test_pagination_next_link_accepts_an_explicit_default_port(
    request_url: str,
    target: str,
) -> None:
    response = pagination_response(
        f'<{target}>; rel="next"',
        request_url=request_url,
    )

    assert GitHubClient._response_has_next_page(response, 1, 1) is True


def test_pagination_next_link_accepts_github_repository_id_alias() -> None:
    response = pagination_response(
        (
            "<https://api.github.com/repositories/1300192/pulls/3/files?"
            'per_page=100&page=2>; rel="next"'
        ),
        request_url=(
            "https://api.github.com/repos/example/project/pulls/3/files?per_page=100&page=1"
        ),
    )

    assert GitHubClient._response_has_next_page(response, 1, 1) is True


@pytest.mark.asyncio
async def test_pull_file_listing_keeps_the_named_endpoint_for_a_repository_id_next_link(
    private_key: str,
) -> None:
    pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.url.path == "/repos/example/project/pulls/3/files"
        page = int(request.url.params["page"])
        pages.append(page)
        if page == 1:
            return httpx.Response(
                200,
                json=[{"filename": "first.txt"}],
                headers={
                    "Link": (
                        "<https://api.github.com/repositories/1300192/pulls/3/files?"
                        'per_page=100&page=2>; rel="next"'
                    )
                },
            )
        assert page == 2
        return httpx.Response(200, json=[{"filename": "second.txt"}])

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        files = await client.get_pull_files(2, "example/project", 3)
    finally:
        await client.close()

    assert files == [{"filename": "first.txt"}, {"filename": "second.txt"}]
    assert pages == [1, 2]


@pytest.mark.parametrize(
    "target",
    [
        ("https://api.github.com/repositories/1300192/pulls/4/files?per_page=100&page=2"),
        ("https://api.github.com/repositories/1300192/pulls/3/reviews?per_page=100&page=2"),
    ],
)
def test_pagination_next_link_rejects_repository_id_alias_for_a_different_resource(
    target: str,
) -> None:
    response = pagination_response(
        f'<{target}>; rel="next"',
        request_url=(
            "https://api.github.com/repos/example/project/pulls/3/files?per_page=100&page=1"
        ),
    )

    with pytest.raises(GitHubError, match="does not match the request endpoint"):
        GitHubClient._response_has_next_page(response, 1, 1)


def test_pagination_endpoint_mismatch_records_a_privacy_safe_metric() -> None:
    before = next(
        sample.value
        for metric in GITHUB_PAGINATION_ENDPOINT_MISMATCHES.collect()
        for sample in metric.samples
        if sample.name == "extra_codeowners_github_pagination_endpoint_mismatches_total"
    )
    response = pagination_response('<https://api.github.com/other?per_page=100&page=2>; rel="next"')

    with pytest.raises(GitHubError, match="does not match the request endpoint"):
        GitHubClient._response_has_next_page(response, 1, 1)

    after = next(
        sample.value
        for metric in GITHUB_PAGINATION_ENDPOINT_MISMATCHES.collect()
        for sample in metric.samples
        if sample.name == "extra_codeowners_github_pagination_endpoint_mismatches_total"
    )
    assert after == before + 1


@pytest.mark.parametrize(
    ("target", "message"),
    [
        (
            "http://api.github.com/app/installations?per_page=100&page=2",
            "does not match the request endpoint",
        ),
        (
            "https://example.com/app/installations?per_page=100&page=2",
            "does not match the request endpoint",
        ),
        (
            "https://user@api.github.com/app/installations?per_page=100&page=2",
            "does not match the request endpoint",
        ),
        (
            "https://api.github.com:444/app/installations?per_page=100&page=2",
            "does not match the request endpoint",
        ),
        (
            "https://api.github.com/other?per_page=100&page=2",
            "does not match the request endpoint",
        ),
        (
            "https://api.github.com/app/installations?per_page=100&page=2#fragment",
            "does not match the request endpoint",
        ),
        (
            "https://api.github.com:not-a-port/app/installations?per_page=100&page=2",
            "next link is invalid",
        ),
    ],
)
def test_pagination_next_link_rejects_a_different_endpoint(
    target: str,
    message: str,
) -> None:
    response = pagination_response(f'<{target}>; rel="next"')

    with pytest.raises(GitHubError, match=message):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.parametrize(
    "query",
    [
        "per_page=100",
        "per_page=100&page=3",
        "per_page=100&page=2&page=2",
        "per_page=100&page=two",
        "per_page=100&page=%D9%A2",
    ],
)
def test_pagination_next_link_requires_exactly_the_next_ascii_page(query: str) -> None:
    response = pagination_response(
        f'<https://api.github.com/app/installations?{query}>; rel="next"'
    )

    with pytest.raises(GitHubError, match="next link has an invalid page number"):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.parametrize(
    "query",
    [
        "per_page=50&page=2",
        "page=2",
        "per_page=100&per_page=100&page=2",
        "per_page=100&page=2&state=open",
    ],
)
def test_pagination_next_link_preserves_the_request_query(query: str) -> None:
    response = pagination_response(
        f'<https://api.github.com/app/installations?{query}>; rel="next"'
    )

    with pytest.raises(GitHubError, match="changes the request query"):
        GitHubClient._response_has_next_page(response, 1, 1)


def test_pagination_next_link_preserves_pull_filters() -> None:
    response = pagination_response(
        (
            "<https://api.github.com/repos/example/project/pulls?"
            'per_page=100&page=2&state=open&sort=created&direction=desc>; rel="next"'
        ),
        request_url=(
            "https://api.github.com/repos/example/project/pulls?"
            "state=open&sort=updated&direction=desc&per_page=100&page=1"
        ),
    )

    with pytest.raises(GitHubError, match="changes the request query"):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.parametrize(
    "request_url",
    [
        "https://api.github.com/app/installations?per_page=100",
        "https://api.github.com/app/installations?per_page=100&page=1&page=1",
        "https://api.github.com/app/installations?per_page=100&page=0",
    ],
)
def test_pagination_validates_the_page_that_was_requested(request_url: str) -> None:
    response = pagination_response(
        ('<https://api.github.com/app/installations?per_page=100&page=2>; rel="next"'),
        request_url=request_url,
    )

    with pytest.raises(GitHubError, match="request has an invalid page number"):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.parametrize(
    ("link", "message"),
    [
        (
            (
                "<https://api.github.com/app/installations?per_page=100&page=2>; "
                'rel="next"; rel="last"'
            ),
            "repeats a parameter",
        ),
        (
            (
                "<https://api.github.com/app/installations?per_page=100&page=2>; "
                'rel="next", '
                "<https://api.github.com/app/installations?per_page=100&page=2>; "
                'rel="next"'
            ),
            "multiple next links",
        ),
    ],
)
def test_pagination_rejects_ambiguous_next_relations(link: str, message: str) -> None:
    response = pagination_response(link)

    with pytest.raises(GitHubError, match=message):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.parametrize(
    "link",
    [
        "<https://api.github.com/app/installations?per_page=100&page=2",
        '<<https://api.github.com/app/installations?per_page=100&page=2>; rel="next"',
        ('<https://api.github.com/app/installations?per_page=100&page=2>; title="unterminated'),
        "<https://api.github.com/app/installations?per_page=100&page=2>; rel",
        ('<https://api.github.com/app/installations?per_page=100&page=2>>; rel="next"'),
        (', <https://api.github.com/app/installations?per_page=100&page=2>; rel="next"'),
        ('<https://api.github.com/app/installations?per_page=100&page=2>; rel="next",'),
    ],
)
def test_pagination_rejects_structurally_malformed_link_fields(link: str) -> None:
    response = pagination_response(link)

    with pytest.raises(GitHubError, match="Link header is malformed"):
        GitHubClient._response_has_next_page(response, 1, 1)


@pytest.mark.asyncio
async def test_installation_listing_stops_before_following_a_next_link(
    private_key: str,
) -> None:
    stop = asyncio.Event()
    pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        pages.append(page)
        stop.set()
        return httpx.Response(
            200,
            json=[{"id": 1, "suspended_at": None}],
            headers={
                "Link": (
                    '<https://api.github.com/app/installations?per_page=100&page=2>; rel="next"'
                )
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubOperationStoppedError, match="stopped"):
        await client.list_installations(stop=stop)
    await client.close()

    assert pages == [1]


@pytest.mark.asyncio
async def test_repository_listing_stops_after_token_exchange_before_repository_request(
    private_key: str,
) -> None:
    stop = asyncio.Event()
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path.endswith("/access_tokens"):
            stop.set()
            return httpx.Response(201, json=token_response())
        raise AssertionError("repository request started after stop")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubOperationStoppedError, match="stopped"):
        await client.list_installation_repositories(2, stop=stop)
    await client.close()

    assert paths == ["/app/installations/2/access_tokens"]


@pytest.mark.asyncio
async def test_reconciliation_request_has_an_absolute_wall_clock_deadline(
    private_key: str,
) -> None:
    never_respond = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        await never_respond.wait()
        return httpx.Response(200, json=[])

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.01,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(client.list_installations(), timeout=0.5)
    await client.close()


@pytest.mark.asyncio
async def test_request_deadline_includes_a_contended_installation_token(
    private_key: str,
) -> None:
    token_release = asyncio.Event()

    async def blocked_token(
        installation_id: int,
        *,
        stop: asyncio.Event | None = None,
        queue_read: bool = False,
    ) -> str:
        del installation_id, stop
        assert not queue_read
        await token_release.wait()
        return "installation-token"

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.01,
        transport=httpx.MockTransport(unexpected_request),
    )
    client._installation_token = blocked_token  # type: ignore[method-assign]

    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(client.get_pull(2, "example/project", 3), timeout=0.5)
    await client.close()


@pytest.fixture
def controlled_deadlines(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[float | None, asyncio.Timeout]]:
    deadlines: list[tuple[float | None, asyncio.Timeout]] = []
    real_timeout = asyncio.timeout

    def controlled_timeout(delay: float | None) -> asyncio.Timeout:
        # Expire the real context at a known request phase, not after a short
        # sleep that can consume the entire budget on a busy CI runner.
        timeout = real_timeout(None)
        deadlines.append((delay, timeout))
        return timeout

    monkeypatch.setattr(asyncio, "timeout", controlled_timeout)
    return deadlines


@pytest.mark.asyncio
async def test_request_deadline_is_shared_by_a_rejected_token_retry(
    private_key: str,
    controlled_deadlines: list[tuple[float | None, asyncio.Timeout]],
) -> None:
    never_respond = asyncio.Event()
    api_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal api_calls
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        api_calls += 1
        if api_calls == 1:
            return httpx.Response(401, json={"message": "Bad credentials"})
        controlled_deadlines[0][1].reschedule(asyncio.get_running_loop().time())
        await never_respond.wait()
        return httpx.Response(200, json={"state": "open"})

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.04,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(client.get_pull(2, "example/project", 3), timeout=5)
    await client.close()

    assert api_calls == 2
    assert [delay for delay, _ in controlled_deadlines] == [0.04, 0.04, 0.04]
    assert [deadline.expired() for _, deadline in controlled_deadlines] == [True, False, False]


@pytest.mark.asyncio
async def test_streaming_request_deadline_covers_the_full_response_body(private_key: str) -> None:
    body_started = asyncio.Event()
    body_release = asyncio.Event()

    class SlowBody(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            body_started.set()
            yield b"first chunk"
            await body_release.wait()

        async def aclose(self) -> None:
            body_release.set()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, stream=SlowBody())

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.01,
        max_in_flight_requests=1,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(
            client.get_file_text(2, "example/project", ".github/extra-codeowners.toml"),
            timeout=0.5,
        )
    assert body_started.is_set()
    await client.close()


@pytest.mark.asyncio
async def test_streaming_request_deadline_includes_a_contended_installation_token(
    private_key: str,
) -> None:
    token_release = asyncio.Event()

    async def blocked_token(
        installation_id: int,
        *,
        stop: asyncio.Event | None = None,
        queue_read: bool = False,
    ) -> str:
        del installation_id, stop
        assert not queue_read
        await token_release.wait()
        return "installation-token"

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.01,
        transport=httpx.MockTransport(unexpected_request),
    )
    client._installation_token = blocked_token  # type: ignore[method-assign]

    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(
            client.get_file_text(2, "example/project", ".github/extra-codeowners.toml"),
            timeout=0.5,
        )
    await client.close()


@pytest.mark.asyncio
async def test_streaming_request_deadline_is_shared_by_a_rejected_token_retry(
    private_key: str,
    controlled_deadlines: list[tuple[float | None, asyncio.Timeout]],
) -> None:
    never_respond = asyncio.Event()
    api_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal api_calls
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        api_calls += 1
        if api_calls == 1:
            return httpx.Response(401, stream=TrackingStream(b'{"message":"Bad credentials"}'))
        controlled_deadlines[0][1].reschedule(asyncio.get_running_loop().time())
        await never_respond.wait()
        return httpx.Response(200, stream=TrackingStream(b"enabled = true\n"))

    client = GitHubClient(
        1,
        private_key,
        timeout_seconds=0.04,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GitHubError, match="wall-clock deadline"):
        await asyncio.wait_for(
            client.get_file_text(2, "example/project", ".github/extra-codeowners.toml"),
            timeout=5,
        )
    await client.close()

    assert api_calls == 2
    assert [delay for delay, _ in controlled_deadlines] == [0.04, 0.04, 0.04]
    assert [deadline.expired() for _, deadline in controlled_deadlines] == [True, False, False]


@pytest.mark.asyncio
async def test_client_bounds_concurrent_github_requests(private_key: str) -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    active_requests = 0
    maximum_active = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal active_requests, maximum_active
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        active_requests += 1
        maximum_active = max(maximum_active, active_requests)
        started.set()
        await release.wait()
        active_requests -= 1
        return httpx.Response(200, json={"state": "open"})

    client = GitHubClient(
        1,
        private_key,
        max_in_flight_requests=1,
        transport=httpx.MockTransport(handler),
    )
    first = asyncio.create_task(client.get_pull(2, "example/project", 3))
    await started.wait()
    second = asyncio.create_task(client.get_pull(2, "example/project", 4))
    await asyncio.sleep(0)

    assert maximum_active == 1
    assert active_requests == 1

    release.set()
    assert await first == {"state": "open"}
    assert await second == {"state": "open"}
    assert active_requests == 0
    await client.close()


@pytest.mark.parametrize("maximum", [False, 0, 65, 1.5])
def test_client_rejects_an_invalid_github_request_limit(private_key: str, maximum: object) -> None:
    with pytest.raises(ValueError, match="integer from 1 through 64"):
        GitHubClient(1, private_key, max_in_flight_requests=maximum)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_reconciliation_timeout_after_stop_is_reported_as_stopped(
    private_key: str,
) -> None:
    stop = asyncio.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        stop.set()
        raise httpx.ReadTimeout("request timed out", request=request)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubOperationStoppedError, match="stopped during"):
        await client.list_installations(stop=stop)
    await client.close()


def test_non_rsa_private_key_is_rejected_at_startup() -> None:
    private_key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    with pytest.raises(ValueError, match="must be an RSA private key"):
        GitHubClient(1, private_key.decode())


@pytest.mark.asyncio
async def test_concurrent_requests_share_one_installation_token_exchange(
    private_key: str,
) -> None:
    token_request_started = asyncio.Event()
    allow_token_response = asyncio.Event()
    token_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path.endswith("/access_tokens"):
            token_calls += 1
            token_request_started.set()
            await allow_token_response.wait()
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"state": "open"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    first = asyncio.create_task(client.get_pull(2, "example/project", 3))
    await token_request_started.wait()
    second = asyncio.create_task(client.get_pull(2, "example/project", 4))
    allow_token_response.set()

    assert await first == {"state": "open"}
    assert await second == {"state": "open"}
    await client.close()
    assert token_calls == 1


@pytest.mark.asyncio
async def test_installation_token_response_shape_fails_closed(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/access_tokens")
        return httpx.Response(201, json={"expires_at": "2027-01-01T00:00:00Z"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="omitted token or expiry"):
        await client.get_pull(2, "example/project", 3)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "authentication",
    [
        {},
        {"installation_id": 2, "app_authenticated": True},
        {"installation_id": 2, "unauthenticated": True},
        {"app_authenticated": True, "unauthenticated": True},
    ],
)
async def test_request_requires_exactly_one_authentication_mode(
    private_key: str,
    authentication: dict[str, object],
) -> None:
    client = GitHubClient(1, private_key, transport=httpx.MockTransport(unexpected_request))
    with pytest.raises(ValueError, match="exactly one authentication mode"):
        await client._request("GET", "/test", **authentication)  # type: ignore[arg-type]
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 204])
async def test_empty_success_responses_are_objects(private_key: str, status: int) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(status)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.get_pull(2, "example/project", 3) == {}
    await client.close()


@pytest.mark.asyncio
async def test_object_endpoint_rejects_array_response(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=[])

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="expected object response"):
        await client.get_pull(2, "example/project", 3)
    await client.close()


@pytest.mark.asyncio
async def test_optional_membership_404_fails_closed(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(404, json={"message": "Not Found"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.team_member(2, "example", "platform", "octocat") is False
    await client.close()


def test_retry_delay_accepts_http_date_and_falls_back_safely() -> None:
    future = (datetime.now(UTC) + timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    dated = httpx.Response(403, headers={"Retry-After": future})
    invalid = httpx.Response(
        403,
        headers={
            "Retry-After": "not-a-delay",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "also-not-a-timestamp",
        },
    )
    reset = httpx.Response(
        403,
        headers={
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": str(datetime.now(UTC).timestamp() + 10),
        },
    )

    dated_delay = GitHubClient._retry_delay(dated, "secondary limit")
    assert dated_delay is not None and 1 <= dated_delay <= 30
    assert GitHubClient._retry_delay(invalid, "secondary limit") == 60
    reset_delay = GitHubClient._retry_delay(reset, "secondary limit")
    assert reset_delay is not None and 1 <= reset_delay <= 10
    assert GitHubClient._retry_delay(httpx.Response(403), "forbidden") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"not": "a list"}, "expected list response"),
        ([{"id": 1}, "malformed"], "expected object items"),
    ],
)
async def test_list_endpoint_rejects_malformed_shapes(
    private_key: str,
    payload: object,
    message: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match=message):
        await client.get_reviews(2, "example/project", 3)
    await client.close()


@pytest.mark.asyncio
async def test_list_endpoint_propagates_api_error(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(502, content=b"upstream unavailable")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="upstream unavailable"):
        await client.get_reviews(2, "example/project", 3)
    await client.close()


@pytest.mark.asyncio
async def test_list_endpoint_enforces_explicit_limit(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=[{"id": 1}, {"id": 2}])

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(PullRequestTooLargeError, match="supported 1-item limit"):
        await client._get_list("/test", 2, max_items=1)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({}, "omitted its errors list"),
        ({"errors": ["malformed"]}, "contained a malformed error"),
    ],
)
async def test_codeowners_validation_rejects_malformed_shapes(
    private_key: str,
    payload: dict[str, object],
    message: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match=message):
        await client.get_codeowners_errors(2, "example/project", "base")
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(500, content=b"upstream unavailable"), "returned 500"),
        (httpx.Response(200, content=b"\xff"), "not valid UTF-8"),
    ],
)
async def test_raw_content_fails_closed_on_api_and_encoding_errors(
    private_key: str,
    response: httpx.Response,
    message: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return response

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match=message):
        await client.get_file_text(2, "example/project", "policy")
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("team", "repository"),
    [
        ({"privacy": "secret"}, {"permissions": {"push": True}}),
        ({"privacy": "closed"}, {"permissions": ["push"]}),
    ],
)
async def test_team_ownership_requires_visible_team_and_permission_object(
    private_key: str,
    team: dict[str, object],
    repository: dict[str, object],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.url.path == "/orgs/example/teams/platform":
            return httpx.Response(200, json=team)
        return httpx.Response(200, json=repository)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert (
        await client.team_can_own_repository(2, "example", "platform", "example/project") is False
    )
    await client.close()


@pytest.mark.asyncio
async def test_has_check_run_rejects_malformed_list(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"check_runs": {"id": 99}})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="omitted its list"):
        await client.has_check_run(2, "example/project", "a" * 40, "check")
    await client.close()


# Verifies XCO-007.
@pytest.mark.asyncio
async def test_has_check_run_ignores_foreign_and_malformed_runs(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json={
                "check_runs": [
                    "malformed",
                    {"id": 1, "name": "another", "app": {"id": 1}},
                    {"id": 2, "name": "check", "app": {"id": 9}},
                    {"id": "bad", "name": "check", "app": {"id": 1}},
                ]
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.has_check_run(2, "example/project", "a" * 40, "check") is False
    await client.close()


# Verifies XCO-007, XCO-018.
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("run", "published"),
    [
        ({"status": "completed", "conclusion": "failure"}, True),
        ({"status": "completed", "conclusion": "success"}, False),
        ({"status": "completed", "conclusion": "cancelled"}, False),
        ({"status": "in_progress", "conclusion": None}, False),
        ({"status": "in_progress", "conclusion": "failure"}, False),
        # A reset placeholder is a completed failure that awaits evaluation.
        (
            {
                "status": "completed",
                "conclusion": "failure",
                "external_id": PENDING_CHECK_EXTERNAL_ID_PREFIX + "example/project#3@" + "a" * 40,
            },
            False,
        ),
        ({"status": "completed", "conclusion": "failure", "external_id": None}, False),
        ({"status": "completed", "conclusion": "failure", "app": {"id": 9}}, False),
        (None, False),
    ],
)
async def test_published_failure_requires_this_apps_evaluated_result(
    private_key: str, run: dict[str, object] | None, published: bool
) -> None:
    existing = {
        "id": 77,
        "name": "check",
        "app": {"id": 1},
        "external_id": "example/project#3@" + "a" * 40,
        **(run or {}),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.method == "GET"
        return httpx.Response(200, json={"check_runs": [] if run is None else [existing]})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.has_published_failure(2, "example/project", "a" * 40, "check") is published
    await client.close()


# Verifies XCO-007.
@pytest.mark.asyncio
@pytest.mark.parametrize("existing", [False, True], ids=["create", "update"])
async def test_check_publication_selects_evaluated_head_and_own_app(
    private_key: str,
    existing: bool,
) -> None:
    head = "b" * 40
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/2/access_tokens":
            return httpx.Response(201, json=token_response())
        assert request.headers["authorization"] == "Bearer installation-token"
        calls.append((request.method, request.url.path))
        if request.method == "GET":
            assert request.url.path == f"/repos/example/project/commits/{head}/check-runs"
            assert request.url.params["app_id"] == "1"
            assert request.url.params["check_name"] == "check"
            runs = [{"id": 98, "name": "check", "app": {"id": 9}}]
            if existing:
                runs.append({"id": 99, "name": "check", "app": {"id": 1}})
            return httpx.Response(200, json={"check_runs": runs})
        payload = json.loads(request.content)
        if existing:
            assert request.method == "PATCH"
            assert request.url.path == "/repos/example/project/check-runs/99"
            assert "head_sha" not in payload  # Updates cannot retarget a Check Run.
        else:
            assert request.method == "POST"
            assert request.url.path == "/repos/example/project/check-runs"
            assert payload["head_sha"] == head
            assert payload["name"] == "check"
        assert payload["status"] == "completed"
        assert payload["conclusion"] == "success"
        return httpx.Response(200, json={"id": 99})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    try:
        assert (
            await client.upsert_check_run(
                2,
                "example/project",
                head,
                "check",
                title="Approved",
                summary="fixture",
                conclusion="success",
            )
            == 99
        )
    finally:
        await client.close()
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_existing_check_id_and_reset_never_post_a_new_check(private_key: str) -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        methods.append(request.method)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "check_runs": [
                        {"id": 99, "name": "check", "app": {"id": 1}},
                    ]
                },
            )
        assert request.method == "PATCH"
        assert request.url.path.endswith("/check-runs/99")
        payload = json.loads(request.content)
        assert payload["status"] == "completed"
        assert payload["conclusion"] == "failure"
        assert "started_at" not in payload
        assert "completed_at" in payload
        return httpx.Response(200, json={"id": 99, **payload})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    check_run_id = await client.existing_check_run_id(
        2,
        "example/project",
        "a" * 40,
        "check",
    )
    assert check_run_id == 99
    await client.reset_check_run(
        2,
        "example/project",
        check_run_id,
        "check",
        title="reset",
        summary="pending",
    )
    assert methods == ["GET", "PATCH"]
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "completed"),
    [("queued", False), ("in_progress", False), ("completed", True)],
)
async def test_check_run_completion_state_is_read_without_a_mutation(
    private_key: str,
    status: str,
    completed: bool,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests.append(request)
        assert request.method == "GET"
        assert request.url.path.endswith("/check-runs/99")
        return httpx.Response(200, json={"status": status})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.check_run_is_completed(2, "example/project", 99) is completed
    assert len(requests) == 1
    await client.close()


@pytest.mark.asyncio
async def test_check_run_completion_state_rejects_an_unknown_status(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"status": "unknown"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="omitted a supported status"):
        await client.check_run_is_completed(2, "example/project", 99)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["reset", "update"])
@pytest.mark.parametrize("terminal_operation", ["complete", "upsert"])
@pytest.mark.parametrize("external_id", [None, "repository@head", "x" * 300])
async def test_interim_failure_is_not_a_terminal_evaluation(
    private_key: str, operation: str, terminal_operation: str, external_id: str | None
) -> None:
    remote: dict[str, Any] = {"id": 99, "status": "completed", "conclusion": "success"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            if request.url.path.endswith("/check-runs"):
                return httpx.Response(
                    200, json={"check_runs": [{"id": 99, "name": "check", "app": {"id": 1}}]}
                )
            return httpx.Response(200, json=remote)
        assert request.method == "PATCH"
        remote.update(json.loads(request.content))
        return httpx.Response(200, json=remote)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    if operation == "reset":
        await client.reset_check_run(
            2,
            "example/project",
            99,
            "check",
            title="Pending",
            summary="Waiting",
            external_id=external_id,
        )
    else:
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            status="in_progress",
            title="Pending",
            summary="Waiting",
            external_id=external_id,
        )
    assert remote["status"] == "completed" and remote["conclusion"] == "failure"
    assert len(remote["external_id"]) <= 255
    assert not await client.check_run_is_completed(2, "example/project", 99)
    if terminal_operation == "complete":
        await client.complete_check_run(
            2,
            "example/project",
            99,
            "check",
            conclusion="failure",
            title="Approval required",
            summary="Missing review",
            external_id=external_id,
        )
    else:
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            conclusion="failure",
            title="Approval required",
            summary="Missing review",
            external_id=external_id,
        )
    assert remote["external_id"] == (external_id or "")[:255]
    assert await client.check_run_is_completed(2, "example/project", 99)
    await client.close()


@pytest.mark.asyncio
async def test_complete_known_check_never_posts_a_new_check(private_key: str) -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        methods.append(request.method)
        assert request.method == "PATCH"
        assert request.url.path.endswith("/check-runs/99")
        payload = json.loads(request.content)
        assert payload["name"] == "check"
        assert payload["status"] == "completed"
        assert payload["conclusion"] == "cancelled"
        assert "head_sha" not in payload
        return httpx.Response(200, json={"id": 99})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    await client.complete_check_run(
        2,
        "example/project",
        99,
        "check",
        conclusion="cancelled",
        title="Pull request closed",
        summary="The pull request closed before the check finished.",
    )
    assert methods == ["PATCH"]
    await client.close()


@pytest.mark.asyncio
async def test_complete_check_rejects_unsupported_conclusion(private_key: str) -> None:
    client = GitHubClient(1, private_key, transport=httpx.MockTransport(unexpected_request))
    with pytest.raises(ValueError, match="unsupported check-run conclusion"):
        await client.complete_check_run(
            2,
            "example/project",
            99,
            "check",
            conclusion="unsupported",
            title="title",
            summary="summary",
        )
    await client.close()


@pytest.mark.asyncio
async def test_reset_check_rejects_changed_response_id(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"id": 100})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="changed the requested check ID"):
        await client.reset_check_run(
            2,
            "example/project",
            99,
            "check",
            title="reset",
            summary="pending",
        )
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "conclusion", "message"),
    [
        ("waiting", None, "unsupported check-run status"),
        ("completed", None, "require a conclusion"),
        ("queued", "success", "cannot have a conclusion"),
    ],
)
async def test_check_run_state_combinations_are_validated_before_api_calls(
    private_key: str,
    status: str,
    conclusion: str | None,
    message: str,
) -> None:
    client = GitHubClient(1, private_key, transport=httpx.MockTransport(unexpected_request))
    with pytest.raises(ValueError, match=message):
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            status=status,
            conclusion=conclusion,
            title="title",
            summary="summary",
        )
    await client.close()


@pytest.mark.asyncio
async def test_check_run_response_requires_integer_id(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if request.method == "GET":
            return httpx.Response(200, json={"check_runs": []})
        return httpx.Response(201, json={"id": "not-an-integer"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="omitted its integer ID"):
        await client.upsert_check_run(
            2,
            "example/project",
            "a" * 40,
            "check",
            conclusion="success",
            title="title",
            summary="summary",
        )
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(502, content=b"unavailable"), "returned 502"),
        (httpx.Response(200, json={"installations": []}), "expected list response"),
        (httpx.Response(200, json=[{"id": 1}, "malformed"]), "expected object items"),
    ],
)
async def test_installation_listing_fails_closed(
    private_key: str,
    response: httpx.Response,
    message: str,
) -> None:
    client = GitHubClient(
        1,
        private_key,
        transport=httpx.MockTransport(lambda _: response),
    )
    with pytest.raises(GitHubError, match=message):
        await client.list_installations()
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_listing_paginates(
    private_key: str,
) -> None:
    requested_pages: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        page = int(request.url.params["page"])
        requested_pages.append(page)
        if page == 1:
            return httpx.Response(
                200,
                json={
                    "total_count": 101,
                    "repositories": [
                        {"full_name": f"example/repository-{index}"} for index in range(100)
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "total_count": 101,
                "repositories": [{"full_name": "example/final"}],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    repositories = await client.list_installation_repositories(2)
    await client.close()

    assert requested_pages == [1, 2]
    assert len(repositories) == 101
    assert repositories[0] == {"full_name": "example/repository-0"}
    assert repositories[-1] == {"full_name": "example/final"}


@pytest.mark.asyncio
async def test_installation_repository_page_supports_cold_resume(
    private_key: str,
) -> None:
    requested: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        page = int(request.url.params["page"])
        requested.append(page)
        if page == 1:
            return httpx.Response(
                200,
                json={
                    "total_count": 101,
                    "repositories": [
                        {"full_name": f"example/repository-{index}", "archived": False}
                        for index in range(100)
                    ],
                },
                headers={
                    "Link": (
                        "<https://api.github.com/installation/repositories?"
                        'per_page=100&page=2>; rel="next"'
                    )
                },
            )
        return httpx.Response(
            200,
            json={
                "total_count": 101,
                "repositories": [{"full_name": "example/repository-final", "archived": True}],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    first = await client.list_installation_repository_page(2, page=1)
    # A new call with only durable page/total state models restart on another pod.
    resumed = await client.list_installation_repository_page(
        2, page=first.next_page or 0, expected_total=first.total_count
    )
    await client.close()

    assert requested == [1, 2]
    assert first.total_count == resumed.total_count == 101
    assert len(first.repositories) == 100
    assert first.next_page == 2
    assert resumed.repositories == [{"full_name": "example/repository-final", "archived": True}]
    assert resumed.next_page == 0


@pytest.mark.asyncio
async def test_installation_repository_page_rejects_changed_total_for_restart(
    private_key: str,
) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests += 1
        total = 102
        return httpx.Response(
            200,
            json={
                "total_count": total,
                "repositories": [{"full_name": "example/repository-final", "archived": False}],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(InstallationRepositoriesChangedError, match="changed total_count"):
        await client.list_installation_repository_page(2, page=2, expected_total=101)
    await client.close()
    assert requests == 1


@pytest.mark.asyncio
async def test_installation_repository_page_validates_end_page_count_and_links(
    private_key: str,
) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests += 1
        return httpx.Response(
            200,
            json={
                "total_count": 101,
                "repositories": [{"full_name": "example/repository-final", "archived": False}],
            },
            headers={
                "Link": (
                    "<https://api.github.com/installation/repositories?"
                    'per_page=100&page=3>; rel="next"'
                )
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="next page after total_count"):
        await client.list_installation_repository_page(2, page=2, expected_total=101)
    with pytest.raises(GitHubError, match="beyond total_count"):
        await client.list_installation_repository_page(2, page=3, expected_total=101)
    await client.close()
    assert requests == 1


@pytest.mark.asyncio
async def test_installation_repository_listing_accepts_complete_full_terminal_page(
    private_key: str,
) -> None:
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        requests += 1
        return httpx.Response(
            200,
            json={
                "total_count": 100,
                "repositories": [
                    {"full_name": f"example/repository-{index}"} for index in range(100)
                ],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    repositories = await client.list_installation_repositories(2)
    await client.close()

    assert requests == 1
    assert len(repositories) == 100


@pytest.mark.asyncio
async def test_installation_repository_listing_rejects_malformed_items(
    private_key: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json={
                "total_count": 2,
                "repositories": [
                    {"full_name": "example/project"},
                    "malformed",
                ],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="expected object items"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_listing_requires_list(private_key: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json={"total_count": 0})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="omitted repositories"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("total_count", [None, True, -1, "1"])
async def test_installation_repository_listing_requires_nonnegative_integer_total(
    private_key: str,
    total_count: object,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        payload: dict[str, object] = {"repositories": []}
        if total_count is not None:
            payload["total_count"] = total_count
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="nonnegative integer total_count"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_listing_rejects_changed_total_between_pages(
    private_key: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        page = int(request.url.params["page"])
        payload = {
            "total_count": 101 if page == 1 else 102,
            "repositories": (
                [{"full_name": f"example/project-{index}"} for index in range(100)]
                if page == 1
                else [
                    {"full_name": "example/project-final-1"},
                    {"full_name": "example/project-final-2"},
                ]
            ),
        }
        headers = (
            {
                "Link": (
                    "<https://api.github.com/installation/repositories?"
                    'per_page=100&page=2>; rel="next"'
                )
            }
            if page == 1
            else {}
        )
        return httpx.Response(200, json=payload, headers=headers)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(InstallationRepositoriesChangedError, match="changed total_count"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_listing_rejects_terminal_incomplete_total(
    private_key: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json={
                "total_count": 2,
                "repositories": [{"full_name": "example/project"}],
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="ended before total_count"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
async def test_installation_repository_listing_rejects_next_link_after_total(
    private_key: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json={
                "total_count": 1,
                "repositories": [{"full_name": "example/project"}],
            },
            headers={
                "Link": (
                    "<https://api.github.com/installation/repositories?"
                    'per_page=100&page=2>; rel="next"'
                )
            },
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="next page after total_count"):
        await client.list_installation_repositories(2)
    await client.close()


@pytest.mark.asyncio
async def test_commit_pull_listing_uses_commit_endpoint(private_key: str) -> None:
    observed_path = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal observed_path
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        observed_path = request.url.path
        return httpx.Response(200, json=[{"number": 3}])

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    assert await client.list_commit_pulls(2, "example/project", "a" * 40) == [{"number": 3}]
    await client.close()
    assert observed_path == f"/repos/example/project/commits/{'a' * 40}/pulls"


@pytest.mark.asyncio
@pytest.mark.parametrize("expected_count", (1, 100, 101, 200, MAX_PULL_COMMITS))
async def test_compare_pull_commits_uses_selected_graphql_pages_bound_to_the_snapshot(
    private_key: str,
    expected_count: int,
) -> None:
    pull = dco_pull_snapshot(count=expected_count, head_sha=commit_sha(expected_count))
    ordered_shas = [commit_sha(index) for index in range(1, expected_count + 1)]
    cursors: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.method == "POST"
        assert request.url.path == "/graphql"
        body = json.loads(request.content)
        query = body["query"]
        assert "DcoPullCommits" in query
        assert all(field not in query for field in ("files", "patch", "additions", "deletions"))
        variables = body["variables"]
        assert {key: value for key, value in variables.items() if key != "cursor"} == {
            "owner": "example",
            "name": "project",
            "number": pull.number,
        }
        cursor = variables.get("cursor")
        cursors.append(cursor)
        page = 0 if cursor is None else int(cursor.removeprefix("cursor-"))
        offset = page * 100
        page_shas = ordered_shas[offset : offset + 100]
        has_next_page = offset + len(page_shas) < expected_count
        return httpx.Response(
            200,
            json=graphql_pull_page(
                pull,
                page_shas,
                has_next_page=has_next_page,
                end_cursor=f"cursor-{page + 1}",
            ),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    comparison = await client.compare_pull_commits(2, pull)
    await client.close()

    assert comparison.repository == pull.repository
    assert comparison.pull_number == pull.number
    assert comparison.base_sha == comparison.base_commit_sha == pull.base_sha
    assert comparison.head_sha == pull.head_sha
    assert comparison.total_commits == comparison.ahead_by == expected_count
    assert [item.sha for item in comparison.commits] == ordered_shas
    assert [item.node_id for item in comparison.commits] == [f"PRC_{sha}" for sha in ordered_shas]
    assert len(cursors) == (expected_count + 99) // 100


@pytest.mark.asyncio
async def test_compare_pull_commits_supports_a_fork_without_interpolating_refs(
    private_key: str,
) -> None:
    pull = dco_pull_snapshot(
        head_repository=RepositoryIdentity(id=101, full_name="fork-owner/project")
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        body = json.loads(request.content)
        assert pull.head_sha not in body["query"]
        assert pull.head_ref not in body["query"]
        return httpx.Response(200, json=graphql_pull_page(pull, [pull.head_sha]))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    comparison = await client.compare_pull_commits(2, pull)
    await client.close()

    assert comparison.commits[0].sha == pull.head_sha


@pytest.mark.parametrize("count", (0, -1, True, MAX_PULL_COMMITS + 1))
def test_pull_snapshot_rejects_unrepresentable_commit_counts(count: int) -> None:
    with pytest.raises(ValidationError):
        dco_pull_snapshot(count=count)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("total_count", "error"),
    (
        (True, GitHubError),
        (0, GitHubError),
        (2, GitHubError),
        (MAX_PULL_COMMITS + 1, PullRequestTooLargeError),
    ),
)
async def test_compare_pull_commits_rejects_invalid_or_changed_counts(
    private_key: str,
    total_count: object,
    error: type[Exception],
) -> None:
    pull = dco_pull_snapshot()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json=graphql_pull_page(pull, [pull.head_sha], total_count=total_count),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(error):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    (
        lambda payload: payload["data"].__setitem__("repository", None),
        lambda payload: payload["data"]["repository"].__setitem__("pullRequest", None),
        lambda payload: payload["data"]["repository"]["pullRequest"].__setitem__(
            "baseRefOid", commit_sha(999)
        ),
        lambda payload: payload["data"]["repository"]["pullRequest"].__setitem__(
            "headRefName", "changed"
        ),
        lambda payload: payload["data"]["repository"]["pullRequest"]["commits"].__setitem__(
            "nodes", [None]
        ),
        lambda payload: payload["data"]["repository"]["pullRequest"]["commits"].__setitem__(
            "nodes", [{"id": "node", "commit": {"oid": "A" * 40}}]
        ),
        lambda payload: payload["data"]["repository"]["pullRequest"]["commits"].__setitem__(
            "pageInfo", None
        ),
    ),
    ids=(
        "null-repository",
        "null-pull",
        "changed-base",
        "changed-head-ref",
        "null-node",
        "invalid-oid",
        "null-page-info",
    ),
)
async def test_compare_pull_commits_rejects_malformed_or_changed_pages(
    private_key: str,
    mutation: Callable[[dict[str, object]], object],
) -> None:
    pull = dco_pull_snapshot()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        payload = graphql_pull_page(pull, [pull.head_sha])
        mutation(payload)
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_graphql_primary_rate_limit_preserves_reset_delay(private_key: str) -> None:
    reset = int(datetime.now(UTC).timestamp()) + 300

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            headers={
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(reset),
            },
            json={"data": None, "errors": [{"message": "provider detail"}]},
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubRateLimitError) as caught:
        await client.compare_pull_commits(2, dco_pull_snapshot())
    await client.close()

    assert caught.value.status_code == 200
    assert caught.value.method == "POST"
    assert caught.value.path == "/graphql"
    assert 290 <= caught.value.retry_after_seconds <= 300
    assert caught.value.global_scope is False
    assert "provider detail" not in str(caught.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "error", "expected_delay"),
    (
        (
            {"Retry-After": "37"},
            {"message": "You have exceeded a secondary rate limit."},
            37,
        ),
        ({}, {"type": "RATE_LIMITED", "message": "provider detail"}, 60),
        ({}, {"extensions": {"code": "RATE_LIMITED"}}, 60),
        ({}, {"message": "secondary rate limit"}, 60),
    ),
    ids=("retry-after", "type", "extension-code", "message"),
)
async def test_graphql_secondary_rate_limit_uses_bounded_delay(
    private_key: str,
    headers: dict[str, str],
    error: dict[str, object],
    expected_delay: int,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            headers=headers,
            json={"data": None, "errors": [error]},
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubRateLimitError) as caught:
        await client.compare_pull_commits(2, dco_pull_snapshot())
    await client.close()

    assert caught.value.retry_after_seconds == expected_delay
    assert caught.value.global_scope is (headers.get("Retry-After") is not None)


@pytest.mark.asyncio
@pytest.mark.parametrize("identity_field", ("pull", "repository"))
async def test_compare_pull_commits_revalidates_identity_on_later_pages(
    private_key: str,
    identity_field: str,
) -> None:
    pull = dco_pull_snapshot(count=101, head_sha=commit_sha(101))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        cursor = json.loads(request.content)["variables"]["cursor"]
        if cursor is None:
            return httpx.Response(
                200,
                json=graphql_pull_page(
                    pull,
                    [commit_sha(index) for index in range(1, 101)],
                    has_next_page=True,
                    end_cursor="next",
                ),
            )
        payload = graphql_pull_page(pull, [pull.head_sha])
        data = cast(dict[str, object], payload["data"])
        repository = cast(dict[str, object], data["repository"])
        pull_request = cast(dict[str, object], repository["pullRequest"])
        if identity_field == "repository":
            repository["databaseId"] = 999
        else:
            pull_request["baseRefOid"] = commit_sha(999)
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="identity changed"):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("has_next_page", "end_cursor"),
    ((False, "ignored"), (True, None), (True, "")),
    ids=("premature-final-page", "null-cursor", "empty-cursor"),
)
async def test_compare_pull_commits_rejects_inconsistent_pagination(
    private_key: str,
    has_next_page: bool,
    end_cursor: object,
) -> None:
    pull = dco_pull_snapshot(count=101, head_sha=commit_sha(101))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json=graphql_pull_page(
                pull,
                [commit_sha(index) for index in range(1, 101)],
                has_next_page=has_next_page,
                end_cursor=end_cursor,
            ),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_compare_pull_commits_rejects_oversized_cursor(private_key: str) -> None:
    pull = dco_pull_snapshot(count=101, head_sha=commit_sha(101))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(
            200,
            json=graphql_pull_page(
                pull,
                [commit_sha(index) for index in range(1, 101)],
                has_next_page=True,
                end_cursor="x" * 4097,
            ),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="cursor is invalid"):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_compare_pull_commits_rejects_repeated_cursor(private_key: str) -> None:
    pull = dco_pull_snapshot(count=201, head_sha=commit_sha(201))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        cursor = json.loads(request.content)["variables"]["cursor"]
        start = 1 if cursor is None else 101
        return httpx.Response(
            200,
            json=graphql_pull_page(
                pull,
                [commit_sha(index) for index in range(start, start + 100)],
                has_next_page=True,
                end_cursor="repeated",
            ),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="cursor is invalid"):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("shas", "message"),
    (
        ([commit_sha(1), commit_sha(1)], "repeated a commit"),
        ([commit_sha(1), commit_sha(999)], "did not end"),
    ),
)
async def test_compare_pull_commits_rejects_duplicate_or_wrong_head_lists(
    private_key: str,
    shas: list[str],
    message: str,
) -> None:
    pull = dco_pull_snapshot(count=2, head_sha=commit_sha(2))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, json=graphql_pull_page(pull, shas))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match=message):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_compare_pull_commits_rejects_duplicate_node_id(private_key: str) -> None:
    pull = dco_pull_snapshot(count=2, head_sha=commit_sha(2))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        payload = graphql_pull_page(pull, [commit_sha(1), pull.head_sha])
        data = cast(dict[str, object], payload["data"])
        repository = cast(dict[str, object], data["repository"])
        pull_request = cast(dict[str, object], repository["pullRequest"])
        commits = cast(dict[str, object], pull_request["commits"])
        nodes = cast(list[dict[str, object]], commits["nodes"])
        nodes[1]["id"] = nodes[0]["id"]
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="repeated a commit"):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    (
        httpx.Response(200, json={"errors": [{"message": "private"}], "data": {}}),
        httpx.Response(200, json={"errors": {"message": "rate limit"}, "data": {}}),
        httpx.Response(200, json={"errors": [None], "data": {}}),
        httpx.Response(200, json={"data": None}),
        httpx.Response(200, json=[]),
    ),
)
async def test_compare_pull_commits_rejects_graphql_errors_and_null_data(
    private_key: str,
    response: httpx.Response,
) -> None:
    pull = dco_pull_snapshot()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return response

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError) as caught:
        await client.compare_pull_commits(2, pull)
    await client.close()

    assert type(caught.value) is GitHubError


@pytest.mark.asyncio
async def test_compare_pull_commits_propagates_api_failure(private_key: str) -> None:
    pull = dco_pull_snapshot()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(502, json={"message": "unavailable"})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="returned 502"):
        await client.compare_pull_commits(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_commit_evidence_is_pr_anchored_and_omits_raw_blobs(
    private_key: str,
) -> None:
    pull = dco_pull_snapshot(count=2, head_sha=commit_sha(2))
    shas = [commit_sha(1), commit_sha(2)]
    detail_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        body = json.loads(request.content)
        if "DcoPullCommits" in body["query"]:
            return httpx.Response(200, json=graphql_pull_page(pull, shas))
        detail_queries.append(body["query"])
        node_id = body["variables"]["id"]
        sha = node_id.removeprefix("PRC_")
        parent = pull.base_sha if sha == shas[0] else shas[0]
        return httpx.Response(
            200,
            json=graphql_commit_detail(pull, sha, parents=[parent]),
        )

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    comparison, evidence = await client.get_pull_commit_evidence(2, pull)
    await client.close()

    assert [item.sha for item in comparison.commits] == shas
    assert [item.sha for item in evidence] == shas
    assert all(item.author_signoff_present for item in evidence)
    assert all("message" not in item.model_fields_set for item in evidence)
    assert all(
        "payload" not in query and "files" not in query and "patch" not in query
        for query in detail_queries
    )


@pytest.mark.asyncio
async def test_commit_evidence_enforces_the_aggregate_message_budget(
    private_key: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("extra_codeowners.github.MAX_DCO_AGGREGATE_MESSAGE_BYTES", 10)
    pull = dco_pull_snapshot(count=2, head_sha=commit_sha(2))
    shas = [commit_sha(1), commit_sha(2)]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        body = json.loads(request.content)
        if "DcoPullCommits" in body["query"]:
            return httpx.Response(200, json=graphql_pull_page(pull, shas))
        sha = body["variables"]["id"].removeprefix("PRC_")
        return httpx.Response(200, json=graphql_commit_detail(pull, sha, message="123456"))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="aggregate DCO evidence limit"):
        await client.get_pull_commit_evidence(2, pull)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mutation",
    (
        lambda payload: payload["data"].__setitem__("node", None),
        lambda payload: payload["data"]["node"].__setitem__("__typename", "Commit"),
        lambda payload: payload["data"]["node"].__setitem__("id", "wrong"),
        lambda payload: payload["data"]["node"]["pullRequest"].__setitem__(
            "headRefOid", commit_sha(999)
        ),
        lambda payload: payload["data"]["node"]["pullRequest"].pop("repository"),
        lambda payload: payload["data"]["node"]["pullRequest"].__setitem__("repository", None),
        lambda payload: payload["data"]["node"]["pullRequest"]["repository"].__setitem__(
            "databaseId", 999
        ),
        lambda payload: payload["data"]["node"]["pullRequest"]["repository"].__setitem__(
            "nameWithOwner", "example/other"
        ),
        lambda payload: payload["data"]["node"]["commit"].__setitem__("oid", commit_sha(999)),
    ),
    ids=(
        "null-node",
        "wrong-type",
        "wrong-node",
        "changed-pull",
        "missing-repository",
        "null-repository",
        "changed-repository-id",
        "changed-repository-name",
        "wrong-commit",
    ),
)
async def test_commit_evidence_rejects_wrong_node_or_pull_identity(
    private_key: str,
    mutation: Callable[[dict[str, object]], object],
) -> None:
    pull = dco_pull_snapshot()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        body = json.loads(request.content)
        if "DcoPullCommits" in body["query"]:
            return httpx.Response(200, json=graphql_pull_page(pull, [pull.head_sha]))
        payload = graphql_commit_detail(pull, pull.head_sha)
        mutation(payload)
        return httpx.Response(200, json=payload)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError):
        await client.get_pull_commit_evidence(2, pull)
    await client.close()


@pytest.mark.asyncio
async def test_commit_evidence_cancels_a_sibling_detail_request_on_failure(
    private_key: str,
) -> None:
    pull = dco_pull_snapshot(count=2, head_sha=commit_sha(2))
    shas = [commit_sha(1), pull.head_sha]
    sibling_started = asyncio.Event()
    sibling_cancelled = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        body = json.loads(request.content)
        if "DcoPullCommits" in body["query"]:
            return httpx.Response(200, json=graphql_pull_page(pull, shas))
        sha = body["variables"]["id"].removeprefix("PRC_")
        if sha == shas[0]:
            await sibling_started.wait()
            return httpx.Response(502, json={"message": "unavailable"})
        sibling_started.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            sibling_cancelled.set()
            raise
        raise AssertionError("unreachable")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubAPIError, match="returned 502"):
        await asyncio.wait_for(client.get_pull_commit_evidence(2, pull), timeout=1)
    await client.close()

    assert sibling_cancelled.is_set()


@pytest.mark.asyncio
async def test_dco_json_fetch_rejects_declared_oversize_before_streaming(
    private_key: str,
) -> None:
    stream = TrackingStream(b"{}")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, headers={"Content-Length": "5"}, stream=stream)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="4-byte response limit"):
        await client._get_bounded_json("/evidence", 2, max_bytes=4)
    await client.close()

    assert stream.chunks_read == 0
    assert stream.closed is True


@pytest.mark.asyncio
async def test_dco_json_fetch_caps_undeclared_decoded_stream(
    private_key: str,
) -> None:
    stream = TrackingStream(b'{"a"', b":1}")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, stream=stream)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="4-byte response limit"):
        await client._get_bounded_json("/evidence", 2, max_bytes=4)
    await client.close()

    assert stream.chunks_read == 2
    assert stream.closed is True


@pytest.mark.asyncio
async def test_dco_json_fetch_rejects_malformed_or_non_utf8_json(private_key: str) -> None:
    responses = iter((b"not-json", b'"\xff"'))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, content=next(responses))

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    for _ in range(2):
        with pytest.raises(GitHubError, match="expected JSON response"):
            await client._get_bounded_json("/evidence", 2, max_bytes=100)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    (
        b"\xef\xbb\xbf{}",
        "{}".encode("utf-16"),
        "{}".encode("utf-16-le"),
        "{}".encode("utf-16-be"),
        "{}".encode("utf-32"),
        "{}".encode("utf-32-le"),
        "{}".encode("utf-32-be"),
    ),
    ids=(
        "utf-8-bom",
        "utf-16-bom",
        "utf-16-le",
        "utf-16-be",
        "utf-32-bom",
        "utf-32-le",
        "utf-32-be",
    ),
)
async def test_dco_json_fetch_accepts_only_bomless_utf8(private_key: str, body: bytes) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, content=body)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="expected JSON response"):
        await client._get_bounded_json("/evidence", 2, max_bytes=100)
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    (
        b'{"sha":"one","sha":"two"}',
        b'{"outer":{"sha":"one","sha":"two"}}',
        b"1" * 5000,
        b"[" * (MAX_JSON_RESPONSE_DEPTH + 1) + b"0" + b"]" * (MAX_JSON_RESPONSE_DEPTH + 1),
        b"[" * 10_000 + b"0" + b"]" * 10_000,
        b"NaN",
        b"Infinity",
        b"-Infinity",
    ),
    ids=(
        "duplicate-root-key",
        "duplicate-nested-key",
        "integer-limit",
        "nesting-boundary",
        "nesting-pathological",
        "nan",
        "positive-infinity",
        "negative-infinity",
    ),
)
async def test_dco_json_fetch_normalizes_ambiguous_or_pathological_json(
    private_key: str,
    body: bytes,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, content=body)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    with pytest.raises(GitHubError, match="expected JSON response"):
        await client._get_bounded_json("/evidence", 2, max_bytes=25_000)
    await client.close()


@pytest.mark.asyncio
async def test_dco_json_fetch_accepts_explicit_nesting_boundary_and_string_delimiters(
    private_key: str,
) -> None:
    leaf = 'literal [{]} " \\ tail'
    encoded_leaf = json.dumps(leaf).encode()
    body = b'{"nested":' * MAX_JSON_RESPONSE_DEPTH + encoded_leaf + b"}" * MAX_JSON_RESPONSE_DEPTH

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        return httpx.Response(200, content=body)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handler))
    parsed = await client._get_bounded_json("/evidence", 2, max_bytes=1000)
    await client.close()

    for _ in range(MAX_JSON_RESPONSE_DEPTH):
        assert isinstance(parsed, dict)
        assert list(parsed) == ["nested"]
        parsed = parsed["nested"]
    assert parsed == leaf
