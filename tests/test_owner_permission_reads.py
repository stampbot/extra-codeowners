from collections import Counter
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from test_github import token_response, unexpected_request
from test_service import FakeGitHub, job, migrated_store, settings

from extra_codeowners.github import GitHubClient
from extra_codeowners.service import EvaluationService

TEAM = "/orgs/example/teams/platform"
REVIEWER = "human-reviewer"
AUTHOR = "pull-author"


@pytest.mark.parametrize(
    ("owners", "reviewer", "permission", "direct", "members", "outcome"),
    [
        ("* @Human-Reviewer", "User", "write", REVIEWER, (), "success"),
        ("* @human-reviewer", "User", "read", REVIEWER, (), "failure"),
        ("* @PULL-AUTHOR", "User", "write", AUTHOR, (), "success"),
        ("* @someone-else", "User", "write", None, (), "failure"),
        ("* @example/platform", "User", "write", None, (REVIEWER, AUTHOR), "success"),
        (
            "* @example/platform @human-reviewer",
            "User",
            "read",
            REVIEWER,
            (REVIEWER, AUTHOR),
            "success",
        ),
        (
            "* @human-reviewer\nuv.lock @example/platform",
            "User",
            "write",
            None,
            (REVIEWER, AUTHOR),
            "success",
        ),
        ("* @example/platform", "Bot", "write", None, (), "success"),
        (
            "old.txt @human-reviewer\nuv.lock @example/platform",
            "User",
            "write",
            REVIEWER,
            (REVIEWER, AUTHOR),
            "success",
        ),
        (
            "old.txt @human-reviewer\nuv.lock @example/platform",
            "User",
            "read",
            REVIEWER,
            (REVIEWER, AUTHOR),
            "failure",
        ),
    ],
)
async def test_worker_only_fetches_relevant_permissions(
    tmp_path: Path,
    private_key: str,
    monkeypatch: pytest.MonkeyPatch,
    owners: str,
    reviewer: str,
    permission: str,
    direct: str | None,
    members: tuple[str, ...],
    outcome: str,
) -> None:
    # Verifies XCO-001, XCO-005 and XCO-006.
    github = FakeGitHub(changed_path="uv.lock", reviewer_type=reviewer)
    original = github.get_file_text

    async def files(
        installation_id: int,
        repository: str,
        path: str,
        *,
        ref: str | None = None,
        max_bytes: int = 1_000_000,
    ) -> str | None:
        if path == ".github/CODEOWNERS":
            return owners
        if repository == "example/project" and reviewer == "User":
            return "schema_version = 1\nenabled = true\nallow_author_as_codeowner = true\n"
        return await original(installation_id, repository, path, ref=ref, max_bytes=max_bytes)

    monkeypatch.setattr(github, "get_file_text", files)
    if "old.txt" in owners:
        rename = {"status": "renamed", "previous_filename": "old.txt", "filename": "uv.lock"}
        monkeypatch.setattr(github, "get_pull_files", AsyncMock(return_value=[rename]))

    requests: Counter[str] = Counter()

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.method == "GET"
        requests[path] += 1
        if path.endswith("/permission"):
            return httpx.Response(200, json={"permission": permission})
        if path == TEAM:
            return httpx.Response(200, json={"privacy": "closed"})
        if path == f"{TEAM}/repos/example/project":
            return httpx.Response(200, json={"permissions": {"push": True}})
        if path.startswith(f"{TEAM}/memberships/"):
            return httpx.Response(200, json={"state": "active"})
        return unexpected_request(request)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handle))
    for method in ("user_can_own_repository", "team_can_own_repository", "team_member"):
        monkeypatch.setattr(github, method, getattr(client, method))
    store = migrated_store(f"sqlite:///{tmp_path / 'audit.db'}")
    try:
        service = EvaluationService(settings(), github, store)  # type: ignore[arg-type]
        await service.evaluate_job(job(store))
    finally:
        await client.close()
    assert github.checks[-1]["conclusion"] == outcome
    expected: list[str] = []
    if direct:
        expected.append(f"/repos/example/project/collaborators/{direct}/permission")
    if members:
        expected.extend([TEAM, f"{TEAM}/repos/example/project"])
        expected.extend(f"{TEAM}/memberships/{login}" for login in members)
    assert requests == Counter(expected)
