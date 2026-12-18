import asyncio
import json
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
import pytest
from test_github import commit_sha, token_response
from test_service import BASE, FakeGitHub, job, migrated_store, settings

from extra_codeowners.github import GitHubClient, GitHubError
from extra_codeowners.service import CODEOWNERS_LOCATIONS, EvaluationService

ROOT, DIRECTORY, BLOB = (commit_sha(i) for i in range(1, 4))
POLICY = ".github/extra-codeowners.toml"
OWNERS = ".github/CODEOWNERS"


def policy_root() -> dict[str, Any]:
    return {
        "nameWithOwner": "example/.github",
        "defaultBranchRef": {
            "prefix": "refs/heads/",
            "name": "main",
            "target": {"__typename": "Commit", "oid": BASE, "tree": {"oid": ROOT}},
        },
    }


def entry(path: str, mode: str = "100644", kind: str = "blob", sha: str = BLOB) -> dict[str, str]:
    return {"path": path, "mode": mode, "type": kind, "sha": sha}


@pytest.mark.parametrize(
    ("reviewer", "changed", "outcome"),
    [
        ("User", "source.py", "success"),
        ("Bot", "uv.lock", "success"),
        ("Bot", "source.py", "failure"),
    ],
)
async def test_worker_reads_each_repository_tree_once(
    reviewer: str,
    changed: str,
    outcome: str,
    tmp_path: Path,
    private_key: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verifies XCO-001, XCO-003 and XCO-014. Both repos deliberately return the same Git IDs.
    github = FakeGitHub(changed_path=changed, reviewer_type=reviewer)
    calls: list[str] = []
    owners_started = asyncio.Event()

    async def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        calls.append(path)
        if path == "/graphql":
            assert request.method == "POST"
            assert json.loads(request.content)["variables"] == {
                "owner": "example",
                "name": ".github",
            }
            await asyncio.wait_for(owners_started.wait(), timeout=3)
            return httpx.Response(200, json={"data": {"repository": policy_root()}})
        assert request.method == "GET"
        _, _, owner, name, *rest = path.split("/")
        repo, endpoint = f"{owner}/{name}", "/".join(rest)
        if endpoint == f"contents/{OWNERS}":
            owners_started.set()
        if endpoint == f"git/commits/{BASE}":
            return httpx.Response(200, json={"sha": BASE, "tree": {"sha": ROOT}})
        for tree, rows in (
            (ROOT, [entry(".github", "040000", "tree", DIRECTORY)]),
            (DIRECTORY, [entry("extra-codeowners.toml"), entry("CODEOWNERS")]),
        ):
            if endpoint == f"git/trees/{tree}":
                return httpx.Response(200, json={"sha": tree, "truncated": False, "tree": rows})
        assert endpoint.startswith("contents/") and request.url.params["ref"] == BASE
        content = await github.get_file_text(2, repo, endpoint.removeprefix("contents/"), ref=BASE)
        assert content is not None
        return httpx.Response(200, text=content)

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handle))
    monkeypatch.setattr(github, "regular_files_at", client.regular_files_at)
    monkeypatch.setattr(github, "get_regular_file_text", client.get_regular_file_text)
    store = migrated_store(f"sqlite:///{tmp_path / 'audit.db'}")
    try:
        service = EvaluationService(settings(), github, store)  # type: ignore[arg-type]
        await service.evaluate_job(job(store))
    finally:
        await client.close()
    assert [check.get("conclusion") for check in github.checks] == [None, outcome]
    assert calls.count("/graphql") == 1
    for repo in ("example/project", "example/.github"):
        counts = Counter(
            path.removeprefix(f"/repos/{repo}/")
            for path in calls
            if path.startswith(f"/repos/{repo}/")
        )
        assert {
            path: count
            for path, count in counts.items()
            if path.startswith("git/") and "/heads/" not in path
        } == {
            **({f"git/commits/{BASE}": 1} if repo == "example/project" else {}),
            f"git/trees/{ROOT}": 1,
            f"git/trees/{DIRECTORY}": 1,
        }
        assert counts[f"contents/{POLICY}"] == 1
        assert counts[f"contents/{OWNERS}"] == int(repo == "example/project")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("nameWithOwner", "example/other"),
        ("defaultBranchRef", None),
        ("defaultBranchRef.prefix", "refs/tags/"),
        ("defaultBranchRef.name", ""),
        ("defaultBranchRef.target.__typename", "Tag"),
        ("defaultBranchRef.target.oid", "short"),
        ("defaultBranchRef.target.tree", None),
        ("defaultBranchRef.target.tree.oid", False),
    ],
)
async def test_invalid_policy_root_stops_before_tree_read(
    private_key: str, field: str, value: object
) -> None:
    # Verifies XCO-001, XCO-003 and XCO-014.
    repo = policy_root()
    obj = repo
    *parents, key = field.split(".")
    for parent in parents:
        obj = obj[parent]
    obj[key] = value

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        assert request.url.path == "/graphql"
        return httpx.Response(200, json={"data": {"repository": repo}})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handle))
    try:
        with pytest.raises(GitHubError):
            await client.get_regular_file_text(2, "example/.github", POLICY)
    finally:
        await client.close()


async def test_failed_org_access_drains_target_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verifies XCO-003. An unavailable organization still blocks an enrolled target.
    github = FakeGitHub(changed_path="uv.lock")
    store = migrated_store(f"sqlite:///{tmp_path / 'cancel.db'}")
    started, stopped = asyncio.Event(), asyncio.Event()

    async def read(*args: Any, **kwargs: Any) -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    async def unavailable(*args: Any, **kwargs: Any) -> bool:
        await asyncio.wait_for(started.wait(), timeout=3)
        return False

    service = EvaluationService(settings(), github, store)  # type: ignore[arg-type]
    monkeypatch.setattr(service, "_find_codeowners", read)
    monkeypatch.setattr(github, "installation_includes_repository", unavailable)
    try:
        await service.evaluate_job(job(store))
        assert stopped.is_set()
        assert github.checks[-1]["conclusion"] == "failure"
    finally:
        store.close()


async def test_default_policy_tree_is_fresh_and_rejects_symlink(private_key: str) -> None:
    # Verifies XCO-001 and XCO-014.
    roots = iter([ROOT, DIRECTORY])

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if path == "/graphql":
            repo = policy_root()
            root = next(roots)
            repo["defaultBranchRef"]["target"].update(
                oid=commit_sha(8) if root == ROOT else BASE, tree={"oid": root}
            )
            return httpx.Response(200, json={"data": {"repository": repo}})
        tree = path.split("/")[-1]
        assert tree in (ROOT, DIRECTORY)
        rows = [] if tree == ROOT else [entry(".github", "120000")]
        return httpx.Response(200, json={"sha": tree, "truncated": False, "tree": rows})

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handle))
    try:
        assert await client.get_regular_file_text(2, "example/.github", POLICY) is None
        with pytest.raises(GitHubError, match="regular directories"):
            await client.get_regular_file_text(2, "example/.github", POLICY)
    finally:
        await client.close()


async def test_fallback_reuses_only_fully_validated_entries(private_key: str) -> None:
    # Verifies XCO-001. Unrelated malformed rows must not produce cached evidence.
    roots = 0
    commits = 0
    invalid = True

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal roots, commits
        path = request.url.path
        if path.endswith("/access_tokens"):
            return httpx.Response(201, json=token_response())
        if path.endswith(f"/git/commits/{BASE}"):
            commits += 1
            return httpx.Response(200, json={"sha": BASE, "tree": {"sha": ROOT}})
        if path.endswith(f"/git/trees/{ROOT}"):
            roots += 1
            rows = [entry("CODEOWNERS"), entry("docs", "160000", "commit")]
            if invalid:
                rows += [entry("other"), entry("other")]
            return httpx.Response(200, json={"sha": ROOT, "truncated": False, "tree": rows})
        assert path.endswith("/contents/CODEOWNERS") and request.url.params["ref"] == BASE
        return httpx.Response(200, text="* @owner")

    client = GitHubClient(1, private_key, transport=httpx.MockTransport(handle))
    try:
        read = client.regular_files_at(2, "example/project", BASE, retain=CODEOWNERS_LOCATIONS)
        with pytest.raises(GitHubError, match="Git object type"):
            await read(POLICY)
        invalid = False
        assert await read(POLICY) is None
        assert await read(OWNERS) is None
        assert await read("CODEOWNERS") == "* @owner"
        with pytest.raises(GitHubError, match="regular directories"):
            await read("docs/CODEOWNERS")
        with pytest.raises(GitHubError, match="file limit"):
            await read("CODEOWNERS", max_bytes=3)
        assert (commits, roots) == (1, 2)
        fresh = client.regular_files_at(2, "example/project", BASE, retain=CODEOWNERS_LOCATIONS)
        assert await fresh("CODEOWNERS") == "* @owner"
        assert (commits, roots) == (2, 3)
    finally:
        await client.close()
