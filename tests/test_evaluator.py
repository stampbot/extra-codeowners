"""End-to-end unit tests for the network-free approval evaluator."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from extra_codeowners.evaluator import evaluate, latest_opinionated_reviews
from extra_codeowners.models import (
    ActorKind,
    ChangedFile,
    ChangedFileStatus,
    Delegation,
    EnrolledApplication,
    EvaluationConclusion,
    EvaluationInput,
    EvaluationOptions,
    Guardrails,
    OrganizationPolicy,
    PullRequestAuthor,
    PullRequestReview,
    RepositoryPolicy,
    ReviewActor,
    ReviewState,
)

HEAD_SHA = "a" * 40
OLD_SHA = "b" * 40
NOW = datetime(2026, 7, 12, 12, 0, tzinfo=UTC)


def organization(*, guardrails: tuple[str, ...] = ()) -> OrganizationPolicy:
    return OrganizationPolicy(
        apps={
            "stampbot": EnrolledApplication(
                slug="stampbot",
                app_id=2909932,
                bot_user_id=262871904,
            ),
            "other-bot": EnrolledApplication(
                slug="other-bot",
                app_id=42,
                bot_user_id=43,
            ),
        },
        guardrails=Guardrails(non_delegable_paths=guardrails),
    )


def repository(
    *delegations: Delegation,
    enabled: bool = True,
    allow_author_as_codeowner: bool = False,
    allow_delegation_for_policy_file: bool = False,
) -> RepositoryPolicy:
    return RepositoryPolicy(
        enabled=enabled,
        allow_author_as_codeowner=allow_author_as_codeowner,
        allow_delegation_for_policy_file=allow_delegation_for_policy_file,
        delegations=delegations,
    )


def delegation(
    *,
    app: str = "stampbot",
    paths: tuple[str, ...] = ("**",),
    owners: tuple[str, ...] = ("*",),
    required_labels: tuple[str, ...] = (),
    forbidden_labels: tuple[str, ...] = (),
) -> Delegation:
    return Delegation(
        app=app,
        paths=paths,
        for_owners=owners,
        required_labels=frozenset(required_labels),
        forbidden_labels=frozenset(forbidden_labels),
    )


def app_review(
    *,
    review_id: int = 1,
    state: ReviewState = ReviewState.APPROVED,
    sha: str = HEAD_SHA,
    submitted_at: datetime = NOW,
    app_id: int = 2909932,
    app_slug: str = "stampbot",
    bot_user_id: int = 262871904,
    login: str | None = None,
) -> PullRequestReview:
    return PullRequestReview(
        review_id=review_id,
        actor=ReviewActor(
            kind=ActorKind.APPLICATION,
            login=login or f"{app_slug}[bot]",
            user_id=bot_user_id,
            app_id=app_id,
            app_slug=app_slug,
        ),
        state=state,
        commit_sha=sha,
        submitted_at=submitted_at,
    )


def human_review(
    *,
    review_id: int = 10,
    login: str = "alice",
    owner_aliases: tuple[str, ...] = (),
    state: ReviewState = ReviewState.APPROVED,
    sha: str = HEAD_SHA,
    submitted_at: datetime = NOW,
) -> PullRequestReview:
    return PullRequestReview(
        review_id=review_id,
        actor=ReviewActor(
            kind=ActorKind.HUMAN,
            login=login,
            user_id=review_id + 100,
            owner_aliases=frozenset(owner_aliases),
        ),
        state=state,
        commit_sha=sha,
        submitted_at=submitted_at,
    )


def author(
    *,
    login: str = "alice",
    owner_aliases: tuple[str, ...] = (),
    direct_owner_eligible: bool = True,
) -> PullRequestAuthor:
    return PullRequestAuthor(
        login=login,
        user_id=777,
        owner_aliases=frozenset(owner_aliases),
        direct_owner_eligible=direct_owner_eligible,
    )


def evaluation(
    *,
    codeowners: str = "* @example/infra\n",
    files: tuple[ChangedFile, ...] = (ChangedFile(path="deps/lock.json"),),
    reviews: tuple[PullRequestReview, ...] = (),
    author: PullRequestAuthor | None = None,
    repo: RepositoryPolicy | None = None,
    org: OrganizationPolicy | None = None,
    labels: tuple[str, ...] = (),
    options: EvaluationOptions | None = None,
) -> EvaluationInput:
    return EvaluationInput(
        head_sha=HEAD_SHA,
        codeowners_text=codeowners,
        changed_files=files,
        reviews=reviews,
        author=author,
        labels=frozenset(labels),
        organization_policy=org or organization(),
        repository_policy=repo or repository(delegation()),
        options=options or EvaluationOptions(),
    )


@pytest.mark.parametrize("base_ref", [None, "Main", "feature", "release"])
def test_target_guardrail_applies_even_to_unowned_paths(base_ref: str | None) -> None:
    # Verifies XCO-001. Repository options cannot waive organization policy.
    org = OrganizationPolicy(guardrails=Guardrails(allowed_base_branches=("main", "release/1")))
    data = evaluation(
        codeowners="",
        org=org,
        repo=RepositoryPolicy(enabled=True),
        options=EvaluationOptions(allow_insecure_changes=True),
    )
    result = evaluate(data.model_copy(update={"base_ref": base_ref}))
    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.errors[0].code == "base_branch_not_allowed"
    allowed = evaluate(data.model_copy(update={"base_ref": "release/1"}))
    assert allowed.conclusion is EvaluationConclusion.SUCCESS


def test_current_enrolled_app_approval_satisfies_delegated_owner_set() -> None:
    result = evaluate(evaluation(reviews=(app_review(),)))

    assert result.conclusion is EvaluationConclusion.SUCCESS
    assert result.requirements[0].satisfied_by == ("app:stampbot",)
    assert result.requirements[0].path_evidence[0].approved_apps == ("stampbot",)
    assert "✅" in result.check_output()


def test_all_three_application_identity_fields_must_match_enrollment() -> None:
    result = evaluate(evaluation(reviews=(app_review(app_id=999),)))

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.requirements[0].satisfied is False
    assert {warning.code for warning in result.warnings} == {"untrusted_application_review_ignored"}

    login_mismatch = evaluate(evaluation(reviews=(app_review(login="impostor[bot]"),)))
    assert login_mismatch.conclusion is EvaluationConclusion.FAILURE


def test_latest_opinionated_review_wins_but_later_comment_does_not_supersede() -> None:
    approved = app_review(review_id=1, submitted_at=NOW)
    comment = app_review(
        review_id=2,
        state=ReviewState.COMMENTED,
        submitted_at=NOW + timedelta(minutes=1),
    )
    rejected = app_review(
        review_id=3,
        state=ReviewState.CHANGES_REQUESTED,
        submitted_at=NOW + timedelta(minutes=2),
    )

    assert latest_opinionated_reviews((approved, comment)) == (approved,)
    result = evaluate(evaluation(reviews=(approved, comment, rejected)))
    assert result.conclusion is EvaluationConclusion.FAILURE


# Verifies XCO-002.
def test_exact_head_freshness_is_default_and_can_be_explicitly_disabled() -> None:
    stale = app_review(sha=OLD_SHA)
    strict_result = evaluate(evaluation(reviews=(stale,)))
    relaxed_result = evaluate(
        evaluation(
            reviews=(stale,),
            options=EvaluationOptions(exact_head_reviews=False),
        )
    )

    assert strict_result.conclusion is EvaluationConclusion.FAILURE
    assert strict_result.warnings[0].code == "stale_approval_ignored"
    assert relaxed_result.conclusion is EvaluationConclusion.SUCCESS


def test_human_team_member_satisfies_non_delegable_workflow_path() -> None:
    data = evaluation(
        files=(ChangedFile(path=".github/workflows/release.yml"),),
        reviews=(human_review(owner_aliases=("@example/infra",)), app_review()),
    )
    result = evaluate(data)

    assert result.conclusion is EvaluationConclusion.SUCCESS
    assert result.requirements[0].satisfied_by == ("human:@alice",)
    assert result.requirements[0].path_evidence[0].non_delegable is True


def test_author_codeowner_evidence_is_disabled_by_default() -> None:
    result = evaluate(
        evaluation(
            reviews=(),
            author=author(owner_aliases=("@example/infra",)),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.requirements[0].satisfied_by == ()


def test_eligible_author_can_satisfy_non_delegable_owner_set_when_opted_in() -> None:
    result = evaluate(
        evaluation(
            files=(ChangedFile(path=".github/workflows/release.yml"),),
            reviews=(),
            author=author(owner_aliases=("@example/infra",)),
            repo=repository(allow_author_as_codeowner=True),
        )
    )

    assert result.conclusion is EvaluationConclusion.SUCCESS
    requirement = result.requirements[0]
    assert requirement.satisfied_by == ("author:@alice",)
    assert "eligible human CODEOWNER" in requirement.explanation
    assert requirement.path_evidence[0].non_delegable is True
    assert (
        requirement.path_evidence[0].explanation
        == "covered by eligible pull-request author evidence"
    )


# Verifies XCO-005.
def test_author_evidence_only_satisfies_matching_owner_set() -> None:
    result = evaluate(
        evaluation(
            codeowners="/infra/** @example/infra\n/security/** @example/security\n",
            files=(ChangedFile(path="infra/main.tf"), ChangedFile(path="security/policy.md")),
            reviews=(),
            author=author(owner_aliases=("@example/infra",)),
            repo=repository(allow_author_as_codeowner=True),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    requirements = {requirement.owners: requirement for requirement in result.requirements}
    assert requirements[("@example/infra",)].satisfied_by == ("author:@alice",)
    assert requirements[("@example/security",)].satisfied is False


def test_ineligible_author_cannot_satisfy_direct_owner() -> None:
    result = evaluate(
        evaluation(
            codeowners="* @alice\n",
            reviews=(),
            author=author(direct_owner_eligible=False),
            repo=repository(allow_author_as_codeowner=True),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE


def test_application_cannot_approve_builtin_non_delegable_path() -> None:
    result = evaluate(
        evaluation(
            files=(ChangedFile(path=".github/extra-codeowners.toml"),),
            reviews=(app_review(),),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    evidence = result.requirements[0].path_evidence[0]
    assert evidence.non_delegable is True
    assert "security-sensitive" in evidence.explanation


def test_application_can_approve_explicitly_delegable_policy_file() -> None:
    result = evaluate(
        evaluation(
            files=(ChangedFile(path=".github/extra-codeowners.toml"),),
            reviews=(app_review(),),
            repo=repository(
                delegation(paths=(".github/extra-codeowners.toml",)),
                allow_delegation_for_policy_file=True,
            ),
        )
    )

    assert result.conclusion is EvaluationConclusion.SUCCESS
    evidence = result.requirements[0].path_evidence[0]
    assert evidence.non_delegable is False
    assert evidence.approved_apps == ("stampbot",)


def test_insecure_escape_removes_builtin_but_not_organization_guardrails() -> None:
    insecure = EvaluationOptions(allow_insecure_changes=True)
    built_in_result = evaluate(
        evaluation(
            files=(ChangedFile(path=".github/workflows/release.yml"),),
            reviews=(app_review(),),
            options=insecure,
        )
    )
    org_result = evaluate(
        evaluation(
            files=(ChangedFile(path="secrets/production.txt"),),
            reviews=(app_review(),),
            org=organization(guardrails=("/secrets/**",)),
            options=insecure,
        )
    )

    assert built_in_result.conclusion is EvaluationConclusion.SUCCESS
    assert built_in_result.warnings[0].code == "insecure_changes_enabled"
    assert "### Warnings" in built_in_result.check_output()
    assert org_result.conclusion is EvaluationConclusion.FAILURE


def test_mixed_delegated_and_uncovered_paths_require_a_human() -> None:
    repo = repository(delegation(paths=("/deps/**",), owners=("@example/infra",)))
    result = evaluate(
        evaluation(
            files=(ChangedFile(path="deps/lock.json"), ChangedFile(path="src/main.py")),
            reviews=(app_review(),),
            repo=repo,
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    evidence = {item.path: item for item in result.requirements[0].path_evidence}
    assert evidence["deps/lock.json"].approved_apps == ("stampbot",)
    assert evidence["src/main.py"].eligible_apps == ()


# Verifies XCO-005.
def test_every_distinct_owner_set_must_be_satisfied() -> None:
    codeowners = "/infra/** @example/infra\n/security/** @example/security\n"
    repo = repository(delegation(paths=("/infra/**",), owners=("@example/infra",)))
    result = evaluate(
        evaluation(
            codeowners=codeowners,
            files=(ChangedFile(path="infra/main.tf"), ChangedFile(path="security/policy.rego")),
            reviews=(app_review(),),
            repo=repo,
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert len(result.requirements) == 2
    assert sum(requirement.satisfied for requirement in result.requirements) == 1


# Verifies XCO-006.
def test_rename_evaluates_both_old_and_new_ownership() -> None:
    result = evaluate(
        evaluation(
            codeowners="/old/** @example/legacy\n/new/** @example/infra\n",
            files=(
                ChangedFile(
                    path="new/name.py",
                    previous_path="old/name.py",
                    status=ChangedFileStatus.RENAMED,
                ),
            ),
            reviews=(app_review(),),
            repo=repository(delegation(paths=("/new/**",), owners=("@example/infra",))),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert {requirement.owners for requirement in result.requirements} == {
        ("@example/legacy",),
        ("@example/infra",),
    }


def test_labels_only_restrict_app_eligibility_and_do_not_block_human() -> None:
    repo = repository(
        delegation(
            required_labels=("automated",),
            forbidden_labels=("needs-human",),
        )
    )
    app_result = evaluate(evaluation(reviews=(app_review(),), repo=repo))
    human_result = evaluate(
        evaluation(
            reviews=(human_review(owner_aliases=("@example/infra",)),),
            repo=repo,
        )
    )

    assert app_result.conclusion is EvaluationConclusion.FAILURE
    assert "label conditions" in app_result.requirements[0].path_evidence[0].explanation
    assert human_result.conclusion is EvaluationConclusion.SUCCESS


# Verifies XCO-004.
@pytest.mark.parametrize(
    "reviews",
    [
        (),
        (app_review(app_id=999),),
        (app_review(sha=OLD_SHA),),
        (app_review(state=ReviewState.DISMISSED),),
        (app_review(state=ReviewState.COMMENTED),),
        (human_review(),),
    ],
    ids=["absent", "unenrolled", "stale", "dismissed", "comment", "nonowner"],
)
def test_approval_labels_cannot_replace_eligible_review(
    reviews: tuple[PullRequestReview, ...],
) -> None:
    result = evaluate(
        evaluation(
            reviews=reviews,
            repo=repository(delegation(required_labels=("automated",))),
            labels=("automated", "bot-approved", "human-approved", "approved"),
        )
    )

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.requirements[0].satisfied is False
    assert result.requirements[0].satisfied_by == ()
    assert result.requirements[0].path_evidence[0].approved_apps == ()


# Verifies XCO-015.
@pytest.mark.parametrize("approved", [False, True], ids=["denied", "approved"])
def test_evaluator_is_repeatable_without_loading_network_or_database_adapters(
    approved: bool,
) -> None:
    data = evaluation(reviews=(app_review(),) if approved else ())
    before = data.model_dump_json()
    expected = evaluate(data)
    # A fresh interpreter cannot inherit adapters imported by other tests.
    program = """
import importlib.abc
import sys

class NoAdapters(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        blocked = (
            "httpx", "httpcore", "requests", "sqlalchemy", "sqlite3", "psycopg",
            "extra_codeowners.github", "extra_codeowners.database", "extra_codeowners.service",
        )
        if any(fullname == name or fullname.startswith(name + ".") for name in blocked):
            raise AssertionError("evaluator imported an adapter: " + fullname)

sys.meta_path.insert(0, NoAdapters())
sys.path.insert(0, sys.argv[1])
from extra_codeowners.evaluator import evaluate
from extra_codeowners.models import EvaluationInput

data = EvaluationInput.model_validate_json(sys.stdin.read())
before = data.model_dump_json()
first = evaluate(data)
assert evaluate(data) == first
assert evaluate(data.model_copy(deep=True)) == first
assert data.model_dump_json() == before
print(first.model_dump_json())
"""
    completed = subprocess.run(  # noqa: S603 - fixed program and current interpreter; no shell.
        [sys.executable, "-I", "-B", "-c", program, str(Path(__file__).resolve().parents[1])],
        input=before,
        text=True,
        capture_output=True,
        check=True,
        timeout=10,
    )

    assert json.loads(completed.stdout) == expected.model_dump(mode="json")
    assert data.model_dump_json() == before


def test_unowned_files_are_github_compatible_and_require_no_approval() -> None:
    result = evaluate(
        evaluation(
            codeowners="/src/** @example/infra\n",
            files=(ChangedFile(path="README.md"),),
            reviews=(),
        )
    )

    assert result.conclusion is EvaluationConclusion.SUCCESS
    assert result.requirements == ()
    assert result.unowned_paths == ("README.md",)


def test_invalid_codeowners_fails_closed() -> None:
    result = evaluate(evaluation(codeowners="/src/** security@example.com\n"))

    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.errors[0].code == "email_owner_unsupported"
    assert result.requirements == ()


# Verifies XCO-003.
def test_unenrolled_delegation_fails_closed() -> None:
    result = evaluate(
        evaluation(
            repo=repository(delegation(app="missing-bot")),
        )
    )
    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.errors[0].code == "unenrolled_application"


def test_disabled_repository_fails_without_evaluating_codeowners() -> None:
    result = evaluate(
        evaluation(
            codeowners="this is invalid",
            repo=RepositoryPolicy(),
        )
    )
    assert result.conclusion is EvaluationConclusion.FAILURE
    assert result.errors[0].code == "repository_policy_disabled"
    assert "disabled" in result.summary
