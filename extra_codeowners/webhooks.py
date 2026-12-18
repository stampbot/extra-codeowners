"""GitHub webhook authentication and trigger extraction."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Final, cast

from extra_codeowners.database import (
    AuthorityRequest,
    JobRequest,
    validate_base_ref_hint,
    validate_head_sha,
)
from extra_codeowners.merge_queue import (
    MergeGroupAction,
    MergeGroupTrigger,
    MergeQueueEvidenceError,
)

MAX_WEBHOOK_BYTES: Final = 10 * 1024 * 1024
PULL_REQUEST_ACTIONS: Final = frozenset(
    {
        "opened",
        "reopened",
        "synchronize",
        "ready_for_review",
        "converted_to_draft",
        "edited",
        "labeled",
        "unlabeled",
        "closed",
    }
)
REVIEW_ACTIONS: Final = frozenset({"submitted", "edited", "dismissed"})
CODEOWNERS_PATHS: Final = frozenset({".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"})
RE_EVALUATE_ACTION_IDENTIFIER: Final = "re-evaluate"


class WebhookError(ValueError):
    """A webhook cannot be safely authenticated or interpreted."""


@dataclass(frozen=True, slots=True)
class VerifiedWebhook:
    """Authenticated delivery metadata and parsed payload."""

    delivery_id: str
    event: str
    action: str
    payload: dict[str, Any]


def merge_group_trigger(webhook: VerifiedWebhook) -> MergeGroupTrigger | None:
    """Read candidate identity from a delivery after signature verification."""
    if webhook.event != "merge_group":
        return None
    action = webhook.action
    if action != "checks_requested" and action != "destroyed":
        return None
    try:
        return MergeGroupTrigger.from_payload(cast(MergeGroupAction, action), webhook.payload)
    except MergeQueueEvidenceError as error:
        raise WebhookError(str(error)) from error


def validate_webhook_headers(
    signature: str | None,
    delivery_id: str | None,
    event: str | None,
) -> tuple[str, str, str]:
    """Reject malformed envelopes before allocating a request body."""
    if not signature or not signature.startswith("sha256="):
        msg = "missing or malformed X-Hub-Signature-256"
        raise WebhookError(msg)
    if not delivery_id or len(delivery_id) > 128:
        msg = "missing or malformed X-GitHub-Delivery"
        raise WebhookError(msg)
    if not event or len(event) > 128:
        msg = "missing or malformed X-GitHub-Event"
        raise WebhookError(msg)
    if re.fullmatch(r"sha256=[0-9a-f]{64}", signature) is None:
        raise WebhookError("missing or malformed X-Hub-Signature-256")
    return signature, delivery_id, event


def verify_webhook(
    body: bytes,
    *,
    signature: str | None,
    delivery_id: str | None,
    event: str | None,
    secret: str,
) -> VerifiedWebhook:
    """Authenticate a GitHub webhook before parsing user-controlled JSON."""
    if len(body) > MAX_WEBHOOK_BYTES:
        msg = "webhook payload exceeds the 10 MiB limit"
        raise WebhookError(msg)
    signature, delivery_id, event = validate_webhook_headers(signature, delivery_id, event)
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        msg = "webhook signature mismatch"
        raise WebhookError(msg)
    try:
        parsed = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        msg = "webhook body is not valid JSON"
        raise WebhookError(msg) from error
    if not isinstance(parsed, dict):
        msg = "webhook JSON root must be an object"
        raise WebhookError(msg)
    action = parsed.get("action", "")
    if not isinstance(action, str):
        msg = "webhook action must be a string"
        raise WebhookError(msg)
    return VerifiedWebhook(delivery_id, event, action, parsed)


def _positive_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        msg = f"webhook {field} must be a positive integer"
        raise WebhookError(msg)
    return value


def _repository_name(payload: dict[str, Any]) -> str:
    repository = payload.get("repository")
    if not isinstance(repository, dict) or not isinstance(repository.get("full_name"), str):
        msg = "webhook omitted repository.full_name"
        raise WebhookError(msg)
    full_name = str(repository["full_name"])
    if full_name.count("/") != 1 or any(part == "" for part in full_name.split("/")):
        raise WebhookError("webhook repository.full_name must be owner/repository")
    return full_name.lower()


def _installation_id(payload: dict[str, Any]) -> int:
    installation = payload.get("installation")
    if not isinstance(installation, dict):
        msg = "webhook omitted installation"
        raise WebhookError(msg)
    return _positive_int(installation.get("id"), "installation.id")


def _head_sha(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise WebhookError(f"webhook {field} must be a non-empty commit identifier")
    try:
        return validate_head_sha(value)
    except ValueError as error:
        raise WebhookError(
            f"webhook {field} must be exactly 40 or 64 lowercase hexadecimal characters"
        ) from error


def _pull_request_job(
    webhook: VerifiedWebhook,
    *,
    allow_closed: bool = False,
) -> JobRequest | None:
    pull = webhook.payload.get("pull_request")
    if not isinstance(pull, dict):
        msg = "webhook omitted pull_request"
        raise WebhookError(msg)
    pull_state = pull.get("state")
    if pull_state not in {"open", "closed"}:
        raise WebhookError("webhook pull_request.state must be open or closed")
    if pull_state == "closed" and not allow_closed:
        return None
    number = _positive_int(pull.get("number") or webhook.payload.get("number"), "pull number")
    head = pull.get("head")
    if not isinstance(head, dict):
        raise WebhookError("webhook omitted pull_request.head")
    head_sha = _head_sha(head.get("sha"), "pull_request.head.sha")
    base = pull.get("base")
    raw_base_ref = base.get("ref") if isinstance(base, dict) else None
    try:
        base_ref_hint = validate_base_ref_hint(raw_base_ref)
    except ValueError:
        # Scheduling hints are optional. Ignore malformed/overlong branch data
        # rather than dropping a signed event that still carries a valid head.
        base_ref_hint = None
    return JobRequest(
        installation_id=_installation_id(webhook.payload),
        repository_full_name=_repository_name(webhook.payload),
        pull_number=number,
        reason=f"{webhook.event}.{webhook.action or 'received'}",
        head_sha_hint=head_sha,
        base_ref_hint=base_ref_hint,
    )


def _check_run_job(
    webhook: VerifiedWebhook,
    *,
    expected_app_id: int | None,
) -> JobRequest | None:
    """Map one managed Check Run re-request or action to its exact pull request."""
    check_run = webhook.payload.get("check_run")
    if not isinstance(check_run, dict):
        raise WebhookError("webhook omitted check_run")
    if expected_app_id is not None:
        source = check_run.get("app")
        source_id = source.get("id") if isinstance(source, dict) else None
        if isinstance(source_id, bool) or source_id != expected_app_id:
            return None
    if webhook.action == "requested_action":
        requested_action = webhook.payload.get("requested_action")
        if (
            not isinstance(requested_action, dict)
            or requested_action.get("identifier") != RE_EVALUATE_ACTION_IDENTIFIER
        ):
            return None
    pulls = check_run.get("pull_requests")
    if not isinstance(pulls, list) or len(pulls) != 1 or not isinstance(pulls[0], dict):
        return None
    number = _positive_int(pulls[0].get("number"), "check_run pull number")
    head_sha = _head_sha(check_run.get("head_sha"), "check_run.head_sha")
    reason = (
        "check_run.requested_action.re-evaluate"
        if webhook.action == "requested_action"
        else "check_run.rerequested"
    )
    return JobRequest(
        installation_id=_installation_id(webhook.payload),
        repository_full_name=_repository_name(webhook.payload),
        pull_number=number,
        reason=reason,
        head_sha_hint=head_sha,
    )


def _push_authority_job(
    webhook: VerifiedWebhook,
    *,
    policy_path: str,
    org_config_repository: str,
) -> AuthorityRequest | None:
    payload = webhook.payload
    if payload.get("deleted") is True:
        return None
    ref = payload.get("ref")
    if not isinstance(ref, str) or not ref.startswith("refs/heads/"):
        return None
    branch = ref.removeprefix("refs/heads/")
    repository = payload.get("repository")
    if not isinstance(repository, dict):
        raise WebhookError("webhook omitted repository")
    full_name = _repository_name(payload)
    repository_name = full_name.split("/", 1)[-1]

    if repository_name != org_config_repository.lower():
        # Every base-branch push can change a pull request's merge base and
        # therefore its changed files and applicable CODEOWNERS rules. The
        # fan-out later narrows this event to PRs whose base ref is ``branch``.
        return AuthorityRequest(
            installation_id=_installation_id(payload),
            repository_full_name=full_name,
            base_ref=branch,
            reason="push.repository_base",
        )

    default_branch = repository.get("default_branch")
    if not isinstance(default_branch, str) or branch != default_branch:
        return None

    # GitHub bounds the commits included in a push payload. Only the shared
    # organization-policy repository can safely use path filtering, and any
    # missing, malformed, or truncated evidence must conservatively fan out.
    commits = payload.get("commits")
    changed: set[str] = set()
    malformed = not isinstance(commits, list)
    if isinstance(commits, list):
        for commit in commits:
            if not isinstance(commit, dict):
                malformed = True
                continue
            for field in ("added", "modified", "removed"):
                paths = commit.get(field)
                if not isinstance(paths, list) or any(not isinstance(path, str) for path in paths):
                    malformed = True
                    continue
                changed.update(paths)
    distinct_size = payload.get("distinct_size")
    if (
        isinstance(distinct_size, int)
        and not isinstance(distinct_size, bool)
        and distinct_size >= 0
    ):
        valid_distinct_size = True
        reported_commit_count = distinct_size
    else:
        valid_distinct_size = False
        reported_commit_count = 0
    forced = payload.get("forced")
    truncated = (
        malformed
        or not valid_distinct_size
        or not isinstance(commits, list)
        or reported_commit_count > len(commits)
        or forced is not False
    )
    if not truncated and policy_path not in changed:
        return None
    return AuthorityRequest(
        installation_id=_installation_id(payload),
        repository_full_name=None,
        base_ref=None,
        reason="push.organization_policy",
    )


def _single_added_repository(payload: dict[str, Any], org_config_repository: str) -> str | None:
    """Narrow an unambiguous ordinary addition; retain broad fencing otherwise."""
    added = payload.get("repositories_added")
    if not isinstance(added, list) or len(added) != 1 or payload.get("repositories_removed") != []:
        return None
    repository = added[0]
    installation = payload.get("installation")
    if not isinstance(repository, dict) or not isinstance(installation, dict):
        return None
    account = installation.get("account")
    if not isinstance(account, dict):
        return None
    return _ordinary_repository_name(repository, account, org_config_repository)


def _ordinary_repository_name(
    repository: dict[str, Any], account: dict[str, Any], org_config_repository: str
) -> str | None:
    """Validate a repository identity against its declared owning account."""
    login = account.get("login")
    full_name = repository.get("full_name")
    name = repository.get("name")
    repository_id = repository.get("id")
    if (
        not isinstance(login, str)
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login) is None
        or not isinstance(name, str)
        or re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) is None
        or name in {".", ".."}
        or not isinstance(full_name, str)
        or full_name.lower() != f"{login}/{name}".lower()
        or type(repository_id) is not int
        or repository_id <= 0
        or name.lower() == org_config_repository.lower()
    ):
        return None
    return full_name.lower()


def _team_added_repository(payload: dict[str, Any], org_config_repository: str) -> str | None:
    """Limit a repository access grant only when its signed context agrees."""
    repository = payload.get("repository")
    organization = payload.get("organization")
    team = payload.get("team")
    installation = payload.get("installation")
    if (
        not isinstance(repository, dict)
        or not isinstance(organization, dict)
        or not isinstance(team, dict)
        or not isinstance(installation, dict)
    ):
        return None
    owner = repository.get("owner")
    organization_id = organization.get("id")
    login = organization.get("login")
    team_id = team.get("id")
    if (
        type(organization_id) is not int
        or organization_id <= 0
        or not isinstance(login, str)
        or type(team_id) is not int
        or team_id <= 0
        or not isinstance(owner, dict)
        or type(owner.get("id")) is not int
        or owner["id"] != organization_id
        or owner.get("type") != "Organization"
        or not isinstance(owner.get("login"), str)
        or owner["login"].lower() != login.lower()
    ):
        return None
    # Most team deliveries carry only installation.id/node_id. If richer
    # account context is supplied, a conflict must retain the broad fallback.
    if "account" in installation:
        account = installation["account"]
        if (
            not isinstance(account, dict)
            or type(account.get("id")) is not int
            or account["id"] != organization_id
            or account.get("type", "Organization") != "Organization"
            or not isinstance(account.get("login"), str)
            or account["login"].lower() != login.lower()
        ):
            return None
    return _ordinary_repository_name(repository, organization, org_config_repository)


def evaluation_job(
    webhook: VerifiedWebhook,
    *,
    policy_path: str = ".github/extra-codeowners.toml",
    org_config_repository: str = ".github",
    expected_app_id: int | None = None,
) -> JobRequest | AuthorityRequest | None:
    """Map a verified delivery to evaluation or authority fan-out work."""
    if webhook.event == "pull_request":
        return (
            _pull_request_job(webhook, allow_closed=webhook.action == "closed")
            if webhook.action in PULL_REQUEST_ACTIONS
            else None
        )
    if webhook.event == "pull_request_review":
        # A comment never supersedes an opinionated review. Keep dismissals
        # and ambiguous payloads on the normal path to refresh the evidence.
        if webhook.action in {"submitted", "edited"}:
            review = webhook.payload.get("review")
            state = review.get("state") if isinstance(review, dict) else None
            if isinstance(state, str) and state.lower() == "commented":
                return None
        return _pull_request_job(webhook) if webhook.action in REVIEW_ACTIONS else None
    if webhook.event == "check_run" and webhook.action in {"rerequested", "requested_action"}:
        return _check_run_job(webhook, expected_app_id=expected_app_id)
    if webhook.event == "push":
        return _push_authority_job(
            webhook,
            policy_path=policy_path,
            org_config_repository=org_config_repository,
        )
    if webhook.event == "repository":
        repository = webhook.payload.get("repository")
        if not isinstance(repository, dict):
            raise WebhookError("webhook omitted repository")
        full_name = _repository_name(webhook.payload)
        repository_name = full_name.split("/", 1)[-1]
        changes = webhook.payload.get("changes")
        previous_name: str | None = None
        default_branch_changed = False
        if isinstance(changes, dict):
            repository_change = changes.get("repository")
            if isinstance(repository_change, dict):
                name_change = repository_change.get("name")
                if isinstance(name_change, dict) and isinstance(name_change.get("from"), str):
                    previous_name = str(name_change["from"])
            default_branch_changed = "default_branch" in changes
        org_repository_affected = repository_name == org_config_repository.lower() or (
            previous_name is not None and previous_name.lower() == org_config_repository.lower()
        )
        if org_repository_affected and (
            webhook.action in {"deleted", "renamed", "transferred"}
            or (webhook.action == "edited" and default_branch_changed)
        ):
            return AuthorityRequest(
                installation_id=_installation_id(webhook.payload),
                repository_full_name=None,
                base_ref=None,
                reason=f"repository.{webhook.action}",
            )
        if webhook.action in {"renamed", "transferred", "unarchived"}:
            # Mutable repository names are API routes, not durable identities.
            # Fence the whole installation so an old-name in-flight evaluation
            # cannot race work discovered under the new route. Unarchive also
            # revisits checks that were intentionally skipped while archived.
            return AuthorityRequest(
                installation_id=_installation_id(webhook.payload),
                repository_full_name=None,
                base_ref=None,
                reason=f"repository.{webhook.action}",
            )
        return None
    if webhook.event in {"label", "member", "team_add"}:
        return AuthorityRequest(
            installation_id=_installation_id(webhook.payload),
            repository_full_name=_repository_name(webhook.payload),
            base_ref=None,
            reason=f"{webhook.event}.{webhook.action or 'received'}",
        )
    if webhook.event == "team" and webhook.action == "added_to_repository":
        return AuthorityRequest(
            installation_id=_installation_id(webhook.payload),
            repository_full_name=_team_added_repository(webhook.payload, org_config_repository),
            base_ref=None,
            reason="team.added_to_repository",
        )
    if webhook.event in {"membership", "organization", "team"}:
        return AuthorityRequest(
            installation_id=_installation_id(webhook.payload),
            repository_full_name=None,
            base_ref=None,
            reason=f"{webhook.event}.{webhook.action or 'received'}",
        )
    if webhook.event == "installation" and webhook.action in {
        "created",
        "unsuspend",
        "new_permissions_accepted",
    }:
        return AuthorityRequest(
            installation_id=_installation_id(webhook.payload),
            repository_full_name=None,
            base_ref=None,
            reason=f"installation.{webhook.action}",
        )
    if webhook.event == "installation_repositories":
        if webhook.action == "added":
            return AuthorityRequest(
                installation_id=_installation_id(webhook.payload),
                repository_full_name=_single_added_repository(
                    webhook.payload, org_config_repository
                ),
                base_ref=None,
                reason="installation_repositories.added",
            )
        if webhook.action == "removed":
            removed = webhook.payload.get("repositories_removed")
            malformed = not isinstance(removed, list) or not removed
            organization_policy_removed = False
            if isinstance(removed, list):
                for repository in removed:
                    if not isinstance(repository, dict):
                        malformed = True
                        continue
                    removed_full_name = repository.get("full_name")
                    if (
                        not isinstance(removed_full_name, str)
                        or removed_full_name.count("/") != 1
                        or any(part == "" for part in removed_full_name.split("/"))
                    ):
                        malformed = True
                        continue
                    repository_name = removed_full_name.rsplit("/", 1)[-1]
                    organization_policy_removed |= (
                        repository_name.lower() == org_config_repository.lower()
                    )
            if malformed or organization_policy_removed:
                # Losing the shared policy source can invalidate application
                # enrollment across every still-accessible target repository.
                # Malformed evidence is treated as that security-sensitive case.
                return AuthorityRequest(
                    installation_id=_installation_id(webhook.payload),
                    repository_full_name=None,
                    base_ref=None,
                    reason="installation_repositories.removed",
                )
            # The App has already lost the capability needed to revoke a check
            # in an ordinary removed target repository. Operators must follow
            # the documented access-removal sequence for that case.
            return None
    if webhook.event == "installation_target" and webhook.action == "renamed":
        return AuthorityRequest(
            installation_id=_installation_id(webhook.payload),
            repository_full_name=None,
            base_ref=None,
            reason="installation_target.renamed",
        )
    return None
