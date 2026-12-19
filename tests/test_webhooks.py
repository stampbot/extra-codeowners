import hashlib
import hmac
import json

import pytest

from extra_codeowners.database import AuthorityRequest, JobRequest
from extra_codeowners.webhooks import (
    MAX_WEBHOOK_BYTES,
    VerifiedWebhook,
    WebhookError,
    evaluation_job,
    verify_webhook,
)


def signed(payload: dict[str, object], event: str = "pull_request") -> VerifiedWebhook:
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
    return verify_webhook(
        body,
        signature=signature,
        delivery_id="delivery-id",
        event=event,
        secret="secret",
    )


def pull_payload(action: str = "opened") -> dict[str, object]:
    return {
        "action": action,
        "installation": {"id": 10},
        "repository": {"full_name": "example/project"},
        "number": 7,
        "pull_request": {
            "number": 7,
            "state": "open",
            "head": {"sha": "a" * 40},
        },
    }


@pytest.mark.parametrize("action", ["review_requested", "review_request_removed"])
def test_reviewer_assignment_is_not_review_evidence(action: str) -> None:
    # Verifies XCO-013 and XCO-014. Only the actual review changes the assessment.
    assert evaluation_job(signed(pull_payload(action))) is None
    for review in ("submitted", "edited", "dismissed"):
        assert isinstance(
            evaluation_job(signed(pull_payload(review), "pull_request_review")), JobRequest
        )
    for trigger in ("opened", "labeled", "unlabeled", "synchronize"):
        assert isinstance(evaluation_job(signed(pull_payload(trigger))), JobRequest)


@pytest.mark.parametrize("action", ["submitted", "edited"])
@pytest.mark.parametrize("state", ["commented", "COMMENTED"])
def test_comment_only_review_does_not_reset_check(action: str, state: str) -> None:
    payload = {**pull_payload(action), "review": {"state": state}}
    assert evaluation_job(signed(payload, "pull_request_review")) is None


@pytest.mark.parametrize(
    ("action", "review"),
    [
        ("submitted", {"state": "approved"}),
        ("edited", {"state": "changes_requested"}),
        ("dismissed", {"state": "commented"}),
        ("edited", {"state": "unknown"}),
        ("submitted", {"state": None}),
        ("submitted", None),
    ],
)
def test_other_review_events_still_refresh_evidence(action: str, review: object) -> None:
    # Verifies XCO-013 and XCO-014.
    payload = {**pull_payload(action), "review": review}
    assert isinstance(evaluation_job(signed(payload, "pull_request_review")), JobRequest)


def test_valid_pull_request_trigger_becomes_job() -> None:
    job = evaluation_job(signed(pull_payload()))

    assert isinstance(job, JobRequest)
    assert job.repository_full_name == "example/project"
    assert job.pull_number == 7
    assert job.reason == "pull_request.opened"
    assert job.base_ref_hint is None


def test_pull_request_trigger_captures_valid_base_ref_hint() -> None:
    payload = pull_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["base"] = {"ref": "release/2026"}

    job = evaluation_job(signed(payload))

    assert isinstance(job, JobRequest)
    assert job.base_ref_hint == "release/2026"


@pytest.mark.parametrize(
    "base",
    [None, {}, {"ref": ""}, {"ref": "x" * 256}, {"ref": 17}, {"ref": "bad\nref"}],
)
def test_malformed_optional_base_ref_hint_does_not_drop_signed_pull_event(base: object) -> None:
    payload = pull_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["base"] = base

    job = evaluation_job(signed(payload))

    assert isinstance(job, JobRequest)
    assert job.head_sha_hint == "a" * 40
    assert job.base_ref_hint is None


def test_closed_pull_request_becomes_exact_head_work() -> None:
    payload = pull_payload("closed")
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["state"] = "closed"

    job = evaluation_job(signed(payload))

    assert isinstance(job, JobRequest)
    assert job.reason == "pull_request.closed"


def test_review_dismissal_triggers_re_evaluation() -> None:
    webhook = signed(pull_payload("dismissed"), event="pull_request_review")

    job = evaluation_job(webhook)

    assert job is not None
    assert job.reason == "pull_request_review.dismissed"


def test_mapped_closed_pull_request_review_is_ignored() -> None:
    payload = pull_payload("submitted")
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["state"] = "closed"

    assert evaluation_job(signed(payload, event="pull_request_review")) is None


@pytest.mark.parametrize("pull_state", [None, "", "draft", 1, True])
def test_mapped_pull_request_requires_known_state(pull_state: object) -> None:
    payload = pull_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["state"] = pull_state

    with pytest.raises(WebhookError, match=r"pull_request\.state"):
        evaluation_job(signed(payload))


@pytest.mark.parametrize(
    "head",
    [
        None,
        {},
        {"sha": ""},
        {"sha": "a" * 39},
        {"sha": "a" * 41},
        {"sha": "a" * 63},
        {"sha": "a" * 65},
        {"sha": "A" * 40},
        {"sha": "a" * 39 + " "},
        {"sha": "a" * 39 + "/"},
        {"sha": "é" * 40},
    ],
)
def test_direct_pull_trigger_requires_authoritative_canonical_head(
    head: object,
) -> None:
    payload = pull_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["head"] = head

    with pytest.raises(WebhookError, match="head"):
        evaluation_job(signed(payload))


def test_invalid_signature_is_rejected_before_json_is_trusted() -> None:
    with pytest.raises(WebhookError, match="signature mismatch"):
        verify_webhook(
            b'{"action":"opened"}',
            signature="sha256=" + "0" * 64,
            delivery_id="delivery-id",
            event="pull_request",
            secret="secret",
        )


def test_missing_delivery_header_is_rejected() -> None:
    body = b"{}"
    signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
    with pytest.raises(WebhookError, match="X-GitHub-Delivery"):
        verify_webhook(
            body,
            signature=signature,
            delivery_id=None,
            event="ping",
            secret="secret",
        )


@pytest.mark.parametrize(
    ("body", "signature", "delivery", "event", "message"),
    [
        (b"{}", None, "delivery", "ping", "Signature"),
        (b"{}", "sha256=bad", None, "ping", "Delivery"),
        (b"{}", "sha256=bad", "delivery", None, "Event"),
        (b"[]", "valid", "delivery", "ping", "root must be an object"),
        (b"not-json", "valid", "delivery", "ping", "not valid JSON"),
    ],
)
def test_malformed_envelopes_are_rejected(
    body: bytes,
    signature: str | None,
    delivery: str | None,
    event: str | None,
    message: str,
) -> None:
    if signature == "valid":
        signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
    with pytest.raises(WebhookError, match=message):
        verify_webhook(
            body,
            signature=signature,
            delivery_id=delivery,
            event=event,
            secret="secret",
        )


def test_oversized_payload_is_rejected_before_signature_work() -> None:
    with pytest.raises(WebhookError, match="10 MiB"):
        verify_webhook(
            b"x" * (MAX_WEBHOOK_BYTES + 1),
            signature="sha256=unused",
            delivery_id="delivery",
            event="ping",
            secret="secret",
        )


def test_check_run_rerequest_maps_single_pull() -> None:
    webhook = signed(
        {
            "action": "rerequested",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "check_run": {
                "head_sha": "a" * 40,
                "pull_requests": [{"number": 7}],
            },
        },
        event="check_run",
    )

    job = evaluation_job(webhook)

    assert job is not None
    assert job.reason == "check_run.rerequested"


def test_check_run_rerequest_requires_authoritative_head() -> None:
    webhook = signed(
        {
            "action": "rerequested",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "check_run": {
                "pull_requests": [{"number": 7}],
            },
        },
        event="check_run",
    )

    with pytest.raises(WebhookError, match=r"check_run\.head_sha"):
        evaluation_job(webhook)


def test_check_run_re_evaluate_action_maps_single_pull() -> None:
    webhook = signed(
        {
            "action": "requested_action",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "requested_action": {"identifier": "re-evaluate"},
            "check_run": {
                "app": {"id": 123},
                "head_sha": "a" * 40,
                "pull_requests": [{"number": 7}],
            },
        },
        event="check_run",
    )

    job = evaluation_job(webhook, expected_app_id=123)

    assert isinstance(job, JobRequest)
    assert job.reason == "check_run.requested_action.re-evaluate"


@pytest.mark.parametrize(
    "check_run_app_id, action_identifier",
    [(456, "re-evaluate"), (123, "unrecognized")],
)
def test_check_run_re_evaluate_ignores_foreign_or_unknown_actions(
    check_run_app_id: int,
    action_identifier: str,
) -> None:
    webhook = signed(
        {
            "action": "requested_action",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "requested_action": {"identifier": action_identifier},
            "check_run": {
                "app": {"id": check_run_app_id},
                "head_sha": "a" * 40,
                "pull_requests": [{"number": 7}],
            },
        },
        event="check_run",
    )

    assert evaluation_job(webhook, expected_app_id=123) is None


def test_installation_event_becomes_installation_authority_job() -> None:
    webhook = signed({"action": "created", "installation": {"id": 10}}, event="installation")

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None
    assert job.base_ref is None


def added_repository_payload() -> dict[str, object]:
    return {
        "action": "added",
        "installation": {"id": 10, "account": {"login": "Example"}},
        "repositories_added": [{"id": 42, "name": "Project", "full_name": "Example/Project"}],
        "repositories_removed": [],
    }


def test_single_ordinary_repository_addition_fences_only_that_repository() -> None:
    webhook = signed(added_repository_payload(), event="installation_repositories")

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.installation_id == 10
    assert job.repository_full_name == "example/project"
    assert job.base_ref is None
    assert job.reason == "installation_repositories.added"


@pytest.mark.parametrize("policy_repository", [".github", "Project", "Custom-Policy"])
def test_adding_shared_policy_repository_always_fences_whole_installation(
    policy_repository: str,
) -> None:
    payload = added_repository_payload()
    payload["repositories_added"] = [
        {"id": 42, "name": policy_repository.upper(), "full_name": f"Example/{policy_repository}"}
    ]

    job = evaluation_job(
        signed(payload, event="installation_repositories"),
        org_config_repository=policy_repository,
    )

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


@pytest.mark.parametrize(
    "replacement",
    [
        None,
        [],
        "invalid",
        [None],
        [{}],
        [{"id": True}],
        [{"id": 1, "name": "Project", "full_name": "Other/Project"}],
        [{"id": 1, "name": "Project", "full_name": "Example/Different"}],
        [{"id": 1, "name": "..", "full_name": "Example/.."}],
        [{"id": 1, "name": "a/b", "full_name": "Example/a/b"}],
        [{"id": 0, "name": "Project", "full_name": "Example/Project"}],
        [{"id": "42", "name": "Project", "full_name": "Example/Project"}],
        [{"id": 42, "name": "Project", "full_name": "Example/Project"}] * 2,
    ],
)
def test_ambiguous_repository_addition_retains_installation_fence(replacement: object) -> None:
    payload = added_repository_payload()
    payload["repositories_added"] = replacement

    job = evaluation_job(signed(payload, event="installation_repositories"))

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


@pytest.mark.parametrize("removed", [None, "invalid", [{}], [{"full_name": "Example/.github"}]])
def test_repository_addition_with_removals_retains_installation_fence(removed: object) -> None:
    payload = added_repository_payload()
    payload["repositories_removed"] = removed

    job = evaluation_job(signed(payload, event="installation_repositories"))

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


@pytest.mark.parametrize(
    "account", [None, {}, {"login": None}, {"login": "Other"}, {"login": ".."}]
)
def test_repository_addition_without_matching_account_retains_installation_fence(
    account: object,
) -> None:
    payload = added_repository_payload()
    payload["installation"] = {"id": 10, "account": account}

    job = evaluation_job(signed(payload, event="installation_repositories"))

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_removing_organization_policy_repository_fans_out_installation() -> None:
    webhook = signed(
        {
            "action": "removed",
            "installation": {"id": 10},
            "repositories_removed": [{"full_name": "Example/.GitHub"}],
        },
        event="installation_repositories",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None
    assert job.reason == "installation_repositories.removed"


@pytest.mark.parametrize("repositories_removed", [None, [], "malformed", [{}]])
def test_malformed_repository_removal_fans_out_conservatively(
    repositories_removed: object,
) -> None:
    webhook = signed(
        {
            "action": "removed",
            "installation": {"id": 10},
            "repositories_removed": repositories_removed,
        },
        event="installation_repositories",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_removing_only_an_ordinary_target_repository_is_acknowledged_without_work() -> None:
    webhook = signed(
        {
            "action": "removed",
            "installation": {"id": 10},
            "repositories_removed": [{"full_name": "example/project"}],
        },
        event="installation_repositories",
    )

    assert evaluation_job(webhook) is None


def test_every_repository_branch_push_fans_out_to_matching_base_ref() -> None:
    webhook = signed(
        {
            "ref": "refs/heads/main",
            "installation": {"id": 10},
            "repository": {
                "full_name": "example/project",
                "default_branch": "main",
            },
            "commits": [{"added": [], "modified": ["README.md"], "removed": []}],
            "distinct_size": 1,
        },
        event="push",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name == "example/project"
    assert job.base_ref == "main"
    assert job.reason == "push.repository_base"


def test_org_policy_push_fans_out_installation_and_ignores_unrelated_complete_push() -> None:
    payload = {
        "ref": "refs/heads/main",
        "forced": False,
        "installation": {"id": 10},
        "repository": {"full_name": "example/.github", "default_branch": "main"},
        "commits": [
            {
                "added": [],
                "modified": [".github/extra-codeowners.toml"],
                "removed": [],
            }
        ],
        "distinct_size": 1,
    }

    job = evaluation_job(signed(payload, event="push"))
    payload["commits"] = [{"added": [], "modified": ["profile/README.md"], "removed": []}]

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None
    assert evaluation_job(signed(payload, event="push")) is None


def test_malformed_org_push_evidence_fans_out_conservatively() -> None:
    webhook = signed(
        {
            "ref": "refs/heads/main",
            "installation": {"id": 10},
            "repository": {"full_name": "example/.github", "default_branch": "main"},
            "commits": "truncated",
            "distinct_size": None,
        },
        event="push",
    )

    assert isinstance(evaluation_job(webhook), AuthorityRequest)


def test_forced_org_policy_branch_reset_fans_out_even_without_changed_paths() -> None:
    webhook = signed(
        {
            "ref": "refs/heads/main",
            "forced": True,
            "installation": {"id": 10},
            "repository": {"full_name": "example/.github", "default_branch": "main"},
            "commits": [],
            "distinct_size": 0,
        },
        event="push",
    )

    assert isinstance(evaluation_job(webhook), AuthorityRequest)


def test_org_policy_repository_matching_is_case_insensitive() -> None:
    webhook = signed(
        {
            "ref": "refs/heads/main",
            "forced": False,
            "installation": {"id": 10},
            "repository": {"full_name": "Example/Policies", "default_branch": "main"},
            "commits": [
                {
                    "added": [],
                    "modified": [".github/extra-codeowners.toml"],
                    "removed": [],
                }
            ],
            "distinct_size": 1,
        },
        event="push",
    )

    job = evaluation_job(webhook, org_config_repository="Policies")

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_label_definition_change_fans_out_repository() -> None:
    webhook = signed(
        {
            "action": "edited",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "label": {"name": "automation-approved"},
        },
        event="label",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name == "example/project"
    assert job.base_ref is None


def test_organization_membership_change_fans_out_installation() -> None:
    webhook = signed(
        {
            "action": "member_removed",
            "installation": {"id": 10},
            "organization": {"login": "example"},
        },
        event="organization",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_org_config_default_branch_change_fans_out_installation() -> None:
    webhook = signed(
        {
            "action": "edited",
            "installation": {"id": 10},
            "repository": {"full_name": "example/.github"},
            "changes": {"default_branch": {"from": "main"}},
        },
        event="repository",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None
    assert job.reason == "repository.edited"


def test_unrelated_repository_edit_is_ignored() -> None:
    webhook = signed(
        {
            "action": "edited",
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "changes": {"description": {"from": "old"}},
        },
        event="repository",
    )

    assert evaluation_job(webhook) is None


@pytest.mark.parametrize("action", ["renamed", "transferred", "unarchived"])
def test_repository_identity_or_archive_change_fans_out_installation(action: str) -> None:
    webhook = signed(
        {
            "action": action,
            "installation": {"id": 10},
            "repository": {"full_name": "example/project"},
            "changes": {"repository": {"name": {"from": "old-project"}}},
        },
        event="repository",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_installation_target_rename_fans_out_installation() -> None:
    webhook = signed(
        {
            "action": "renamed",
            "installation": {"id": 10},
            "account": {"login": "renamed-example"},
        },
        event="installation_target",
    )

    job = evaluation_job(webhook)

    assert isinstance(job, AuthorityRequest)
    assert job.repository_full_name is None


def test_webhook_repository_name_is_normalized_for_queue_identity() -> None:
    payload = pull_payload()
    payload["repository"] = {"full_name": "Example/Project"}

    job = evaluation_job(signed(payload))

    assert job is not None
    assert job.repository_full_name == "example/project"
