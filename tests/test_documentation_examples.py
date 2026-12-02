"""Keep published documentation examples aligned with executable policy models."""

import argparse
import re
import tomllib
from pathlib import Path
from threading import Thread

from examples.tutorial.relay_probe import ProbeHandler, ProbeServer, _signature, send
from extra_codeowners.models import OrganizationPolicy, RepositoryPolicy
from extra_codeowners.policy import compile_policy
from tools.evaluation_beta import BetaConfig

ROOT = Path(__file__).resolve().parents[1]
POLICY_EXAMPLES = ROOT / "examples" / "policy"
BETA_PREFLIGHT_EXAMPLE = ROOT / "examples" / "evaluation-beta" / "preflight.toml"
FIRST_CHECK_TUTORIAL = ROOT / "docs" / "tutorials" / "development-installation.md"
CONFIGURATION_GUIDE = ROOT / "docs" / "how-to" / "configure.md"
POLICY_RECIPES = ROOT / "docs" / "how-to" / "policy-recipes.md"
TROUBLESHOOT_CHECK = ROOT / "docs" / "how-to" / "troubleshoot-check.md"
UPGRADE_RUNBOOK = ROOT / "docs" / "how-to" / "upgrade.md"
CLOUDFLARED_VERSION = "2026.7.2"
CLOUDFLARED_CONFIG = ROOT / "mise.tutorial.toml"
CLOUDFLARED_ASSETS = {
    "linux-x64": (
        "cloudflared-linux-amd64",
        "sha256:ec905ea7b7e327ff8abdde8cb64697a2152de74dbcdbf6aec9db8364eb3886cd",
    ),
    "linux-arm64": (
        "cloudflared-linux-arm64",
        "sha256:405df476437e027fc6d18729a5a77155c0a33a6082aeee60a799a688f3052e66",
    ),
    "macos-x64": (
        "cloudflared-darwin-amd64.tgz",
        "sha256:4ee0d3b48a990a2f9b5faec5838f73ec1f400aa8e0a4864be576adfafec406cb",
    ),
    "macos-arm64": (
        "cloudflared-darwin-arm64.tgz",
        "sha256:2086e51c61d6565781d84117a5007d0c826d03ffdc74acb91c08c167f9f8cd7c",
    ),
}


def test_production_container_context_excludes_documentation_and_test_inputs() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()

    assert "COPY pyproject.toml uv.lock README.md LICENSE ./" in dockerfile
    assert "COPY extra_codeowners/ ./extra_codeowners/" in dockerfile
    assert "COPY docs/" not in dockerfile
    assert "COPY examples/" not in dockerfile
    assert dockerignore == [
        "*",
        "!Dockerfile",
        "!LICENSE",
        "!README.md",
        "!pyproject.toml",
        "!uv.lock",
        "!extra_codeowners/",
        "!extra_codeowners/**",
        "**/__pycache__/",
        "**/*.pyc",
        "**/*.pyo",
    ]


def test_published_policy_pair_compiles_and_preserves_its_guardrails() -> None:
    organization = OrganizationPolicy.from_toml(
        (POLICY_EXAMPLES / "organization.toml").read_text(encoding="utf-8")
    )
    repository = RepositoryPolicy.from_toml(
        (POLICY_EXAMPLES / "repository.toml").read_text(encoding="utf-8")
    )

    compiled = compile_policy(organization, repository)

    assert repository.enabled
    assert compiled.is_non_delegable("infrastructure/production/main.tf")
    assert compiled.is_non_delegable(".github/extra-codeowners.toml")
    assert compiled.delegation_decisions(
        "uv.lock",
        frozenset({"@example-org/platform"}),
        frozenset({"automation-approved"}),
    )[0].eligible
    assert not compiled.delegation_decisions(
        "docs/guide.md",
        frozenset({"@example-org/platform"}),
        frozenset({"automation-approved", "needs-security-review"}),
    )[0].eligible


def test_published_beta_preflight_config_is_complete_and_contains_no_secrets() -> None:
    source = BETA_PREFLIGHT_EXAMPLE.read_text(encoding="utf-8")
    values = tomllib.loads(source)
    reference = (ROOT / "docs/reference/evaluation-beta-preflight.md").read_text(encoding="utf-8")
    procedure = (ROOT / "docs/how-to/preflight-evaluation-beta.md").read_text(encoding="utf-8")

    config = BetaConfig.model_validate(values)

    assert set(values) == set(BetaConfig.model_fields)
    assert config.target_repository == "example-org/extra-codeowners-beta"
    assert config.organization_policy_repository == "example-org/.github"
    assert config.source_signer_fingerprint.startswith("SHA256:")
    assert config.source_ssh_allowed_signers_file == Path("allowed_signers")
    assert "source_ssh_allowed_signers_file" in reference
    assert "source_ssh_allowed_signers_file" in procedure
    assert "Git's global configuration" in reference
    assert 'gh api "/orgs/$ORG"' in procedure
    assert 'gh api "/repos/$ORG/$REPOSITORY"' in procedure
    assert '"/users/${APPROVER_APP_SLUG}%5Bbot%5D"' in procedure
    assert "Settings → GitHub Apps" in procedure
    assert "replacement refs" in procedure
    assert "raw tracked bytes" in procedure
    assert "exact `source_revision`" in procedure
    assert "outside the checkout" in procedure
    assert "before importing it" in reference
    assert "outside `source_checkout`" in reference
    for field in BetaConfig.model_fields:
        assert f"| `{field}` |" in reference
    for secret_marker in (
        "PRIVATE KEY",
        "github_pat_",
        "ghs_",
        "postgresql://",
        "password",
        "token",
    ):
        assert secret_marker not in source


def test_published_diagrams_do_not_need_a_browser_side_renderer() -> None:
    markdown_files = [ROOT / "README.md", *(ROOT / "docs").rglob("*.md")]

    for path in markdown_files:
        assert "```mermaid" not in path.read_text(encoding="utf-8"), path


def test_upgrade_backup_example_preserves_transport_and_file_security() -> None:
    runbook = UPGRADE_RUNBOOK.read_text(encoding="utf-8")

    for required in (
        'export PGSSLMODE="verify-full"',
        'export PGSSLROOTCERT="/path/to/trusted-ca-bundle.pem"',
        'export PGGSSENCMODE="disable"',
        '[[ "$variable" == PG* && "$variable" != "PGPASSWORD" ]]',
        "mktemp --directory",
        "umask 077",
        'test "$(stat -c %a -- "$BACKUP_PARENT")" = "700"',
        'test ! -e "$BACKUP_FILE"',
        'chmod 0600 -- "$BACKUP_FILE"',
        'cd "$BACKUP_DIR" || exit 1',
        'sha256sum --check --strict -- "$BACKUP_NAME.sha256"',
        '--file="$BACKUP_FILE"',
        '"$BACKUP_FILE"',
    ):
        assert required in runbook

    assert runbook.count("set -euo pipefail") >= 4
    assert "--file=extra-codeowners-before-upgrade.dump" not in runbook
    assert "\n  extra-codeowners-before-upgrade.dump\n" not in runbook


def test_first_check_tutorial_uses_the_checksum_pinned_tunnel_config() -> None:
    tutorial = FIRST_CHECK_TUTORIAL.read_text(encoding="utf-8")
    config = tomllib.loads(CLOUDFLARED_CONFIG.read_text(encoding="utf-8"))
    assert config["tool_alias"]["tutorial-cloudflared"] == ("github:cloudflare/cloudflared")
    cloudflared = config["tools"]["tutorial-cloudflared"]

    assert cloudflared["version"] == CLOUDFLARED_VERSION
    assert {
        platform: (options["asset_pattern"], options["checksum"])
        for platform, options in cloudflared["platforms"].items()
    } == CLOUDFLARED_ASSETS
    assert "mise exec -E tutorial --" in tutorial
    assert CLOUDFLARED_VERSION in tutorial
    assert "smee-client" not in tutorial


def test_selected_repository_installations_document_the_policy_repository_requirement() -> None:
    configuration = CONFIGURATION_GUIDE.read_text(encoding="utf-8")
    troubleshooting = TROUBLESHOOT_CHECK.read_text(encoding="utf-8")

    assert "organization_policy_repository_unavailable" in configuration
    assert "organization_policy_repository_unavailable" in troubleshooting
    assert "selected repositories" in configuration
    assert "Re-evaluate" in troubleshooting


def test_repository_setup_example_delegates_only_the_lockfile() -> None:
    guide = CONFIGURATION_GUIDE.read_text(encoding="utf-8")
    organization_toml, repository_toml = re.findall(r"```toml\n(.*?)```", guide, flags=re.DOTALL)
    organization = OrganizationPolicy.from_toml(organization_toml)
    repository = RepositoryPolicy.from_toml(repository_toml)
    compiled = compile_policy(organization, repository)
    owners = frozenset({"@example-org/platform"})
    labels: frozenset[str] = frozenset()

    assert repository.enabled
    assert compiled.delegation_decisions("uv.lock", owners, labels)[0].eligible
    assert not any(
        decision.eligible
        for decision in compiled.delegation_decisions("src/example.py", owners, labels)
    )


def test_policy_file_delegation_example_is_a_complete_explicit_opt_in() -> None:
    recipes = POLICY_RECIPES.read_text(encoding="utf-8")
    match = re.search(
        r"## Let an App update repository policy\n.*?```toml\n(.*?)```",
        recipes,
        flags=re.DOTALL,
    )

    assert match is not None
    policy = RepositoryPolicy.from_toml(match.group(1))
    assert policy.allow_delegation_for_policy_file is True
    assert policy.delegations[0].paths == ("/.github/extra-codeowners.toml",)
    assert policy.delegations[0].for_owners == ("@example-org/platform",)


def test_relay_probe_accepts_exact_hmac_and_rejects_another_secret(
    tmp_path: Path,
) -> None:
    expected_secret = b"expected tutorial secret"
    payload_file = tmp_path / "payload.json"
    payload_file.write_bytes(b'{"z":1, "a":2}\n')

    def exercise(sender_secret: bytes) -> tuple[int, bool]:
        secret_file = tmp_path / f"secret-{len(sender_secret)}"
        secret_file.write_bytes(sender_secret)
        server = ProbeServer(("127.0.0.1", 0), ProbeHandler)
        server.expected_body = payload_file.read_bytes()
        server.expected_signature = _signature(
            expected_secret,
            server.expected_body,
        )
        thread = Thread(target=server.handle_request)
        thread.start()
        try:
            result = send(
                argparse.Namespace(
                    secret_file=secret_file,
                    payload_file=payload_file,
                    url=f"http://127.0.0.1:{server.server_port}/probe",
                    timeout=1,
                )
            )
            thread.join(timeout=1)
        finally:
            server.server_close()
        assert not thread.is_alive()
        return result, server.succeeded

    assert exercise(expected_secret) == (0, True)
    assert exercise(b"different tutorial secret") == (1, False)
