"""Keep runtime claims version-bound and tied to their reviewed evidence."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from tools.release_vex import ReleaseVexError, validate_release_vex

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "security/vex/runtime.openvex.json"
PACKAGES = (
    ("apt", "apt", "3.0.4"),
    ("libapt-pkg7.0", "apt", "3.0.4"),
    ("gzip", "gzip", "1.13-1+deb13u1"),
    ("libc-bin", "glibc", "2.41-12+deb13u6"),
    ("libc6", "glibc", "2.41-12+deb13u6"),
    ("libpcre2-8-0", "pcre2", "10.46-1~deb13u3"),
    ("libsqlite3-0", "sqlite3", "3.46.1-7+deb13u2"),
    ("libssl3t64", "openssl", "3.5.10-1~deb13u1"),
    ("openssl", "openssl", "3.5.10-1~deb13u1"),
    ("openssl-provider-legacy", "openssl", "3.5.10-1~deb13u1"),
    ("login.defs", "shadow", "1:4.17.4-2"),
    ("passwd", "shadow", "1:4.17.4-2"),
    ("perl-base", "perl", "5.40.1-6+deb13u1"),
    ("zlib1g", "zlib", "1:1.3.dfsg+really1.3.1-1+deb13u1"),
)


def _native_python(architecture: str) -> dict[str, object]:
    """Fixture metadata uses the checked-in reviewed recipes, not live payloads."""
    baseline = ROOT / "security" / f"distribution-review-{architecture}.json"
    records = json.loads(baseline.read_text(encoding="utf-8"))["records"]
    versions = {
        name: records[f"python/distributions/{name}"].partition(" ")[0]
        for name in ("cryptography", "psycopg-binary")
    }
    sboms: list[dict[str, object]] = []
    native: list[dict[str, object]] = []
    for name, version in versions.items():
        recipe = json.loads((ROOT / "tools/source_recipes" / f"{name}-{version}.json").read_text())
        platform = recipe["platforms"][architecture]
        relative = platform.get("sbom_relative_path", "sboms/auditwheel.cdx.json")
        directory = f"{name.replace('-', '_')}-{version}.dist-info"
        sboms.append(
            {
                "distribution": name,
                "kind": "regular",
                "link_target": None,
                "path": f"fixture/site-packages/{directory}/{relative}",
                "sha256": platform["sbom_sha256"],
                "size": platform["sbom_size"],
            }
        )
        for component in platform.get("custom_sources", []):
            native.extend(
                {
                    "kind": "regular",
                    "link_target": None,
                    "path": f"fixture/site-packages/{file['path']}",
                    "sha256": file["sha256"],
                    "size": file["size"],
                }
                for file in component["wheel_files"]
            )
    return {
        "source_recipe_schema": 4,
        "distributions": [
            {"normalized_name": name, "version": version} for name, version in versions.items()
        ],
        "embedded_sboms": sboms,
        "native_files": native,
    }


@pytest.fixture
def inventories(tmp_path: Path) -> list[Path]:
    paths = []
    for architecture in ("amd64", "arm64"):
        inventory = {
            "schema_version": 2,
            "image": {
                "architecture": architecture,
                "distro": "debian-13",
                "distro_full": "debian-13.8",
                "os_release_path": "usr/lib/os-release",
                "os_release_sha256": "c" * 64,
                "os_release_size": 286,
                "platform_digest": f"sha256:{'a' * 64}",
            },
            "debian": {
                "packages": [
                    {
                        "architecture": "all" if name == "login.defs" else architecture,
                        "package": name,
                        "source": source,
                        "version": version,
                    }
                    for name, source, version in PACKAGES
                ]
            },
            "python": _native_python(architecture),
            "cpython": {
                "version": "3.14.11",
                "source_url": "https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz",
                "source_sha256": "d" * 64,
            },
        }
        path = tmp_path / f"{architecture}.json"
        path.write_text(json.dumps(inventory), encoding="utf-8")
        paths.append(path)
    return paths


def test_current_runtime_vex_matches_both_architectures(inventories: list[Path]) -> None:
    assert validate_release_vex(SOURCE, inventories, lock=ROOT / "uv.lock") == SOURCE.read_bytes()


@pytest.mark.parametrize("package", [name for name, _, _ in PACKAGES])
@pytest.mark.parametrize("architecture_index", [0, 1])
def test_runtime_claims_require_review_after_a_package_update(
    inventories: list[Path], package: str, architecture_index: int
) -> None:
    path = inventories[architecture_index]
    inventory = json.loads(path.read_text(encoding="utf-8"))
    for installed in inventory["debian"]["packages"]:
        if installed["package"] == package:
            installed["version"] += "+new"
    path.write_text(json.dumps(inventory), encoding="utf-8")

    with pytest.raises(ReleaseVexError, match="does not match exactly one"):
        validate_release_vex(SOURCE, inventories, lock=ROOT / "uv.lock")


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("distro_full", "does not match exactly one released Debian package"),
        ("cpython", "unsupported VEX product package URL: pkg:generic/python@"),
    ],
)
def test_runtime_claims_require_review_after_the_base_identity_changes(
    inventories: list[Path], field: str, expected: str
) -> None:
    for path in inventories:
        inventory = json.loads(path.read_text(encoding="utf-8"))
        if field == "cpython":
            inventory["cpython"]["version"] = "3.14.12"
            inventory["cpython"]["source_url"] = (
                "https://www.python.org/ftp/python/3.14.12/Python-3.14.12.tar.xz"
            )
        else:
            inventory["image"]["distro_full"] = "debian-13.9"
        path.write_text(json.dumps(inventory), encoding="utf-8")

    with pytest.raises(ReleaseVexError, match=expected):
        validate_release_vex(SOURCE, inventories, lock=ROOT / "uv.lock")


def test_review_records_debian_fixes_and_keeps_historical_caller_evidence() -> None:
    document = json.loads(SOURCE.read_text(encoding="utf-8"))
    statements = document["statements"]
    identities = [(s["vulnerability"]["name"], p["@id"]) for s in statements for p in s["products"]]
    assert len(identities) == len(set(identities))
    # One CVE can be fixed in Debian while still present in a bundled library.
    debian = [s for s in statements if all(p["@id"].startswith("pkg:deb/") for p in s["products"])]
    assert Counter(statement["status"] for statement in debian) == {"fixed": 30, "not_affected": 1}
    by_cve = {statement["vulnerability"]["name"]: statement for statement in debian}
    assert len(by_cve) == len(debian) == 31
    shadow = by_cve["CVE-2026-150246"]
    assert shadow["status"] == "not_affected"
    assert shadow["justification"] == "vulnerable_code_not_in_execute_path"
    assert "UID 65532" in shadow["impact_statement"]
    assert {p["@id"] for p in shadow["products"]} == {
        f"pkg:deb/debian/{package}@1:4.17.4-2?arch={arch}&distro=debian-13.8&upstream=shadow"
        for package, arch in (("login.defs", "all"), ("passwd", "amd64"), ("passwd", "arm64"))
    }
    for statement in debian:
        if statement["status"] == "fixed":
            assert "impact_statement" not in statement
            assert "justification" not in statement
        assert all("distro=debian-13.8" in p["@id"] for p in statement["products"])
        assert all(p["identifiers"] == {"purl": p["@id"]} for p in statement["products"])
        cve = statement["vulnerability"]["name"]
        assert f"security-tracker.debian.org/tracker/{cve}" in statement["status_notes"]
    # Debian's zlib update does not record a fix for this CVE and the scanner no
    # longer reports it for trixie, so there is neither a fix nor a finding to assess.
    assert "CVE-2026-76844" not in {s["vulnerability"]["name"] for s in statements}
    pcre2 = by_cve["CVE-2026-103111"]
    assert {product["identifiers"]["purl"] for product in pcre2["products"]} == {
        f"pkg:deb/debian/libpcre2-8-0@10.46-1~deb13u3?arch={architecture}"
        "&distro=debian-13.8&upstream=pcre2"
        for architecture in ("amd64", "arm64")
    }
    assert "Rechecked" in pcre2["status_notes"]
    glibc = by_cve["CVE-2026-5450"]
    assert len(glibc["products"]) == 4
    assert all("@2.41-12%2Bdeb13u6?" in product["@id"] for product in glibc["products"])
    for cve, fixed_in in (
        ("CVE-2026-5450", "2.41-12+deb13u4"),
        ("CVE-2026-5928", "2.41-12+deb13u4"),
        ("CVE-2026-19499", "2.41-12+deb13u5"),
        ("CVE-2026-5435", "2.41-12+deb13u5"),
    ):
        assert by_cve[cve]["products"] == glibc["products"]
        assert f"trixie's glibc {fixed_in}." in by_cve[cve]["status_notes"]
        assert "not a reachability exclusion" in by_cve[cve]["status_notes"]
    zlib = by_cve["CVE-2026-85091"]
    assert {product["@id"] for product in zlib["products"]} == {
        "pkg:deb/debian/zlib1g@1:1.3.dfsg%2Breally1.3.1-1%2Bdeb13u1"
        f"?arch={architecture}&distro=debian-13.8&upstream=zlib"
        for architecture in ("amd64", "arm64")
    }
    # Retain the historical caller evidence without treating it as a claim
    # about the updated runtime. Its glibc package now contains the fixes.
    evidence = json.loads(
        (ROOT / "security/vex/glibc-2026-5450-callers.json").read_text(encoding="utf-8")
    )
    assert evidence["vulnerability"] == "CVE-2026-5450"
    assert set(evidence["platforms"]) == {"amd64", "arm64"}
    for architecture, count in (("amd64", 39), ("arm64", 45)):
        files = evidence["platforms"][architecture]["files"]
        assert (
            sum(
                len(file["fixed_formats_by_call_offset"])
                + len(file["format_forwarders_by_call_offset"])
                for file in files
            )
            == count
        )
        assert sum(len(file["format_forwarders_by_call_offset"]) for file in files) == 3
    formats = json.loads(
        (ROOT / "security/vex/glibc-format-callers.json").read_text(encoding="utf-8")
    )
    assert formats["debian_source"]["version"] == "2.41-12+deb13u4"
    for cve in (
        "CVE-2026-54873",
        "CVE-2026-63073",
        "CVE-2026-72897",
        "CVE-2026-75803",
        "CVE-2026-84782",
        "CVE-2026-84784",
    ):
        assert len(by_cve[cve]["products"]) == 6
        assert all("@3.5.10-1~deb13u1?" in p["@id"] for p in by_cve[cve]["products"])
    assert "runtime.openvex.json" in (ROOT / ".github/actions/scan-image/action.yml").read_text(
        encoding="utf-8"
    )


def test_apt_claim_records_the_package_fix_instead_of_a_reachability_exclusion() -> None:
    document = json.loads(SOURCE.read_text(encoding="utf-8"))
    statement = next(
        item
        for item in document["statements"]
        if item["vulnerability"]["name"] == "CVE-2026-109518"
    )
    assert statement["status"] == "fixed"
    assert "justification" not in statement
    assert "impact_statement" not in statement
    assert {product["identifiers"]["purl"] for product in statement["products"]} == {
        f"pkg:deb/debian/{package}@3.0.4?arch={architecture}&distro=debian-13.8{upstream}"
        for package, upstream in (("apt", ""), ("libapt-pkg7.0", "&upstream=apt"))
        for architecture in ("amd64", "arm64")
    }
    assert "trixie's apt 3.0.4." in statement["status_notes"]
    assert (
        "https://security-tracker.debian.org/tracker/CVE-2026-109518" in statement["status_notes"]
    )
