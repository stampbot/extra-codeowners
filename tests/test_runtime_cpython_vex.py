"""The interpreter claim follows the pinned CPython release and its source archive."""

import json
import re
from pathlib import Path

from tools import release_sources

ROOT = Path(__file__).resolve().parents[1]


def _pinned_cpython() -> str:
    match = re.search(
        r"^FROM python:(\d+\.\d+\.\d+)-slim-trixie@sha256:[0-9a-f]{64} AS python-base$",
        (ROOT / "Dockerfile").read_text(),
        flags=re.MULTILINE,
    )
    assert match is not None
    return match.group(1)


def test_cpython_fips_regression_is_recorded_as_fixed_in_the_pinned_release() -> None:
    document = json.loads((ROOT / "security/vex/runtime.openvex.json").read_text())
    claims = [s for s in document["statements"] if s["vulnerability"]["name"] == "CVE-2026-119170"]
    assert len(claims) == 1
    claim = claims[0]
    assert claim["status"] == "fixed"
    assert "impact_statement" not in claim
    assert "justification" not in claim
    purl = f"pkg:generic/python@{_pinned_cpython()}"
    assert claim["products"] == [{"@id": purl, "identifiers": {"purl": purl}}]
    assert "only 3.14.10 was affected" in claim["status_notes"]
    assert "gh-160923" in claim["status_notes"]
    assert "not a reachability exclusion or a FIPS compliance claim" in claim["status_notes"]


def test_pinned_cpython_release_has_reviewed_source_evidence() -> None:
    # The release needs each review for the exact archive. The Dockerfile names
    # only the version, so this catches a base update that skipped the review.
    version = _pinned_cpython()
    for reviews in (
        release_sources._BUNDLED_NOTICES,
        release_sources._HACL_NOTICES,
        release_sources._INCORPORATED_NOTICES,
        release_sources._PIP_SOURCES,
    ):
        assert version in {reviewed for reviewed, _ in reviews}


def test_fips_probe_stays_as_evidence_for_the_superseded_interpreter_only() -> None:
    proof = json.loads((ROOT / "security/vex/cpython-fips-2026-119170.json").read_text())
    assert (proof["source_version"], proof["source_sha256"]) == release_sources._CPYTHON_31410
    assert proof["base_image"].startswith("python:3.14.10-slim-trixie@sha256:")
    assert {p["architecture"] for p in proof["platforms"]} == {"amd64", "arm64"}
    assert all(
        p["python_version"] == "3.14.10"
        and p["fips_mode"] == 0
        and p["provider_modules"] == ["legacy.so"]
        for p in proof["platforms"]
    )
