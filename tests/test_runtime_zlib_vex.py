"""Keep the zlib gzip-writer claims tied to the patched Debian binaries."""

import json
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]


def _statements(vulnerability: str) -> list[dict[str, object]]:
    document = json.loads((ROOT / "security/vex/runtime.openvex.json").read_text())
    return [s for s in document["statements"] if s["vulnerability"]["name"] == vulnerability]


def test_zlib_fix_is_not_a_blanket_image_or_wheel_claim() -> None:
    matches = _statements("CVE-2026-85091")
    assert len(matches) == 1
    statement = matches[0]
    # A package fix carries no reachability argument.
    assert statement["status"] == "fixed"
    assert "justification" not in statement
    assert "impact_statement" not in statement
    assert statement["timestamp"]
    assert "This is a package fix, not a reachability exclusion." in str(statement["status_notes"])
    products = statement["products"]
    assert isinstance(products, list)
    assert len(products) == 2
    architectures = set()
    for product in products:
        purl = product["identifiers"]["purl"]
        assert product["@id"] == purl
        assert purl.startswith("pkg:deb/debian/zlib1g@")
        qualifiers = parse_qs(purl.partition("?")[2], strict_parsing=True)
        assert set(qualifiers) <= {"arch", "distro", "upstream"}
        assert len(qualifiers["arch"]) == 1
        assert len(qualifiers["distro"]) == 1
        architectures.add(qualifiers["arch"][0])
        assert qualifiers["distro"][0].startswith("debian-")
    assert architectures == {"amd64", "arm64"}


def test_unfixed_zlib_finding_has_no_statement_for_the_patched_package() -> None:
    # Debian's zlib update doesn't record a fix for this finding, and the
    # earlier caller review named another package version.
    assert _statements("CVE-2026-76844") == []
