"""Validate reviewed OpenVEX data before publishing it with a release."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import re
import sys
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Final, NoReturn, cast
from urllib.parse import unquote

_OPENVEX_CONTEXT: Final = "https://openvex.dev/ns/v0.2.0"
_ALLOWED_STATUSES: Final = frozenset(("fixed", "not_affected", "under_investigation"))
_PURL_COMPONENT_PATTERN: Final = re.compile(
    r"\Apkg:(?P<type>[a-z0-9.+-]+)/(?P<path>[^@?]+)@"
    r"(?P<version>[^?]+)(?:\?(?P<query>.*))?\Z"
)
_SHA256_DIGEST_PATTERN: Final = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_DEBIAN_DISTRO_PATTERN: Final = re.compile(r"\Adebian-[0-9]+\Z")
_OPENVEX_PREDICATE_TYPE: Final = "https://openvex.dev/ns"
_IN_TOTO_STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v0.1"
_RUNTIME_BINDING: Final = "x_extra_codeowners_runtime"
_DATE_TIME_PATTERN: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-5][0-9])"
)


class ReleaseVexError(ValueError):
    """Raised when a reviewed VEX document cannot safely describe a release."""


@dataclass(frozen=True, slots=True)
class _DebianPackage:
    architecture: str
    distro: str
    distro_full: str
    name: str
    source: str
    version: str


@dataclass(frozen=True, slots=True)
class _PythonDistribution:
    name: str
    version: str


def _fail(message: str) -> NoReturn:
    raise ReleaseVexError(message)


def _mapping(value: object, description: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        _fail(f"{description} must be a JSON object")
    return cast(Mapping[str, object], value)


def _sequence(value: object, description: str) -> Sequence[object]:
    if not isinstance(value, list):
        _fail(f"{description} must be a JSON array")
    return value


def _string(value: object, description: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{description} must be a nonempty string")
    return value


def _timestamp(value: object, description: str) -> None:
    timestamp = _string(value, description)
    if not _DATE_TIME_PATTERN.fullmatch(timestamp):
        _fail(f"{description} must be an RFC 3339 date-time with a timezone")
    try:
        datetime.fromisoformat(timestamp.upper())
    except ValueError as error:
        raise ReleaseVexError(f"{description} must be a valid RFC 3339 date-time") from error


def _validate_timestamps(document: Mapping[str, object], *, explicit_statements: bool) -> None:
    _timestamp(document.get("timestamp"), "OpenVEX document timestamp")
    if "last_updated" in document:
        _timestamp(document["last_updated"], "OpenVEX document last_updated")
    for item in _sequence(document.get("statements"), "OpenVEX statements"):
        statement = _mapping(item, "OpenVEX statement")
        if explicit_statements or "timestamp" in statement:
            _timestamp(statement.get("timestamp"), "OpenVEX statement timestamp")
        for field in ("last_updated", "action_statement_timestamp"):
            if field in statement:
                _timestamp(statement[field], f"OpenVEX statement {field}")


def _load_json(raw: bytes, description: str) -> object:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        _fail(f"could not parse {description}: {error}")


def _read_bytes(path: Path, description: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise ReleaseVexError(f"could not read {description} {path}: {error}") from error


def _read_json(path: Path, description: str) -> object:
    return _load_json(_read_bytes(path, description), f"{description} {path}")


def _runtime_files(root: Path) -> dict[str, str]:
    paths = [root / name for name in ("Dockerfile", ".dockerignore", "pyproject.toml", "uv.lock")]
    recipes = root / "tools/source_recipes"
    if recipes.is_symlink() or (recipes.exists() and not recipes.is_dir()):
        _fail("runtime binding requires a regular native source recipe directory")
    if recipes.is_dir():
        paths.extend(sorted(recipes.glob("*.json")))
    for name in (
        "glibc-format-callers.json",
        "native-november-callers.json",
        "native-openssl-callers.json",
        "native-protocol-callers.json",
    ):
        native_evidence = root / "security/vex" / name
        if native_evidence.exists() or native_evidence.is_symlink():
            paths.append(native_evidence)
    package = root / "extra_codeowners"
    if package.is_symlink() or not package.is_dir():
        _fail("runtime binding requires an extra_codeowners source directory")
    for path in sorted(package.rglob("*")):
        if path.is_symlink():
            _fail(f"runtime binding does not accept source symlinks: {path}")
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        if not path.is_dir():
            paths.append(path)
    if not any(path.is_relative_to(package) for path in paths):
        _fail("runtime binding requires application source files")
    result = {}
    for path in paths:
        if path.is_symlink() or not path.is_file():
            _fail(f"runtime binding requires a regular source file: {path}")
        result[path.relative_to(root).as_posix()] = hashlib.sha256(
            _read_bytes(path, "runtime source")
        ).hexdigest()
    return dict(sorted(result.items()))


def validate_runtime_binding(source: Path, root: Path) -> None:
    """Reject reachability claims after changes to their reviewed runtime inputs."""
    document = _mapping(_read_json(source, "reviewed VEX"), "reviewed VEX")
    _validate_timestamps(document, explicit_statements=True)
    if document.get("@id") != _document_id(document):
        _fail("VEX document content changed after review; review the edits and rebind")
    binding = _mapping(document.get(_RUNTIME_BINDING), "VEX runtime binding")
    if binding.get("schema_version") != 1:
        _fail("VEX runtime binding has an unsupported schema version")
    _string(binding.get("review"), "VEX runtime binding review")
    if binding.get("files") != _runtime_files(root):
        _fail("VEX runtime binding is stale; review reachable behavior before rebinding the VEX")


def _document_id(document: Mapping[str, object]) -> str:
    content = dict(document)
    content.pop("@id", None)
    return uuid.uuid5(
        uuid.NAMESPACE_URL, json.dumps(content, sort_keys=True, separators=(",", ":"))
    ).urn


def _advance_review_metadata(document: dict[str, object]) -> None:
    version = document.get("version")
    if type(version) is not int or version < 1:
        _fail("runtime binding requires a positive OpenVEX document version")
    # bind_runtime validates explicit statement dates before this update;
    # a runtime-only review must not change their assessment dates.
    issued = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    document.update(version=version + 1, timestamp=issued, last_updated=issued)


def bind_runtime(source: Path, root: Path, review: str) -> None:
    """Record a maintainer's completed review; this command does not perform the review."""
    document = dict(_mapping(_read_json(source, "reviewed VEX"), "reviewed VEX"))
    if document.get("@context") != _OPENVEX_CONTEXT:
        _fail("runtime binding requires an OpenVEX v0.2.0 document")
    _validate_timestamps(document, explicit_statements=True)
    previous_id = document.get("@id")
    document[_RUNTIME_BINDING] = {
        "schema_version": 1,
        "files": _runtime_files(root),
        "review": _string(review, "runtime review rationale"),
    }
    document["tooling"] = "Vexcalibur + Extra CODEOWNERS runtime binding"
    if previous_id != _document_id(document):
        _advance_review_metadata(document)
    document["@id"] = _document_id(document)
    source.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_attestation_records(path: Path) -> Sequence[object]:
    """Read Cosign's one-envelope-per-JSON-value verification output."""
    description = f"OpenVEX attestation output {path}"
    try:
        content = _read_bytes(path, "OpenVEX attestation output").decode("utf-8")
    except UnicodeDecodeError as error:
        _fail(f"could not decode {description}: {error}")

    decoder = json.JSONDecoder()
    records: list[object] = []
    offset = 0
    while True:
        while offset < len(content) and content[offset].isspace():
            offset += 1
        if offset == len(content):
            break
        try:
            value, offset = decoder.raw_decode(content, offset)
        except json.JSONDecodeError as error:
            _fail(f"could not parse {description}: {error}")
        if isinstance(value, list):
            if records:
                _fail(f"{description} mixes an array with separate envelopes")
            while offset < len(content) and content[offset].isspace():
                offset += 1
            if offset != len(content):
                _fail(f"{description} has data after its envelope array")
            return _sequence(value, description)
        records.append(value)
    return records


def _qualifiers(raw: str | None, description: str) -> Mapping[str, str]:
    if not raw:
        return {}
    qualifiers: dict[str, str] = {}
    for pair in raw.split("&"):
        key, separator, value = pair.partition("=")
        key = unquote(key)
        if not separator or not key or key in qualifiers:
            _fail(f"{description} has invalid package URL qualifiers")
        qualifiers[key] = unquote(value)
    return qualifiers


def _parse_purl(value: str) -> tuple[str, tuple[str, ...], str, Mapping[str, str]]:
    match = _PURL_COMPONENT_PATTERN.fullmatch(value)
    if match is None:
        _fail(f"unsupported VEX product package URL: {value!r}")
    path = tuple(unquote(part) for part in match.group("path").split("/"))
    if not path or any(not part for part in path):
        _fail(f"unsupported VEX product package URL: {value!r}")
    return (
        match.group("type"),
        path,
        unquote(match.group("version")),
        _qualifiers(match.group("query"), f"VEX product package URL {value!r}"),
    )


def _inventory_components(
    paths: Iterable[Path],
) -> tuple[frozenset[_DebianPackage], frozenset[_PythonDistribution]]:
    debian_packages: set[_DebianPackage] = set()
    shared_packages: list[set[_DebianPackage]] = []
    python_distributions: set[_PythonDistribution] = set()
    inventory_architectures: dict[str, Path] = {}

    for path in paths:
        inventory = _mapping(_read_json(path, "release inventory"), "release inventory")
        if inventory.get("schema_version") != 2:
            _fail(f"release inventory {path} has an unsupported schema version")
        image = _mapping(inventory.get("image"), f"release inventory {path}.image")
        architecture = _string(
            image.get("architecture"), f"release inventory {path}.image.architecture"
        )
        if architecture in inventory_architectures:
            _fail(
                "release VEX validation received more than one "
                f"{architecture} inventory: {inventory_architectures[architecture]} and {path}"
            )
        inventory_architectures[architecture] = path
        distro = _string(image.get("distro"), f"release inventory {path}.image.distro")
        if _DEBIAN_DISTRO_PATTERN.fullmatch(distro) is None:
            _fail(f"release inventory {path}.image has an invalid Debian distro")
        distro_full = _string(
            image.get("distro_full", distro), f"release inventory {path}.image.distro_full"
        )
        if (
            re.fullmatch(r"debian-[0-9]+(?:\.[0-9]+)*", distro_full) is None
            or distro_full.partition(".")[0] != distro
        ):
            _fail(f"release inventory {path}.image has an invalid full Debian distro")
        if image.get("os_release_path") != "usr/lib/os-release":
            _fail(f"release inventory {path}.image has an unsupported os-release path")
        os_release_sha256 = _string(
            image.get("os_release_sha256"), f"release inventory {path}.image.os_release_sha256"
        )
        if re.fullmatch(r"[0-9a-f]{64}", os_release_sha256) is None:
            _fail(f"release inventory {path}.image has an invalid os-release hash")
        os_release_size = image.get("os_release_size")
        if (
            not isinstance(os_release_size, int)
            or isinstance(os_release_size, bool)
            or os_release_size <= 0
        ):
            _fail(f"release inventory {path}.image has an invalid os-release size")

        debian = _mapping(inventory.get("debian"), f"release inventory {path}.debian")
        image_packages: set[_DebianPackage] = set()
        for index, package_value in enumerate(
            _sequence(debian.get("packages"), f"release inventory {path}.debian.packages")
        ):
            package = _mapping(package_value, f"release inventory {path}.debian.packages[{index}]")
            source = _string(
                package.get("source"), f"release inventory {path}.debian.packages[{index}].source"
            )
            image_packages.add(
                _DebianPackage(
                    architecture=_string(
                        package.get("architecture"),
                        f"release inventory {path}.debian.packages[{index}].architecture",
                    ),
                    distro=distro,
                    distro_full=distro_full,
                    name=_string(
                        package.get("package"),
                        f"release inventory {path}.debian.packages[{index}].package",
                    ),
                    source=source.partition(" ")[0],
                    version=_string(
                        package.get("version"),
                        f"release inventory {path}.debian.packages[{index}].version",
                    ),
                )
            )

        debian_packages.update(p for p in image_packages if p.architecture != "all")
        shared_packages.append({p for p in image_packages if p.architecture == "all"})
        python = _mapping(inventory.get("python"), f"release inventory {path}.python")
        for index, distribution_value in enumerate(
            _sequence(python.get("distributions"), f"release inventory {path}.python.distributions")
        ):
            distribution = _mapping(
                distribution_value, f"release inventory {path}.python.distributions[{index}]"
            )
            python_distributions.add(
                _PythonDistribution(
                    name=_string(
                        distribution.get("normalized_name"),
                        f"release inventory {path}.python.distributions[{index}].normalized_name",
                    ),
                    version=_string(
                        distribution.get("version"),
                        f"release inventory {path}.python.distributions[{index}].version",
                    ),
                )
            )

    if set(inventory_architectures) != {"amd64", "arm64"}:
        _fail("release VEX validation requires exactly one amd64 and one arm64 inventory")
    # An arch=all claim cannot distinguish the two images. Require identical packages.
    debian_packages.update(set.intersection(*shared_packages))
    return frozenset(debian_packages), frozenset(python_distributions)


def _native_source_verifier() -> ModuleType:
    """Load only the trusted sibling verifier, independent of the import path."""
    spec = importlib.util.spec_from_file_location(
        "_extra_codeowners_vex_python_sources",
        Path(__file__).resolve().with_name("release_python_sources.py"),
    )
    if spec is None or spec.loader is None:
        _fail("could not load the reviewed native source verifier")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _native_component_products(
    inventories: Sequence[Path], lock: Path
) -> frozenset[tuple[str, str]]:
    """Accept only reviewed embedded source identities present on both platforms."""
    module = _native_source_verifier()
    locked = _read_bytes(lock, "release dependency lock")
    platforms: list[set[tuple[str, str]]] = []
    for path in inventories:
        raw = _read_bytes(path, "release inventory")
        inventory = _mapping(_load_json(raw, "release inventory"), "release inventory")
        image = _mapping(inventory.get("image"), "release inventory.image")
        try:
            plan = module.plan(raw, locked, image["architecture"], image["platform_digest"])
        except ValueError as error:
            raise ReleaseVexError(f"native VEX source evidence does not match: {error}") from error
        identities: set[tuple[str, str]] = set()
        for record in plan.get("embedded_sources", []):
            component = _mapping(record.get("source_component"), "native source component")
            identities.add(
                (
                    _string(component.get("name"), "native name"),
                    _string(component.get("version"), "native version"),
                )
            )
        platforms.append(identities)
    # Inventory validation already requires exactly one amd64 and arm64 input.
    # A flat native PURL cannot scope an assessment to just one architecture.
    return frozenset(platforms[0] & platforms[1])


def _cpython_component_products(paths: Iterable[Path]) -> frozenset[tuple[str, str]]:
    """Accept only a source-bound interpreter identity common to both platforms."""
    identities: list[tuple[str, str, str]] = []
    for path in paths:
        inventory = _mapping(_read_json(path, "release inventory"), "release inventory")
        if "cpython" not in inventory:
            return frozenset()
        runtime = _mapping(inventory["cpython"], "release inventory.cpython")
        version = _string(runtime.get("version"), "release inventory.cpython.version")
        url = _string(runtime.get("source_url"), "release inventory.cpython.source_url")
        digest = _string(runtime.get("source_sha256"), "release inventory.cpython.source_sha256")
        if (
            re.fullmatch(r"3\.[0-9]+\.[0-9]+", version) is None
            or url != f"https://www.python.org/ftp/python/{version}/Python-{version}.tar.xz"
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            _fail("release inventory has an invalid CPython source identity")
        identities.append((version, url, digest))
    if len(identities) == 2 and identities[0] == identities[1]:
        return frozenset({("python", identities[0][0])})
    return frozenset()


def _validate_product(
    product_value: object,
    *,
    debian_packages: frozenset[_DebianPackage],
    python_distributions: frozenset[_PythonDistribution],
    native_products: Callable[[], frozenset[tuple[str, str]]],
    cpython_products: Callable[[], frozenset[tuple[str, str]]],
    description: str,
) -> None:
    product = _mapping(product_value, description)
    # Consumers match aliases, hashes and nested products too. Validating only
    # one PURL must not authenticate other, unchecked matching identities.
    if set(product) != {"@id", "identifiers"}:
        _fail(f"{description} must use the flat package-product profile")
    identifiers = _mapping(product.get("identifiers"), f"{description}.identifiers")
    if set(identifiers) != {"purl"}:
        _fail(f"{description}.identifiers must contain only the reviewed package URL")
    purl = _string(identifiers.get("purl"), f"{description}.identifiers.purl")
    if product.get("@id") != purl:
        _fail(f"{description} must use the package URL as its @id")

    package_type, path, version, qualifiers = _parse_purl(purl)
    if package_type == "deb" and path[0] == "debian" and len(path) == 2:
        unsupported_qualifiers = sorted(set(qualifiers) - {"arch", "distro", "upstream"})
        if unsupported_qualifiers:
            _fail(f"{description} Debian package URL has unsupported qualifiers")
        name = path[1]
        architecture = qualifiers.get("arch")
        if architecture is None:
            _fail(f"{description} Debian package URL has no architecture qualifier")
        distro = qualifiers.get("distro")
        if distro is None:
            _fail(f"{description} Debian package URL has no distro qualifier")
        upstream = qualifiers.get("upstream")
        package_candidates = [
            package
            for package in debian_packages
            if package.name == name
            and package.version == version
            and package.architecture == architecture
            and distro in {package.distro, package.distro_full}
            and (upstream is None or package.source == upstream)
        ]
        if len(package_candidates) != 1:
            _fail(f"{description} does not match exactly one released Debian package: {purl}")
        return
    if package_type == "pypi" and len(path) == 1:
        if qualifiers:
            _fail(f"{description} Python package URL has unsupported qualifiers")
        normalized_name = re.sub(r"[-_.]+", "-", path[0]).lower()
        distribution_candidates = [
            distribution
            for distribution in python_distributions
            if distribution.name == normalized_name and distribution.version == version
        ]
        if len(distribution_candidates) != 1:
            _fail(f"{description} does not match exactly one released Python distribution: {purl}")
        return
    if (
        package_type == "generic"
        and len(path) == 1
        and not qualifiers
        and (
            (path[0], version) in cpython_products()
            if path[0] == "python"
            else (path[0], version) in native_products()
        )
    ):
        return
    _fail(f"unsupported VEX product package URL: {purl}")


def validate_release_vex(
    source: Path, inventories: Iterable[Path], *, lock: Path | None = None
) -> bytes:
    """Return validated OpenVEX bytes whose product PURLs exist in the release."""
    source_bytes = source.read_bytes()
    document_value = _load_json(source_bytes, f"OpenVEX document {source}")
    document = _mapping(document_value, "OpenVEX document")
    if document.get("@context") != _OPENVEX_CONTEXT:
        _fail("OpenVEX document has an unsupported @context")
    _validate_timestamps(document, explicit_statements=False)
    _string(document.get("@id"), "OpenVEX document.@id")
    _string(document.get("author"), "OpenVEX document.author")
    statements = _sequence(document.get("statements"), "OpenVEX document.statements")
    if not statements:
        _fail("OpenVEX document must contain at least one statement")

    inventory_paths = tuple(inventories)
    debian_packages, python_distributions = _inventory_components(inventory_paths)

    @cache
    def native_products() -> frozenset[tuple[str, str]]:
        if lock is None:
            _fail("native VEX products require the release dependency lock")
        return _native_component_products(inventory_paths, lock)

    @cache
    def cpython_products() -> frozenset[tuple[str, str]]:
        return _cpython_component_products(inventory_paths)

    for statement_index, statement_value in enumerate(statements):
        description = f"OpenVEX document.statements[{statement_index}]"
        statement = _mapping(statement_value, description)
        status = _string(statement.get("status"), f"{description}.status")
        if status not in _ALLOWED_STATUSES:
            _fail(f"{description} uses a status outside the release VEX policy: {status!r}")
        vulnerability = _mapping(statement.get("vulnerability"), f"{description}.vulnerability")
        _string(vulnerability.get("name"), f"{description}.vulnerability.name")
        if status == "not_affected":
            _string(statement.get("impact_statement"), f"{description}.impact_statement")
        products = _sequence(statement.get("products"), f"{description}.products")
        if not products:
            _fail(f"{description} must name at least one product")
        for product_index, product_value in enumerate(products):
            _validate_product(
                product_value,
                debian_packages=debian_packages,
                python_distributions=python_distributions,
                native_products=native_products,
                cpython_products=cpython_products,
                description=f"{description}.products[{product_index}]",
            )

    return source_bytes


def verify_openvex_image_attestation(
    vex: Path,
    attestations: Path,
    *,
    image: str,
    image_digest: str,
) -> None:
    """Require every verified OCI OpenVEX attestation to name this VEX and image."""
    if not image or image_digest == "":
        _fail("OpenVEX image attestation requires an image and image digest")
    if _SHA256_DIGEST_PATTERN.fullmatch(image_digest) is None:
        _fail("OpenVEX image attestation has an invalid image digest")

    expected_predicate = _mapping(
        _read_json(vex, "release OpenVEX document"), "release OpenVEX document"
    )
    records = _read_attestation_records(attestations)
    if not records:
        _fail("OpenVEX attestation output has no verified signatures")

    expected_subject = {
        "name": image,
        "digest": {"sha256": image_digest.removeprefix("sha256:")},
    }
    for index, record_value in enumerate(records):
        record = _mapping(record_value, f"OpenVEX attestation output[{index}]")
        payload = _string(record.get("payload"), f"OpenVEX attestation output[{index}].payload")
        try:
            statement_value = json.loads(base64.b64decode(payload, validate=True))
        except (binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as error:
            _fail(f"could not parse OpenVEX attestation output[{index}] payload: {error}")
        statement = _mapping(statement_value, f"OpenVEX attestation output[{index}] statement")
        if statement.get("_type") != _IN_TOTO_STATEMENT_TYPE:
            _fail(f"OpenVEX attestation output[{index}] has an invalid in-toto statement type")
        if statement.get("predicateType") != _OPENVEX_PREDICATE_TYPE:
            _fail(f"OpenVEX attestation output[{index}] has an unexpected predicate type")
        if statement.get("subject") != [expected_subject]:
            _fail(f"OpenVEX attestation output[{index}] does not bind the released image digest")
        if statement.get("predicate") != expected_predicate:
            _fail(f"OpenVEX attestation output[{index}] does not match the signed release VEX")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stage and verify reviewed OpenVEX release evidence."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage", help="validate and copy reviewed OpenVEX data")
    stage.add_argument("--source", type=Path, required=True, help="Reviewed OpenVEX document")
    stage.add_argument(
        "--lock", type=Path, help="Release uv.lock; required for reviewed generic native products"
    )
    stage.add_argument(
        "--runtime-root", type=Path, help="Check runtime binding before publishing a new release"
    )
    stage.add_argument(
        "--inventory",
        type=Path,
        action="append",
        required=True,
        help="Signed raw inventory for one native release image; pass once per architecture",
    )
    stage.add_argument(
        "--output",
        type=Path,
        help="Optional release-asset path. The validated source bytes are copied unchanged.",
    )
    for command in ("bind-runtime", "check-runtime"):
        runtime = commands.add_parser(command, help="record or check the reviewed runtime inputs")
        runtime.add_argument("--source", type=Path, required=True)
        runtime.add_argument("--runtime-root", type=Path, required=True)
        if command == "bind-runtime":
            runtime.add_argument(
                "--review", required=True, help="Rationale for the completed review"
            )
    verify = commands.add_parser(
        "verify-attestation", help="verify an OpenVEX OCI attestation's subject and predicate"
    )
    verify.add_argument("--vex", type=Path, required=True, help="Signed release OpenVEX asset")
    verify.add_argument(
        "--attestations",
        type=Path,
        required=True,
        help="JSON output from cosign verify-attestation",
    )
    verify.add_argument("--image", required=True, help="Released OCI repository name")
    verify.add_argument("--image-digest", required=True, help="Released OCI manifest digest")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """Stage reviewed VEX data or verify its OCI image attestation."""
    parsed = _parser().parse_args(arguments)
    try:
        if parsed.command == "stage":
            if parsed.runtime_root is not None:
                validate_runtime_binding(parsed.source, parsed.runtime_root)
            source_bytes = validate_release_vex(parsed.source, parsed.inventory, lock=parsed.lock)
            if parsed.output is not None:
                if parsed.output.resolve() == parsed.source.resolve():
                    _fail("release VEX output must not overwrite the reviewed source document")
                if not parsed.output.parent.is_dir():
                    _fail(f"release VEX output parent does not exist: {parsed.output.parent}")
                parsed.output.write_bytes(source_bytes)
                parsed.output.chmod(0o444)
        elif parsed.command == "bind-runtime":
            bind_runtime(parsed.source, parsed.runtime_root, parsed.review)
        elif parsed.command == "check-runtime":
            validate_runtime_binding(parsed.source, parsed.runtime_root)
        else:
            verify_openvex_image_attestation(
                parsed.vex,
                parsed.attestations,
                image=parsed.image,
                image_digest=parsed.image_digest,
            )
    except (OSError, ReleaseVexError) as error:
        sys.stderr.write(f"release VEX error: {error}\n")
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main().
    raise SystemExit(main())
