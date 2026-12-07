"""Validate and normalize OSV-Scanner 2.7.1 lockfile findings."""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Literal

from ..utils.enums import Severity

Ecosystem = Literal["PyPI", "npm"]
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 50
MAX_PACKAGES = 512
_PYPI_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PYPI_PIN = r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"
_NPM_NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
_SEMVER = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
_ADVISORY_ID = (
    r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}|"
    r"(?:PYSEC|MAL|OSV|NPM|BIT|SNYK|GSD)-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)"
)
_CVSS_TYPES = {"CVSS_V3", "CVSS_V4"}
_LABELS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFORMATIONAL": Severity.INFORMATIONAL,
}
_SEVERITY_ORDER = (
    Severity.UNKNOWN, Severity.INFORMATIONAL, Severity.LOW,
    Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL,
)


class OsvReportError(ValueError):
    """Sanitized report validation failure."""


@dataclass(frozen=True, slots=True)
class OsvPackage:
    ecosystem: Ecosystem
    name: str
    version: str


@dataclass(frozen=True, slots=True)
class OsvFinding:
    advisory_id: str
    aliases: tuple[str, ...]
    ecosystem: Ecosystem
    package: str
    version: str
    location: str
    title: str
    description: str
    severity: Severity
    original_severity: str | None
    remediation: str | None = None


def _unique_object(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON key.")
    return result


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Unsupported JSON constant.")


def strict_json(data: bytes) -> object:
    return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)


def validate_package(ecosystem: Ecosystem, name: object, version: object) -> OsvPackage:
    name_pattern, version_pattern = (_PYPI_NAME, _PYPI_PIN) if ecosystem == "PyPI" else (_NPM_NAME, _SEMVER)
    if not isinstance(name, str) or len(name) > 128 or not re.fullmatch(name_pattern, name):
        raise OsvReportError("An OSV package has an unsupported name.")
    if not isinstance(version, str) or len(version) > 64 or not re.fullmatch(version_pattern, version):
        raise OsvReportError("An OSV package has an unsupported pinned version.")
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return OsvPackage(ecosystem, name, version)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise OsvReportError("The OSV report contained an invalid object.")
    return value


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise OsvReportError("The OSV report contained an invalid list.")
    return value


def _advisory_id(value: object) -> str:
    if not isinstance(value, str) or len(value) > 64 or not re.fullmatch(_ADVISORY_ID, value):
        raise OsvReportError("The OSV report contained an invalid advisory identifier.")
    return value


def _ids(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    ids = tuple(_advisory_id(item) for item in _array(value))
    if len(ids) > 64 or len(ids) != len(set(ids)):
        raise OsvReportError("An OSV advisory identifier list exceeded its limits or contained duplicates.")
    return ids


def _normalized_severity(
    group: dict[str, object], records: tuple[dict[str, object], ...]
) -> tuple[Severity, str | None]:
    types = set()
    labels = []
    for record in records:
        for item in _array(record.get("severity", [])):
            severity = _object(item)
            kind = severity.get("type")
            if not isinstance(kind, str) or not isinstance(severity.get("score"), str):
                raise OsvReportError("The OSV report contained an invalid severity entry.")
            types.add(kind)
        metadata = record.get("database_specific")
        if isinstance(metadata, dict) and str(record["id"]).startswith("GHSA-"):
            label = metadata.get("severity")
            if isinstance(label, str) and label in _LABELS:
                labels.append(label)

    native_score = group.get("max_severity")
    if (
        types and types <= _CVSS_TYPES and isinstance(native_score, str)
        and re.fullmatch(r"(?:[0-9]|10)(?:\.[0-9]{1,4})?", native_score)
    ):
        score = Decimal(native_score)
        if 0 <= score <= 10:
            if score >= 9:
                level = Severity.CRITICAL
            elif score >= 7:
                level = Severity.HIGH
            elif score >= 4:
                level = Severity.MEDIUM
            elif score > 0:
                level = Severity.LOW
            else:
                level = Severity.INFORMATIONAL
            return level, f"CVSS {native_score}"
    if labels:
        label = max(labels, key=lambda item: _SEVERITY_ORDER.index(_LABELS[item]))
        return _LABELS[label], label
    return Severity.UNKNOWN, None


def _validate_group_connectivity(ids: tuple[str, ...], declared_aliases: dict[str, set[str]]) -> None:
    neighbors: dict[str, set[str]] = {identifier: set() for identifier in ids}
    for identifier in ids:
        for alias in declared_aliases[identifier]:
            neighbors[identifier].add(alias)
            neighbors.setdefault(alias, set()).add(identifier)

    connected: set[str] = set()
    pending = {ids[0]}
    while pending:
        identifier = pending.pop()
        connected.add(identifier)
        pending.update(neighbors[identifier] - connected)

    if not connected.issuperset(ids):
        raise OsvReportError("An OSV alias group contained disconnected advisory records.")


def _package_findings(row: dict[str, object], package: OsvPackage, location: str) -> Iterator[OsvFinding]:
    records = {}
    declared_aliases = {}
    for item in _array(row.get("vulnerabilities", [])):
        record = _object(item)
        identifier = _advisory_id(record.get("id"))
        if identifier in records:
            raise OsvReportError("The OSV report contained a duplicate advisory record.")
        records[identifier] = record
        declared_aliases[identifier] = set(_ids(record.get("aliases")))

    used = set()
    aliases_used = set()
    for item in _array(row.get("groups", [])):
        group = _object(item)
        ids = _ids(group.get("ids"))
        aliases = set(_ids(group.get("aliases")))
        if not ids or used.intersection(ids) or any(identifier not in records for identifier in ids):
            raise OsvReportError("An OSV alias group did not match its advisory records.")
        member_ids = set(ids)
        if aliases - member_ids != set().union(*(declared_aliases[key] for key in ids)) - member_ids:
            raise OsvReportError("An OSV alias group contained inconsistent advisory aliases.")
        _validate_group_connectivity(ids, declared_aliases)
        if aliases_used.intersection(member_ids | aliases):
            raise OsvReportError("The OSV report split an advisory across alias groups.")
        used.update(ids)
        aliases_used.update(member_ids | aliases)

        primary = ids[0]
        severity, original = _normalized_severity(group, tuple(records[key] for key in ids))
        yield OsvFinding(
            advisory_id=primary,
            aliases=tuple(sorted((aliases | member_ids) - {primary})),
            ecosystem=package.ecosystem,
            package=package.name,
            version=package.version,
            location=location,
            title=f"{primary} affects {package.name}",
            description=f"OSV-Scanner matched {package.ecosystem} package {package.name} at version {package.version}.",
            severity=severity,
            original_severity=original,
        )
    if used != records.keys():
        raise OsvReportError("The OSV report omitted alias-group evidence for an advisory.")


def parse_report(
    data: bytes,
    *,
    staged_path: Path,
    location: str,
    ecosystem: Ecosystem,
    expected: frozenset[OsvPackage],
    exit_code: int,
) -> tuple[tuple[OsvFinding, ...], bool]:
    if not data or len(data) > MAX_REPORT_BYTES:
        raise OsvReportError("The OSV report was missing or exceeded the size limit.")
    try:
        report = _object(strict_json(data))
    except (ValueError, RecursionError):
        raise OsvReportError("OSV-Scanner produced invalid JSON.") from None
    if report.get("experimental_generic_findings") or report.get("image_metadata"):
        raise OsvReportError("OSV-Scanner returned an unsupported report type.")
    sources = _array(report.get("results"))
    if len(sources) != 1:
        raise OsvReportError("The OSV report did not identify exactly one staged lockfile.")
    source_result = _object(sources[0])
    source = _object(source_result.get("source"))
    path = source.get("path")
    allowed_paths = {staged_path.as_posix(), staged_path.name, "./" + staged_path.name}
    if source.get("type") != "lockfile" or not isinstance(path, str) or path.replace("\\", "/") not in allowed_paths:
        raise OsvReportError("The OSV report identified an out-of-scope source.")

    rows = _array(source_result.get("packages"))
    if not rows or len(rows) > MAX_PACKAGES or not expected:
        raise OsvReportError("The OSV package inventory was missing or exceeded the limit.")
    observed = set()
    findings = []
    truncated = False
    for item in rows:
        row = _object(item)
        identity = _object(row.get("package"))
        if identity.get("ecosystem") != ecosystem or identity.get("commit") or identity.get("image_origin_details"):
            raise OsvReportError("The OSV report contained an unsupported package source.")
        package = validate_package(ecosystem, identity.get("name"), identity.get("version"))
        if package not in expected or package in observed:
            raise OsvReportError("The OSV report contained a duplicate or unapproved package.")
        observed.add(package)
        for finding in _package_findings(row, package, location):
            if len(findings) < MAX_FINDINGS:
                findings.append(finding)
            else:
                truncated = True
    if observed != expected:
        raise OsvReportError("The OSV report did not account for the complete approved package inventory.")
    if (exit_code == 0 and findings) or (exit_code == 1 and not findings):
        raise OsvReportError("The OSV exit code did not match the report findings.")
    return tuple(findings), truncated
