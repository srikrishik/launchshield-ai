"""Parse the Traditional JSON report from a single controlled ZAP run."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from ..utils.enums import Severity

MAX_REPORT_BYTES = 1_048_576
MAX_FINDINGS = 50
ZAP_VERSION = "2.17.1"
_RISK_CODES = {
    "0": Severity.INFORMATIONAL,
    "1": Severity.LOW,
    "2": Severity.MEDIUM,
    "3": Severity.HIGH,
}
_RULE_METADATA = {
    "10020": (
        "Anti-clickjacking header",
        "ZAP reported a passive observation about frame protection on the demonstration page.",
    ),
    "10021": (
        "Content type sniffing protection",
        "ZAP reported a passive observation about the X-Content-Type-Options header.",
    ),
    "10038": (
        "Content Security Policy",
        "ZAP reported a passive observation about Content Security Policy.",
    ),
}
_GENERIC_METADATA = (
    "ZAP passive observation",
    "A ZAP passive rule reported an observation on the demonstration page.",
)


class ZapReportError(ValueError):
    """A safe report failure suitable for a scanner result."""


@dataclass(frozen=True, slots=True)
class ZapFinding:
    rule_id: str
    title: str
    description: str
    severity: Severity
    original_severity: str | None
    location: str
    remediation: str | None = None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate report property")
    return result


def _read_report(path: Path) -> object:
    try:
        if path.is_symlink() or not path.is_file():
            raise ZapReportError("ZAP did not produce a report for this run.")
        with path.open("rb") as report:
            contents = report.read(MAX_REPORT_BYTES + 1)
    except OSError:
        raise ZapReportError("The ZAP report could not be read.") from None
    if len(contents) > MAX_REPORT_BYTES:
        raise ZapReportError("The ZAP report exceeded the size limit.")
    try:
        return json.loads(contents, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise ZapReportError("ZAP produced an invalid JSON report.") from None


def _findings(alert: object, allowed_urls: frozenset[str]) -> list[ZapFinding]:
    if not isinstance(alert, dict):
        raise ZapReportError("The ZAP report contained an invalid alert.")
    plugin_id = alert.get("pluginid")
    if not isinstance(plugin_id, str) or not re.fullmatch(r"[1-9][0-9]{0,5}", plugin_id):
        raise ZapReportError("The ZAP report contained an invalid rule identifier.")
    rule_ref = alert.get("alertRef")
    if isinstance(rule_ref, str) and re.fullmatch(rf"{plugin_id}(?:-[0-9]{{1,3}})?", rule_ref):
        rule_id = rule_ref
    else:
        rule_id = plugin_id

    risk = alert.get("riskcode")
    original_severity = risk if isinstance(risk, str) and re.fullmatch(r"[0-9]", risk) else None
    severity = _RISK_CODES.get(original_severity or "", Severity.UNKNOWN)
    title, description = _RULE_METADATA.get(plugin_id, _GENERIC_METADATA)
    instances = alert.get("instances")
    if not isinstance(instances, list) or not instances:
        raise ZapReportError("The ZAP report contained an alert without verifiable locations.")

    findings = []
    for instance in instances:
        if not isinstance(instance, dict):
            raise ZapReportError("The ZAP report contained an invalid alert location.")
        url = instance.get("uri")
        if not isinstance(url, str) or url not in allowed_urls or instance.get("method", "GET") != "GET":
            raise ZapReportError("The ZAP report included an out-of-scope location.")
        findings.append(ZapFinding(rule_id, title, description, severity, original_severity, url))
    return findings


def parse_report(
    path: Path, *, origin: str, allowed_urls: frozenset[str]
) -> tuple[tuple[ZapFinding, ...], bool]:
    report = _read_report(path)
    if not isinstance(report, dict) or report.get("@version") != ZAP_VERSION:
        raise ZapReportError("The ZAP report did not match the verified report format.")
    sites = report.get("site")
    if not isinstance(sites, list) or len(sites) != 1 or not isinstance(sites[0], dict):
        raise ZapReportError("The ZAP report did not identify the demonstration site.")
    site = sites[0]
    if site.get("@name") != origin:
        raise ZapReportError("The ZAP report was not for this run's demonstration site.")
    alerts = site.get("alerts")
    if not isinstance(alerts, list):
        raise ZapReportError("The ZAP report did not contain a valid alert list.")

    findings: dict[tuple[str, str, Severity], ZapFinding] = {}
    truncated = False
    for alert in alerts:
        for finding in _findings(alert, allowed_urls):
            key = (finding.rule_id, finding.location, finding.severity)
            if key in findings:
                continue
            if len(findings) >= MAX_FINDINGS:
                truncated = True
                continue
            findings[key] = finding
    return tuple(findings.values()), truncated
