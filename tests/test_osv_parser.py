import json

import pytest

from backend.app.services import osv_parser
from backend.app.services.osv_parser import OsvPackage, OsvReportError, parse_report
from backend.app.utils.enums import Severity

PACKAGE = OsvPackage("PyPI", "requests", "2.19.1")
PRIMARY = "GHSA-2345-6789-cfgh"
ALIAS = "CVE-2024-12345"
SECOND = "PYSEC-2024-123"


def _row(package=PACKAGE):
    return {"package": {"name": package.name, "version": package.version, "ecosystem": package.ecosystem}}


def _affected_row(*, score="8.1", vector_type="CVSS_V3"):
    row = _row()
    row["vulnerabilities"] = [
        {"id": PRIMARY, "aliases": [ALIAS, SECOND], "severity": [
            {"type": vector_type, "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"},
        ]},
        {"id": SECOND, "aliases": [ALIAS, PRIMARY]},
    ]
    row["groups"] = [{"ids": [PRIMARY, SECOND], "aliases": [ALIAS], "max_severity": score}]
    return row


def _report(*rows, source="requirements.txt", source_type="lockfile"):
    return {"results": [{"source": {"path": source, "type": source_type}, "packages": list(rows)}]}


def _parse(tmp_path, payload, *, code=1, expected=frozenset({PACKAGE})):
    return parse_report(
        payload if isinstance(payload, bytes) else json.dumps(payload).encode(),
        staged_path=tmp_path / "requirements.txt", location="demo/requirements.txt",
        ecosystem="PyPI", expected=expected, exit_code=code,
    )


def test_alias_groups_keep_one_finding_and_safe_provenance(tmp_path):
    findings, truncated = _parse(tmp_path, _report(_affected_row(), source=str(tmp_path / "requirements.txt")))
    finding, = findings
    assert not truncated
    assert finding.advisory_id == PRIMARY and finding.aliases == tuple(sorted((ALIAS, SECOND)))
    assert finding.package == "requests" and finding.version == "2.19.1"
    assert finding.ecosystem == "PyPI" and finding.location == "demo/requirements.txt"
    assert str(tmp_path) not in repr(finding)
    assert finding.severity is Severity.HIGH and finding.original_severity == "CVSS 8.1"


def test_alias_group_rejects_disconnected_records(tmp_path):
    disconnected = "PYSEC-2024-456"
    row = _affected_row()
    row["vulnerabilities"].append({"id": disconnected})
    row["groups"][0]["ids"].append(disconnected)
    row["groups"][0]["aliases"] = [ALIAS, PRIMARY, SECOND, disconnected]

    with pytest.raises(OsvReportError) as error:
        _parse(tmp_path, _report(row))
    assert str(error.value) == "An OSV alias group contained disconnected advisory records."


@pytest.mark.parametrize(("primary_aliases", "second_aliases", "group_aliases"), [
    ([], [PRIMARY], [SECOND, PRIMARY]),
    ([ALIAS], [ALIAS], [SECOND, PRIMARY, ALIAS]),
], ids=["direct", "shared"])
def test_alias_group_accepts_direct_and_shared_aliases(tmp_path, primary_aliases, second_aliases, group_aliases):
    row = _row()
    row["vulnerabilities"] = [
        {"id": PRIMARY, "aliases": primary_aliases},
        {"id": SECOND, "aliases": second_aliases},
    ]
    row["groups"] = [{"ids": [SECOND, PRIMARY], "aliases": group_aliases}]

    (finding,), truncated = _parse(tmp_path, _report(row))
    assert not truncated
    assert finding.advisory_id == SECOND
    assert finding.aliases == tuple(sorted(set(group_aliases) - {SECOND}))


def test_alias_group_accepts_transitive_relationships(tmp_path):
    third = "PYSEC-2024-456"
    row = _row()
    row["vulnerabilities"] = [
        {"id": SECOND},
        {"id": third, "aliases": [ALIAS]},
        {"id": PRIMARY, "aliases": [SECOND, ALIAS]},
    ]
    row["groups"] = [{"ids": [SECOND, third, PRIMARY], "aliases": [SECOND, third, PRIMARY, ALIAS]}]

    (finding,), truncated = _parse(tmp_path, _report(row))
    assert not truncated
    assert finding.advisory_id == SECOND
    assert finding.aliases == tuple(sorted((third, PRIMARY, ALIAS)))


@pytest.mark.parametrize(("score", "severity"), [
    ("0", Severity.INFORMATIONAL), ("3.9", Severity.LOW), ("4.0", Severity.MEDIUM),
    ("6.9", Severity.MEDIUM), ("7.0", Severity.HIGH), ("8.9", Severity.HIGH),
    ("9.0", Severity.CRITICAL), ("10", Severity.CRITICAL),
])
def test_supported_numeric_cvss_bands(tmp_path, score, severity):
    findings, _ = _parse(tmp_path, _report(_affected_row(score=score, vector_type="CVSS_V4")))
    assert findings[0].severity is severity


@pytest.mark.parametrize(("score", "vector_type"), [
    ("8.1", "CVSS_V2"), ("CVSS:3.1/AV:N", "CVSS_V3"),
    ("10.1", "CVSS_V3"), ("Infinity", "CVSS_V3"), ("", "UNKNOWN"),
])
def test_unsupported_scores_remain_unknown(tmp_path, score, vector_type):
    findings, _ = _parse(tmp_path, _report(_affected_row(score=score, vector_type=vector_type)))
    assert findings[0].severity is Severity.UNKNOWN and findings[0].original_severity is None


def test_authoritative_label_and_unverified_remediation(tmp_path):
    row = _affected_row(score="")
    secret = "SYNTHETIC-REPORT-SECRET"
    row["vulnerabilities"][0].update({
        "summary": secret,
        "details": secret,
        "database_specific": {"severity": "MODERATE"},
        "references": [{"url": f"https://untrusted.example.test/{secret}"}],
        "affected": [{"ranges": [{"events": [{"fixed": "9.0.0"}]}]}],
    })
    findings, _ = _parse(tmp_path, _report(row))
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].original_severity == "MODERATE" and findings[0].remediation is None
    assert secret not in repr(findings)


@pytest.mark.parametrize("payload", [
    b"", b"{broken", b"\xff", b'{"results":[],"results":[]}', b'{"results":NaN}',
    {"results": []},
    _report(),
    _report(_row(), source="../requirements.txt"),
    _report(_row(), source="C:/unapproved/requirements.txt"),
    _report(_row(), source_type="git"),
    _report(_row(OsvPackage("npm", "requests", "2.19.1"))),
    _report(_row(OsvPackage("PyPI", "requests", "2.19.2"))),
    _report(_row(), _row()),
])
def test_malformed_unrelated_or_incomplete_reports_fail(tmp_path, payload):
    with pytest.raises(OsvReportError):
        _parse(tmp_path, payload, code=0)


def test_clean_report_requires_exact_inventory_and_matching_exit_code(tmp_path):
    assert _parse(tmp_path, _report(_row()), code=0) == ((), False)
    with pytest.raises(OsvReportError, match="complete approved"):
        _parse(
            tmp_path, _report(_row()), code=0,
            expected=frozenset({PACKAGE, OsvPackage("PyPI", "urllib3", "1.24.1")}),
        )
    with pytest.raises(OsvReportError, match="exit code"):
        _parse(tmp_path, _report(_row()), code=1)
    with pytest.raises(OsvReportError, match="exit code"):
        _parse(tmp_path, _report(_affected_row()), code=0)


@pytest.mark.parametrize("groups", [
    [],
    [{"ids": ["PYSEC-2020-999"], "aliases": []}],
    [{"ids": [PRIMARY, SECOND], "aliases": []}],
    [{"ids": [PRIMARY], "aliases": [ALIAS, SECOND]}, {"ids": [SECOND], "aliases": [ALIAS, PRIMARY]}],
])
def test_alias_groups_must_account_for_each_advisory(tmp_path, groups):
    row = _affected_row()
    row["groups"] = groups
    with pytest.raises(OsvReportError):
        _parse(tmp_path, _report(row))


def test_findings_keep_distinct_versions_and_validate_past_return_limit(tmp_path, monkeypatch):
    other = OsvPackage("PyPI", "requests", "2.19.2")
    second = _affected_row()
    second["package"]["version"] = other.version
    expected = frozenset({PACKAGE, other})
    report = _report(_affected_row(), second)
    findings, truncated = _parse(tmp_path, report, expected=expected)
    assert not truncated and {finding.version for finding in findings} == {PACKAGE.version, other.version}

    monkeypatch.setattr(osv_parser, "MAX_FINDINGS", 1)
    assert _parse(tmp_path, report, expected=expected)[1]
    second["vulnerabilities"][0]["id"] = "https://untrusted.example.test/secret"
    with pytest.raises(OsvReportError, match="invalid advisory identifier"):
        _parse(tmp_path, report, expected=expected)


def test_report_size_limit_is_checked_before_parsing(tmp_path, monkeypatch):
    monkeypatch.setattr(osv_parser, "MAX_REPORT_BYTES", 8)
    with pytest.raises(OsvReportError, match="size limit"):
        _parse(tmp_path, b"{" * 9)
