import json

import pytest

from backend.app.services import zap_parser
from backend.app.utils.enums import Severity

ORIGIN = "http://127.0.0.1:53218"
HOME = ORIGIN + "/"
ABOUT = ORIGIN + "/about"


def _alert(plugin="10021", risk="1", locations=(HOME,)):
    return {
        "pluginid": plugin,
        "riskcode": risk,
        "confidence": "3",
        "instances": [{"uri": location, "method": "GET"} for location in locations],
    }


def _report(alerts):
    return {"@version": "2.17.1", "site": [{"@name": ORIGIN, "alerts": alerts}]}


def _parse(path):
    return zap_parser.parse_report(path, origin=ORIGIN, allowed_urls=frozenset({HOME, ABOUT}))


def _write_and_parse(tmp_path, report):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return _parse(path)


@pytest.mark.parametrize(("risk", "severity", "original"), [
    ("0", Severity.INFORMATIONAL, "0"), ("1", Severity.LOW, "1"),
    ("2", Severity.MEDIUM, "2"), ("3", Severity.HIGH, "3"),
    ("4", Severity.UNKNOWN, "4"), (None, Severity.UNKNOWN, None),
    ("unsupported", Severity.UNKNOWN, None),
])
def test_native_risk_codes_are_distinct_from_confidence(tmp_path, risk, severity, original):
    findings, truncated = _write_and_parse(tmp_path, _report([_alert(risk=risk)]))
    assert len(findings) == 1 and not truncated
    assert findings[0].severity is severity
    assert findings[0].original_severity == original


def test_multiple_instances_and_alerts_are_deduplicated(tmp_path):
    alert = _alert(locations=(HOME, ABOUT, HOME))
    findings, truncated = _write_and_parse(tmp_path, _report([alert, alert, _alert(plugin="10038")]))
    assert {(finding.rule_id, finding.location) for finding in findings} == {
        ("10021", HOME), ("10021", ABOUT), ("10038", HOME),
    }
    assert not truncated


def test_empty_alert_list_must_identify_the_owned_site(tmp_path):
    assert _write_and_parse(tmp_path, _report([])) == ((), False)
    with pytest.raises(zap_parser.ZapReportError):
        _write_and_parse(tmp_path, {"@version": "2.17.1", "site": []})


@pytest.mark.parametrize("data", [
    b"", b"{invalid", b"\xff", b"[]", b"{}",
    b'{"site":[],"site":[],"@version":"2.17.1"}',
])
def test_invalid_or_ambiguous_reports_fail(tmp_path, data):
    path = tmp_path / "report.json"
    path.write_bytes(data)
    with pytest.raises(zap_parser.ZapReportError):
        _parse(path)


def test_missing_and_oversized_reports_fail(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    with pytest.raises(zap_parser.ZapReportError, match="did not produce"):
        _parse(path)
    monkeypatch.setattr(zap_parser, "MAX_REPORT_BYTES", 100)
    path.write_bytes(b"x" * 101)
    with pytest.raises(zap_parser.ZapReportError, match="size limit"):
        _parse(path)


@pytest.mark.parametrize("location", [
    "http://public.example.test/", "http://192.168.1.5/", "http://127.0.0.1:9/",
    ORIGIN + "/other", HOME + "?secret=synthetic-secret", HOME + "#fragment",
    HOME.replace("://", "://user:synthetic-secret@"),
])
def test_untrusted_locations_are_rejected_without_echoing_report_data(tmp_path, location):
    with pytest.raises(zap_parser.ZapReportError, match="out-of-scope") as error:
        _write_and_parse(tmp_path, _report([_alert(locations=(location,))]))
    assert location not in str(error.value)


def test_unrelated_report_and_unverified_alert_fail(tmp_path):
    with pytest.raises(zap_parser.ZapReportError, match="was not for this run"):
        _write_and_parse(tmp_path, {"@version": "2.17.1", "site": [{"@name": "wrong", "alerts": []}]})
    with pytest.raises(zap_parser.ZapReportError, match="verifiable locations"):
        _write_and_parse(tmp_path, _report([_alert(locations=())]))


def test_truncation_still_checks_later_locations(tmp_path, monkeypatch):
    monkeypatch.setattr(zap_parser, "MAX_FINDINGS", 1)
    alerts = [_alert(), _alert(plugin="10020")]
    findings, truncated = _write_and_parse(tmp_path, _report(alerts))
    assert len(findings) == 1 and truncated
    alerts.append(_alert(locations=("https://outside.example.test",)))
    with pytest.raises(zap_parser.ZapReportError, match="out-of-scope"):
        _write_and_parse(tmp_path, _report(alerts))


def test_report_text_evidence_payloads_and_raw_http_are_discarded(tmp_path):
    secret = "synthetic-secret"
    alert = {
        **_alert(), "alertRef": "10021-1", "alert": secret, "desc": secret, "solution": secret,
        "instances": [{
            "uri": HOME, "evidence": secret, "request-header": f"Authorization: {secret}",
            "response-body": secret, "param": secret, "attack": secret,
        }],
    }
    findings, _ = _write_and_parse(tmp_path, _report([alert]))
    assert findings[0].location == HOME and findings[0].rule_id == "10021-1"
    assert findings[0].remediation is None
    assert secret not in repr(findings)
