from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from backend.app.models import Scan, Vulnerability
from backend.app.schemas.scan import ScanCreate, ScanResponse
from backend.app.schemas.vulnerability import VulnerabilityCreate, VulnerabilityResponse
from backend.app.utils.enums import ScannerType, ScanStatus, Severity

WEBSITE = "https://site.example.test/path"
PROJECT = "demo-project_1"


@pytest.mark.parametrize(
    ("scanners", "website_url", "project_ref"),
    [
        (["zap"], WEBSITE, None),
        (["osv"], None, PROJECT),
        (["gitleaks"], None, PROJECT),
        (["osv", "gitleaks"], None, PROJECT),
        (["zap", "osv", "gitleaks"], WEBSITE, PROJECT),
    ],
)
def test_valid_scan_creation(scanners, website_url, project_ref):
    data = ScanCreate(website_url=website_url, project_ref=project_ref, selected_scanners=scanners)

    assert data.model_dump(mode="json") == {
        "website_url": website_url,
        "project_ref": project_ref,
        "selected_scanners": scanners,
    }
    assert all(isinstance(scanner, ScannerType) for scanner in data.selected_scanners)


@pytest.mark.parametrize(
    "data",
    [
        {"website_url": WEBSITE},
        {"selected_scanners": [], "website_url": WEBSITE},
        {"selected_scanners": ["unsupported"], "website_url": WEBSITE},
        {"selected_scanners": ["zap", "zap"], "website_url": WEBSITE},
        {"selected_scanners": ["zap"], "project_ref": PROJECT},
        {"selected_scanners": ["osv"], "website_url": WEBSITE},
        {"selected_scanners": ["gitleaks"], "website_url": WEBSITE},
        {"selected_scanners": ["zap", "osv"], "website_url": WEBSITE},
        {"selected_scanners": ["zap", "gitleaks"], "project_ref": PROJECT},
    ],
)
def test_rejects_missing_invalid_or_duplicate_scanners_and_targets(data):
    with pytest.raises(ValidationError):
        ScanCreate.model_validate(data)


@pytest.mark.parametrize(
    "website_url",
    [
        "",
        "/local/path",
        "ftp://site.example.test",
        "https:/site.example.test",
        "https://bad host",
        "https://site.example.test:99999",
        "https://user@site.example.test",
        "https://user:placeholder-password@site.example.test",
        "https://@site.example.test",
        "https://site.example.test/" + "x" * 2048,
    ],
)
def test_rejects_malformed_or_credential_bearing_web_targets(website_url):
    with pytest.raises(ValidationError) as error:
        ScanCreate(website_url=website_url, selected_scanners=["zap"])

    assert "placeholder-password" not in str(error.value)


@pytest.mark.parametrize(
    "project_ref",
    ["", " ", ".", "..", "../project", "folder/project", r"folder\project", "C:project", "-project", "a" * 129],
)
def test_project_reference_must_be_an_opaque_identifier(project_ref):
    with pytest.raises(ValidationError):
        ScanCreate(project_ref=project_ref, selected_scanners=["osv"])


@pytest.mark.parametrize(
    "field", ["id", "created_at", "started_at", "completed_at", "status", "error_message"]
)
def test_scan_create_rejects_server_controlled_fields(field):
    with pytest.raises(ValidationError) as error:
        ScanCreate.model_validate({"project_ref": PROJECT, "selected_scanners": ["osv"], field: None})

    assert error.value.errors()[0]["type"] == "extra_forbidden"


@pytest.fixture
def finding_data():
    return {
        "scan_id": 12,
        "scanner": "osv",
        "title": "Synthetic finding",
        "description": "Example dependency finding",
    }


def test_vulnerability_creation_defaults_and_optional_fields(finding_data):
    finding = VulnerabilityCreate(**finding_data)

    assert finding.severity is Severity.UNKNOWN
    assert finding.original_severity is finding.rule_id is finding.location is finding.remediation is None
    configured = VulnerabilityCreate(
        **finding_data,
        severity="high",
        original_severity="Important",
        rule_id="DEMO-001",
        location="requirements.txt",
        remediation="Update the dependency to a supported release.",
    )
    assert configured.model_dump(mode="json") == {
        **finding_data,
        "severity": "high",
        "original_severity": "Important",
        "rule_id": "DEMO-001",
        "location": "requirements.txt",
        "remediation": "Update the dependency to a supported release.",
    }


@pytest.mark.parametrize("field", ["scan_id", "scanner", "title", "description"])
def test_vulnerability_creation_requires_core_fields(field, finding_data):
    del finding_data[field]

    with pytest.raises(ValidationError):
        VulnerabilityCreate(**finding_data)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("scan_id", 0),
        ("scanner", "unsupported"),
        ("severity", "unsupported"),
        ("title", " "),
        ("title", "x" * 256),
        ("description", "x" * 16001),
        ("original_severity", "x" * 65),
        ("rule_id", "x" * 256),
        ("location", "x" * 2049),
        ("remediation", "x" * 16001),
        ("raw_output", "synthetic and unsupported"),
    ],
)
def test_vulnerability_creation_validates_values(field, value, finding_data):
    finding_data[field] = value

    with pytest.raises(ValidationError):
        VulnerabilityCreate(**finding_data)


def test_scan_response_serializes_orm_fields_as_utc():
    local_time = datetime(2026, 1, 1, 10, tzinfo=timezone(timedelta(hours=2)))
    scan = Scan(
        id=12,
        project_ref=PROJECT,
        selected_scanners=[ScannerType.OSV, ScannerType.GITLEAKS],
        status=ScanStatus.RUNNING,
        created_at=local_time,
        started_at=local_time,
    )

    response = ScanResponse.model_validate(scan)

    assert response.created_at.tzinfo is UTC
    assert response.model_dump(mode="json") == {
        "id": 12,
        "website_url": None,
        "project_ref": PROJECT,
        "selected_scanners": ["osv", "gitleaks"],
        "status": "running",
        "created_at": "2026-01-01T08:00:00Z",
        "started_at": "2026-01-01T08:00:00Z",
        "completed_at": None,
        "error_message": None,
    }


def test_vulnerability_response_serializes_orm_fields_as_utc(finding_data):
    finding = Vulnerability(
        id=5,
        **finding_data,
        severity=Severity.INFORMATIONAL,
        created_at=datetime(2026, 1, 1, 10, tzinfo=timezone(timedelta(hours=-3))),
    )

    response = VulnerabilityResponse.model_validate(finding)

    assert response.created_at.tzinfo is UTC
    assert response.model_dump(mode="json") == {
        **finding_data,
        "id": 5,
        "severity": "informational",
        "original_severity": None,
        "rule_id": None,
        "location": None,
        "remediation": None,
        "created_at": "2026-01-01T13:00:00Z",
    }
