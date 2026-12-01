from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.targets.schemas import (
    ProjectTargetCreate,
    ProjectTargetResponse,
    normalize_project_hostname,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (" Example.COM ", "example.com"),
        ("example.com.", "example.com"),
        ("EXAMPLE.COM.", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("123.456.example", "123.456.example"),
        ("1.2.example", "1.2.example"),
    ],
)
def test_normalize_project_hostname(value: str, expected: str) -> None:
    assert normalize_project_hostname(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "localhost",
        "intranet",
        "server01",
        "*.example.com",
        "http://example.com",
        "https://example.com/path",
        "example.com:443",
        "user@example.com",
        "example.com/path",
        "example.com?query=1",
        "example.com#fragment",
    ],
)
def test_normalize_project_hostname_rejects_invalid_url_or_single_label(
    value: str,
) -> None:
    with pytest.raises(ValueError):
        normalize_project_hostname(value)


@pytest.mark.parametrize(
    "value",
    [
        "192.168.1.10",
        "2001:db8::1",
        "::1",
        "999.999.999.999",
    ],
)
def test_normalize_project_hostname_rejects_ip_literals(
    value: str,
) -> None:
    with pytest.raises(ValueError):
        normalize_project_hostname(value)


@pytest.mark.parametrize(
    "value",
    [
        "example.com\n",
        "\texample.com",
        "example.com\r",
        "example\u0000.com",
        "example\n.com",
        "example\r.com",
        "example\t.com",
        "example\u007f.com",
    ],
)
def test_normalize_project_hostname_rejects_control_characters(value: str) -> None:
    with pytest.raises(ValueError, match="control"):
        normalize_project_hostname(value)


@pytest.mark.parametrize(
    "value",
    [
        "-example.com",
        "example-.com",
        "exam_ple.com",
        "example..com",
        ".example.com",
    ],
)
def test_normalize_project_hostname_rejects_malformed_dns_labels(
    value: str,
) -> None:
    with pytest.raises(ValueError):
        normalize_project_hostname(value)


@pytest.mark.parametrize(
    "value",
    [
        "xn--.example",
        "xn--a.example",
        "xn--invalid!.example",
    ],
)
def test_normalize_project_hostname_rejects_malformed_punycode(
    value: str,
) -> None:
    with pytest.raises(ValueError):
        normalize_project_hostname(value)


@pytest.mark.parametrize(
    "value",
    [
        "a" * 64 + ".example",
        "example.com..",
        "example.com...",
    ],
)
def test_normalize_project_hostname_rejects_length_and_trailing_dot_limits(
    value: str,
) -> None:
    with pytest.raises(ValueError):
        normalize_project_hostname(value)


def test_normalize_project_hostname_accepts_63_character_label() -> None:
    hostname = "a" * 63 + ".example"

    assert normalize_project_hostname(hostname) == hostname


def test_normalize_project_hostname_accepts_exactly_253_characters() -> None:
    hostname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61

    assert len(hostname) == 253
    assert normalize_project_hostname(hostname) == hostname


def test_normalize_project_hostname_accepts_253_characters_with_trailing_dot() -> None:
    hostname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61

    assert normalize_project_hostname(hostname + ".") == hostname


def test_normalize_project_hostname_rejects_254_characters() -> None:
    hostname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 62

    assert len(hostname) == 254
    with pytest.raises(ValueError, match="253"):
        normalize_project_hostname(hostname)


def test_project_target_create_normalizes_valid_hostname() -> None:
    target = ProjectTargetCreate(hostname=" Example.COM. ")

    assert target.hostname == "example.com"


@pytest.mark.parametrize("payload", [{}, {"project_id": "server-managed"}])
def test_project_target_create_rejects_missing_or_unknown_fields(payload: dict) -> None:
    with pytest.raises(ValidationError):
        ProjectTargetCreate(**payload)


def test_project_target_create_rejects_invalid_hostname() -> None:
    with pytest.raises(ValidationError):
        ProjectTargetCreate(hostname="localhost")


def test_project_target_response_accepts_orm_attributes() -> None:
    now = datetime.now(UTC)
    target = SimpleNamespace(
        id=uuid4(),
        project_id=uuid4(),
        hostname="example.com",
        created_at=now,
        updated_at=now,
    )

    response = ProjectTargetResponse.model_validate(target)

    assert response.id == target.id
    assert response.project_id == target.project_id
    assert response.hostname == "example.com"
    assert response.created_at.tzinfo is not None
    assert response.updated_at.tzinfo is not None
