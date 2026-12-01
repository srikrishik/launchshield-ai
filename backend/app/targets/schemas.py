import ipaddress
import re
import unicodedata
from datetime import datetime
from uuid import UUID

import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator


_DNS_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_FORBIDDEN_HOSTNAME_CHARACTERS = frozenset("/\\:@?#[]!*%")


def normalize_project_hostname(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("hostname must be a string")

    for character in value:
        if unicodedata.category(character).startswith("C"):
            raise ValueError("hostname must not contain control characters")

    hostname = value.strip()
    if not hostname:
        raise ValueError("hostname must not be empty")

    if hostname.endswith(".."):
        raise ValueError("hostname must not contain multiple trailing DNS dots")

    if hostname.endswith("."):
        hostname = hostname[:-1]

    if not hostname:
        raise ValueError("hostname must not be empty")

    if any(character in _FORBIDDEN_HOSTNAME_CHARACTERS for character in hostname):
        raise ValueError(
            "hostname must be an exact DNS hostname without URL components, "
            "ports, credentials, wildcards, paths, queries, or fragments"
        )

    if any(character.isspace() for character in hostname):
        raise ValueError("hostname must not contain whitespace")

    if hostname.isascii() and len(hostname) > 253:
        raise ValueError("hostname must not exceed 253 characters")

    try:
        ascii_hostname = idna.encode(
            hostname,
            uts46=True,
            strict=True,
            std3_rules=True,
        ).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        raise ValueError(
            "hostname contains malformed internationalized domain names"
        ) from None

    if len(ascii_hostname) > 253:
        raise ValueError("hostname must not exceed 253 characters")

    labels = ascii_hostname.split(".")
    if len(labels) < 2:
        raise ValueError("hostname must contain at least two DNS labels")

    for label in labels:
        if not label:
            raise ValueError("hostname contains an empty DNS label")

        if len(label) > 63:
            raise ValueError("hostname contains a DNS label exceeding 63 characters")

        if not _DNS_LABEL_PATTERN.fullmatch(label):
            raise ValueError("hostname contains a malformed DNS label")

        if label.startswith("xn--"):
            try:
                unicode_label = idna.decode(
                    label,
                    strict=True,
                    uts46=True,
                    std3_rules=True,
                )
                roundtrip_label = idna.encode(
                    unicode_label,
                    uts46=True,
                    strict=True,
                    std3_rules=True,
                ).decode("ascii").lower()
            except (idna.IDNAError, UnicodeError):
                raise ValueError(
                    "hostname contains a malformed internationalized DNS label"
                ) from None

            if roundtrip_label != label:
                raise ValueError(
                    "hostname contains a malformed internationalized DNS label"
                )

    try:
        ipaddress.ip_address(ascii_hostname)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not supported")

    numeric_components = ascii_hostname.split(".")
    if (
        len(numeric_components) == 4
        and all(component.isdigit() for component in numeric_components)
    ):
        raise ValueError("malformed or valid IPv4-like hostnames are not supported")

    return ascii_hostname


class ProjectTargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        return normalize_project_hostname(value)


class ProjectTargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    hostname: str
    created_at: datetime
    updated_at: datetime
