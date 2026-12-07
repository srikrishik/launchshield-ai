"""Structural validation for scan target references."""

import re
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl

WEBSITE_URL_LIMIT = 2048
PROJECT_REF_LIMIT = 128
INVALID_WEBSITE_URL = "Website URL must be a valid HTTP or HTTPS URL of at most 2048 characters."


def validate_website_url(value: str) -> str:
    if len(value) > WEBSITE_URL_LIMIT or "\\" in value or any(
        char.isspace() or not char.isprintable() for char in value
    ):
        raise ValueError(INVALID_WEBSITE_URL)

    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError
        normalized = str(AnyHttpUrl(value))
    except ValueError:
        raise ValueError(INVALID_WEBSITE_URL) from None

    if "@" in parts.netloc:
        raise ValueError("Website URL must not include embedded credentials.")
    if len(normalized) > WEBSITE_URL_LIMIT:
        raise ValueError(INVALID_WEBSITE_URL)
    return normalized


def validate_project_ref(value: str) -> str:
    if len(value) > PROJECT_REF_LIMIT or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value):
        raise ValueError(
            "Project reference must be an identifier using letters, digits, hyphens, or underscores."
        )
    return value
