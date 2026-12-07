"""Stable scanner, scan status, and severity values."""

from enum import StrEnum


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ScannerType(StrEnum):
    ZAP = "zap"
    OSV = "osv"
    GITLEAKS = "gitleaks"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


def validate_scanner_selection(scanners: list[ScannerType]) -> list[ScannerType]:
    if not scanners or len(scanners) != len(set(scanners)):
        raise ValueError("Select at least one scanner without duplicates.")
    return scanners
