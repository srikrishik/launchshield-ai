"""Run native OSV-Scanner on explicitly approved public lockfile inventories."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
from threading import Event, Thread
from time import monotonic, sleep
from typing import BinaryIO

from pydantic import ValidationError

from ..config import Settings
from ..utils.enums import ScannerType, ScanStatus
from .osv_parser import (
    MAX_FINDINGS, MAX_PACKAGES, MAX_REPORT_BYTES, Ecosystem, OsvFinding, OsvPackage,
    OsvReportError, parse_report, strict_json, validate_package,
)

_ROOT = Path(__file__).absolute().parents[3]
_VERSION = "2.7.1"
_MAX_MANIFEST_BYTES = 1_048_576
_STDERR_LIMIT = 65_536
_DEMO_PYTHON = b"requests==2.19.1\n"
_DEMO_NPM = b"""{"lockfileVersion":3,"packages":{"":{},
"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}"""
# Bind the project option to the reviewed public inventories, tolerating Git line endings.
_PROJECT_HASHES = {
    "requirements.txt": "e99560ed00b57dda5a1dffff4a675f9b299d6b997a8ae35627cfc5adf2523a21",
    "frontend/package-lock.json": "4960755b558e579d68173f06c90b6b188af20bfaf2e203bc7067636c2fa466fc",
}
_EXTRACTORS = {"PyPI": "python/requirements", "npm": "javascript/packagelockjson"}
_DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


class OsvTarget(StrEnum):
    DEMO = "demo"
    PROJECT = "project-public"


class _OsvScanError(ValueError):
    """Safe configuration or input error."""


@dataclass(frozen=True, slots=True)
class _Lockfile:
    location: str
    filename: str
    ecosystem: Ecosystem
    content: bytes
    packages: frozenset[OsvPackage]


@dataclass(frozen=True, slots=True)
class OsvManifestResult:
    location: str
    ecosystem: Ecosystem
    package_count: int
    exit_code: int | None
    elapsed_seconds: float
    status: ScanStatus
    error_summary: str | None = None


@dataclass(frozen=True, slots=True)
class OsvResult:
    status: ScanStatus
    manifests: tuple[OsvManifestResult, ...] = ()
    findings: tuple[OsvFinding, ...] = ()
    error_summary: str | None = None
    cleanup_errors: tuple[str, ...] = ()
    truncated: bool = False
    duration_seconds: float = 0
    scanner: ScannerType = field(default=ScannerType.OSV, init=False)


@dataclass(frozen=True, slots=True)
class _Capture:
    exit_code: int | None
    stdout: bytes = field(default=b"", repr=False)
    stderr: bytes = field(default=b"", repr=False)
    error: str | None = None
    cleanup_errors: tuple[str, ...] = ()
    elapsed_seconds: float = 0


def _safe_entry(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    has_reparse_point = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    matches_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if has_reparse_point or not matches_type:
        raise _OsvScanError("The OSV input must be a regular local file without path redirects.")
    return info


def _read_project_manifest(root: Path, relative: str) -> bytes:
    if relative not in _PROJECT_HASHES or not root.is_absolute() or root.as_posix().startswith("//"):
        raise _OsvScanError("The OSV manifest is outside the approved project scope.")
    try:
        path = root
        _safe_entry(path, directory=True)
        for part in Path(relative).parts[:-1]:
            path /= part
            _safe_entry(path, directory=True)
        path /= Path(relative).name
        info = _safe_entry(path)
        if info.st_size > _MAX_MANIFEST_BYTES:
            raise _OsvScanError("The approved OSV manifest exceeded the file size limit.")
        with path.open("rb") as source:
            if not os.path.samestat(os.fstat(source.fileno()), info):
                raise _OsvScanError("The approved OSV manifest changed while opening it.")
            content = source.read(_MAX_MANIFEST_BYTES + 1)
    except OSError:
        raise _OsvScanError("The approved OSV manifest could not be read.") from None
    if len(content) > _MAX_MANIFEST_BYTES:
        raise _OsvScanError("The approved OSV manifest exceeded the file size limit.")
    if hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest() != _PROJECT_HASHES[relative]:
        raise _OsvScanError("The project manifest has changed since its public dependency review.")
    return content


def _python_lockfile(data: bytes, location: str) -> _Lockfile:
    packages = set()
    names = set()
    for raw_line in data.decode("utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.count("==") != 1:
            raise _OsvScanError("Python OSV inputs require a public package name and exact version on each line.")
        name, version = line.split("==")
        package = validate_package("PyPI", name, version)
        if package.name in names:
            raise _OsvScanError("Python OSV inputs cannot contain duplicate package names.")
        names.add(package.name)
        packages.add(package)
        if len(packages) > MAX_PACKAGES:
            raise _OsvScanError("The approved Python package inventory was oversized.")
    if not packages:
        raise _OsvScanError("The approved Python package inventory was empty or oversized.")
    content = "".join(f"{package.name}=={package.version}\n" for package in sorted(
        packages, key=lambda package: package.name
    ))
    return _Lockfile(location, "requirements.txt", "PyPI", content.encode(), frozenset(packages))


def _dependency_declarations(entry: dict) -> None:
    if "scripts" in entry or entry.get("link"):
        raise _OsvScanError("npm OSV inputs cannot contain executable instructions or local links.")
    for key in _DEPENDENCY_FIELDS:
        declarations = entry.get(key, {})
        if not isinstance(declarations, dict):
            raise _OsvScanError("An npm dependency declaration was invalid.")
        for name, constraint in declarations.items():
            validate_package("npm", name, "0.0.0")
            if not isinstance(constraint, str) or not re.fullmatch(
                r"[0-9^~*<>=.xX| \-]*(?:[0-9]\-(?:alpha|beta|rc)(?:\.[0-9]+)?[0-9^~*<>=.xX| \-]*)?",
                constraint,
            ) or not constraint or len(constraint) > 128:
                raise _OsvScanError("An npm dependency declaration used an unsupported reference.")


def _npm_lockfile(data: bytes, location: str) -> _Lockfile:
    document = strict_json(data)
    if not isinstance(document, dict) or document.get("lockfileVersion") != 3 or "dependencies" in document:
        raise _OsvScanError("npm OSV inputs require a package-lock version 3 inventory.")
    entries = document.get("packages")
    if not isinstance(entries, dict) or not 1 < len(entries) <= MAX_PACKAGES + 1:
        raise _OsvScanError("The approved npm package inventory was empty or oversized.")
    if not isinstance(entries.get(""), dict):
        raise _OsvScanError("The npm lockfile did not declare its root package.")

    packages = set()
    public_paths = set()
    bundled_paths = set()
    staged = {"": {}}
    for path, entry in entries.items():
        if not isinstance(entry, dict):
            raise _OsvScanError("An npm lockfile package record was unsupported.")
        _dependency_declarations(entry)
        if not path:
            if "resolved" in entry or entry.get("workspaces"):
                raise _OsvScanError("An npm root package used an unsupported dependency source.")
            continue
        if not path.startswith("node_modules/") or len(path) > 512:
            raise _OsvScanError("An npm package used an unsupported lockfile location.")
        names = path.removeprefix("node_modules/").split("/node_modules/")
        for name in names:
            validate_package("npm", name, "0.0.0")
        package = validate_package("npm", names[-1], entry.get("version"))
        if "name" in entry and entry["name"] != package.name:
            raise _OsvScanError("npm OSV inputs cannot contain package aliases.")

        resolved = entry.get("resolved")
        tarball = package.name.rsplit("/", 1)[-1]
        public_url = f"https://registry.npmjs.org/{package.name}/-/{tarball}-{package.version}.tgz"
        if resolved == public_url:
            public_paths.add(path)
            staged[path] = {"version": package.version, "resolved": public_url}
        elif "resolved" not in entry and entry.get("inBundle") is True and len(names) > 1:
            bundled_paths.add(path)
            staged[path] = {"version": package.version, "inBundle": True}
        else:
            raise _OsvScanError("An npm lockfile package did not use the public registry.")
        packages.add(package)

    for path in bundled_paths:
        parent = path.rsplit("/node_modules/", 1)[0]
        while parent in bundled_paths:
            parent = parent.rsplit("/node_modules/", 1)[0]
        if parent not in public_paths:
            raise _OsvScanError("An npm bundled dependency lacked a verified public parent package.")
    content = json.dumps({"lockfileVersion": 3, "packages": staged}, separators=(",", ":")).encode()
    return _Lockfile(location, "package-lock.json", "npm", content, frozenset(packages))


def _approved_inputs(target: OsvTarget) -> tuple[_Lockfile, _Lockfile]:
    try:
        if target is OsvTarget.DEMO:
            return _python_lockfile(_DEMO_PYTHON, "demo/requirements.txt"), _npm_lockfile(
                _DEMO_NPM, "demo/package-lock.json"
            )
        if target is OsvTarget.PROJECT:
            requirements = "requirements.txt"
            npm_lockfile = "frontend/package-lock.json"
            return (
                _python_lockfile(_read_project_manifest(_ROOT, requirements), requirements),
                _npm_lockfile(_read_project_manifest(_ROOT, npm_lockfile), npm_lockfile),
            )
    except (ValueError, RecursionError) as error:
        if isinstance(error, _OsvScanError):
            raise
        raise _OsvScanError("An approved OSV manifest was malformed or used an unsupported package pin.") from None
    raise _OsvScanError("The requested OSV target is outside the approved scope.")


def _executable(path: Path | None) -> Path:
    if (
        path is None or not path.is_absolute() or path.as_posix().startswith("//")
        or path.name.lower() not in {"osv-scanner.exe", "osv-scanner"}
    ):
        raise _OsvScanError("Configure the absolute path to the trusted OSV-Scanner executable.")
    try:
        _safe_entry(path)
        if not os.access(path, os.X_OK):
            raise _OsvScanError("The configured OSV-Scanner file is not executable.")
    except OSError:
        raise _OsvScanError("The configured OSV-Scanner executable could not be accessed.") from None
    return path


def _child_environment(run_dir: Path) -> dict[str, str]:
    if os.name != "nt":
        return {"TMPDIR": str(run_dir)}
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise _OsvScanError("Windows SystemRoot is required to start OSV-Scanner.")
    return {"SystemRoot": system_root, "TEMP": str(run_dir), "TMP": str(run_dir)}


def _read_pipe(
    pipe: BinaryIO, captured: bytearray, limit: int, errors: list[str], ready: Event,
) -> None:
    try:
        with pipe:
            while chunk := pipe.read(8192):
                if len(captured) + len(chunk) > limit:
                    errors.append("OSV-Scanner output exceeded the capture limit.")
                    ready.set()
                    return
                captured.extend(chunk)
    except OSError:
        errors.append("OSV-Scanner output could not be collected.")
        ready.set()


def _stop_process(process: subprocess.Popen) -> tuple[str, ...]:
    # With lockfile-only extraction, resolution and call analysis off, the scanner
    # runs in a single native process. Use its handle, not a name or a fresh PID lookup.
    try:
        if process.poll() is None:
            process.kill()
    except OSError:
        pass
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return ("The owned OSV-Scanner process could not be confirmed stopped.",)
    return ()


def _capture_native(
    command: list[str], *, cwd: Path, run_dir: Path, timeout: float, stdout_limit: int = MAX_REPORT_BYTES,
) -> _Capture:
    if timeout <= 0:
        return _Capture(None, error="The overall OSV execution limit expired.")
    environment = _child_environment(run_dir)
    started = monotonic()
    try:
        process = subprocess.Popen(
            command, cwd=cwd, shell=False, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError:
        return _Capture(None, error="The configured OSV-Scanner executable could not be started.")

    assert process.stdout is not None and process.stderr is not None
    stdout, stderr = bytearray(), bytearray()
    pipes = (
        (process.stdout, stdout, stdout_limit),
        (process.stderr, stderr, _STDERR_LIMIT),
    )
    ready = Event()
    errors: list[str] = []
    readers: list[Thread] = []
    cleanup_errors: list[str] = []
    primary_error = None
    exit_code = None
    try:
        for pipe, buffer, limit in pipes:
            reader = Thread(target=_read_pipe, args=(pipe, buffer, limit, errors, ready), daemon=True)
            reader.start()
            readers.append(reader)
        while not ready.is_set():
            exit_code = process.poll()
            if exit_code is not None:
                break
            remaining = started + timeout - monotonic()
            if remaining <= 0:
                primary_error = "The overall OSV execution limit expired."
                break
            ready.wait(min(0.05, remaining))
    except (OSError, RuntimeError):
        primary_error = "The OSV-Scanner process or its output could not be monitored."
    finally:
        if process.poll() is None:
            cleanup_errors.extend(_stop_process(process))
        for reader in readers:
            reader.join(timeout=2)
            if reader.is_alive():
                cleanup_errors.append("An OSV-Scanner output stream could not be confirmed closed.")
        for pipe, _, _ in pipes[len(readers):]:
            pipe.close()

    if primary_error is None and errors:
        primary_error = errors[0]
    return _Capture(
        exit_code, bytes(stdout), bytes(stderr), primary_error, tuple(cleanup_errors),
        round(monotonic() - started, 2),
    )


def _command(executable: Path, lockfile: _Lockfile, config: Path) -> list[str]:
    return [
        str(executable), "scan", "source", f"--lockfile={lockfile.filename}",
        "--format=json", "--all-packages", "--all-vulns", "--no-resolve",
        "--no-call-analysis=go", "--no-call-analysis=rust", "--verbosity=warn",
        "--x-no-default-plugins", f"--x-plugins={_EXTRACTORS[lockfile.ecosystem]}",
        f"--config={config}",
    ]


def _native_version_matches(capture: _Capture) -> bool:
    expected = f"osv-scanner version: {_VERSION}".encode()
    return capture.exit_code == 0 and not capture.stderr.strip() and expected in capture.stdout.splitlines()


def _assess_manifest(
    lockfile: _Lockfile, path: Path, capture: _Capture,
) -> tuple[OsvManifestResult, tuple[OsvFinding, ...], bool]:
    result = OsvManifestResult(
        lockfile.location, lockfile.ecosystem, 0, capture.exit_code,
        capture.elapsed_seconds, ScanStatus.FAILED,
    )
    if capture.error or capture.cleanup_errors:
        return replace(result, error_summary=capture.error or "OSV process cleanup could not be verified."), (), False
    if capture.exit_code not in {0, 1}:
        if capture.exit_code == 127:
            error = "OSV-Scanner reported a general scan error."
        elif capture.exit_code == 128:
            error = "OSV-Scanner did not find packages in the staged lockfile."
        else:
            error = "OSV-Scanner returned an unexpected exit code."
        return replace(result, error_summary=error), (), False
    try:
        findings, truncated = parse_report(
            capture.stdout, staged_path=path, location=lockfile.location,
            ecosystem=lockfile.ecosystem, expected=lockfile.packages, exit_code=capture.exit_code,
        )
    except OsvReportError as error:
        return replace(result, error_summary=str(error)), (), False

    warning = None
    if capture.stderr.strip():
        warning = "OSV-Scanner emitted diagnostics. Assessment completeness could not be established."
    elif truncated:
        warning = "The OSV finding return limit was reached."
    return (
        replace(
            result, status=ScanStatus.PARTIAL if warning else ScanStatus.COMPLETED,
            package_count=len(lockfile.packages), error_summary=warning,
        ),
        findings,
        truncated,
    )


def _scan(
    executable: Path, inputs: tuple[_Lockfile, _Lockfile], run_dir: Path, deadline: float,
) -> OsvResult:
    version = _capture_native(
        [str(executable), "--version"], cwd=run_dir, run_dir=run_dir,
        timeout=deadline - monotonic(), stdout_limit=8192,
    )
    if version.error or version.cleanup_errors or not _native_version_matches(version):
        return OsvResult(
            ScanStatus.FAILED, error_summary=version.error or "The installed OSV-Scanner version could not be verified.",
            cleanup_errors=version.cleanup_errors,
        )

    config = run_dir / "osv-scanner.toml"
    config.write_bytes(b"# Empty application-controlled OSV configuration.\n")
    results = []
    retained: list[OsvFinding] = []
    cleanup_errors: list[str] = []
    truncated = False
    for lockfile in inputs:
        source_dir = run_dir / lockfile.ecosystem
        source_dir.mkdir()
        path = source_dir / lockfile.filename
        path.write_bytes(lockfile.content)
        capture = _capture_native(
            _command(executable, lockfile, config), cwd=source_dir,
            run_dir=run_dir, timeout=deadline - monotonic(),
        )
        manifest, findings, manifest_truncated = _assess_manifest(lockfile, path, capture)
        results.append(manifest)
        available = MAX_FINDINGS - len(retained)
        retained.extend(findings[:available])
        truncated |= manifest_truncated or len(findings) > available
        cleanup_errors.extend(capture.cleanup_errors)
        if capture.cleanup_errors:
            break

    verified = any(manifest.status is not ScanStatus.FAILED for manifest in results)
    complete = not truncated and all(manifest.status is ScanStatus.COMPLETED for manifest in results)
    if complete:
        return OsvResult(ScanStatus.COMPLETED, tuple(results), tuple(retained))
    summary = next((item.error_summary for item in results if item.error_summary), None)
    return OsvResult(
        ScanStatus.PARTIAL if verified else ScanStatus.FAILED,
        tuple(results), tuple(retained), summary or "The OSV finding return limit was reached.",
        tuple(cleanup_errors), truncated,
    )


def _cleanup(directory: TemporaryDirectory[str]) -> bool:
    for delay in (0, 0.2, 0.5, 1, 2):
        if delay:
            sleep(delay)
        try:
            directory.cleanup()
            if not Path(directory.name).exists():
                return True
        except OSError:
            continue
    return False


def run_osv_scan(settings: Settings, target: OsvTarget, *, allow_online: bool = False) -> OsvResult:
    """Scan a fixed public inventory only after explicit online authorization."""
    if not settings.osv_enabled:
        return OsvResult(ScanStatus.FAILED, error_summary="Native OSV-Scanner is disabled.")
    if allow_online is not True:
        return OsvResult(ScanStatus.FAILED, error_summary="Explicit approval is required for public OSV queries.")

    started = monotonic()
    try:
        inputs = _approved_inputs(target)
        executable = _executable(settings.osv_executable_path)
        temp_parent = Path(gettempdir()).resolve()
        if temp_parent.is_relative_to(_ROOT.resolve()):
            raise _OsvScanError("The OSV temporary directory must be outside the repository.")
        directory = TemporaryDirectory(prefix="launchshield-osv-", dir=temp_parent)
    except _OsvScanError as error:
        return OsvResult(ScanStatus.FAILED, error_summary=str(error))
    except OSError:
        return OsvResult(ScanStatus.FAILED, error_summary="Private OSV run files could not be prepared.")

    try:
        result = _scan(executable, inputs, Path(directory.name), started + settings.osv_timeout_seconds)
    except _OsvScanError as error:
        result = OsvResult(ScanStatus.FAILED, error_summary=str(error))
    except OSError:
        result = OsvResult(ScanStatus.FAILED, error_summary="Private OSV run files could not be accessed.")
    finally:
        cleaned = _cleanup(directory)

    if not cleaned:
        message = "Private OSV run files could not be fully removed."
        result = replace(
            result, status=ScanStatus.PARTIAL if result.manifests and result.status is not ScanStatus.FAILED else ScanStatus.FAILED,
            error_summary=result.error_summary or message, cleanup_errors=(*result.cleanup_errors, message),
        )
    return replace(result, duration_seconds=round(monotonic() - started, 2))


def main() -> int:
    parser = argparse.ArgumentParser(description="Assess one of LaunchShield's approved public dependency inventories.")
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("--demo", dest="target", action="store_const", const=OsvTarget.DEMO)
    targets.add_argument("--project-public", dest="target", action="store_const", const=OsvTarget.PROJECT)
    parser.add_argument("--allow-online", action="store_true", help="Confirm approval for official OSV package queries.")
    arguments = parser.parse_args()
    try:
        settings = Settings()
    except ValidationError:
        result = OsvResult(ScanStatus.FAILED, error_summary="The OSV scanner settings are invalid.")
    else:
        result = run_osv_scan(settings, arguments.target, allow_online=arguments.allow_online)
    print(json.dumps(asdict(result), indent=2))
    return 0 if result.status is ScanStatus.COMPLETED else 1


if __name__ == "__main__":
    raise SystemExit(main())
