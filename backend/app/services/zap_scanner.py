"""Run only the project-owned native ZAP passive demonstration."""

import argparse
import json
import os
import re
import secrets
import signal
import subprocess
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
from time import monotonic, sleep
from typing import Literal
from zipfile import BadZipFile, ZipFile

from pydantic import ValidationError

from scripts.zap_demo_site import LOOPBACK, DemoSite, open_demo_site

from ..config import Settings
from ..utils.enums import ScannerType, ScanStatus
from .zap_parser import ZAP_VERSION, ZapFinding, ZapReportError, parse_report

_ROOT = Path(__file__).resolve().parents[3]
_REQUIRED_ADDONS = (
    "automation-beta-0.62.0.zap",
    "network-beta-0.33.0.zap",
    "oast-beta-0.26.0.zap",
    "pscan-alpha-0.6.0.zap",
    "pscanrules-release-79.zap",
    "reports-release-0.46.0.zap",
)
_REPORT_FILENAME = "zap-report.json"
_AUTORUN_STARTUP_TIMEOUT = 55
_ASSESSMENT_TIMEOUT = 55
_CONTROL_OPTIONS = (
    "-host", LOOPBACK, "-port", "0",
    "-config", "network.localServers.mainProxy.api=false",
    "-config", "api.enabled=false",
    "-config", f"callback.localaddr={LOOPBACK}",
    "-config", f"oast.callback.localaddr={LOOPBACK}",
)
_Job = Literal["-autocheck", "-autorun"]
_Outcome = Literal[ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED]


class _ZapRunError(ValueError):
    """A safe execution or configuration error."""

    cleanup_errors: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ZapResult:
    status: _Outcome
    findings: tuple[ZapFinding, ...] = ()
    error_summary: str | None = None
    cleanup_errors: tuple[str, ...] = ()
    truncated: bool = False
    requests_completed: int = 0
    plan_validated: bool = False
    exit_code: int | None = None
    scanner: ScannerType = field(default=ScannerType.ZAP, init=False)


def _executable_path(path: Path | None, allowed_names: frozenset[str]) -> Path:
    if path is None or not path.is_absolute():
        raise _ZapRunError("Configure absolute paths for Java and the verified ZAP JAR.")
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or resolved.name.lower() not in allowed_names:
        raise _ZapRunError("The configured Java executable or ZAP JAR is unsupported.")
    return resolved


def _installation(settings: Settings) -> tuple[Path, Path]:
    try:
        java = _executable_path(settings.zap_java_path, frozenset({"java", "java.exe"}))
        jar = _executable_path(settings.zap_jar_path, frozenset({f"zap-{ZAP_VERSION}.jar"}))
        if not os.access(java, os.X_OK):
            raise _ZapRunError("The configured Java executable is not executable.")
        with ZipFile(jar) as archive, archive.open("META-INF/MANIFEST.MF") as manifest:
            expected = f"Implementation-Version: {ZAP_VERSION}".encode()
            if expected not in manifest.read(8192).splitlines():
                raise _ZapRunError("The ZAP JAR version has not been verified for this demonstration.")

        plugin_dir = jar.parent / "plugin"
        for addon in _REQUIRED_ADDONS:
            prefix = addon.split("-", 1)[0] + "-"
            bundled = {item.name for item in plugin_dir.glob(prefix + "*.zap") if item.is_file()}
            if bundled != {addon}:
                raise _ZapRunError("The bundled ZAP add-ons do not match the verified installation.")
    except (OSError, RuntimeError, BadZipFile, KeyError):
        raise _ZapRunError("The configured Java executable or ZAP installation could not be verified.") from None
    return java, jar


def _write_plan(site: DemoSite, plan: Path) -> None:
    urls = site.urls
    for url in urls:
        site.authorize(url)
    document = {
        "env": {
            "contexts": [{
                "name": "owned-loopback-demo",
                "urls": [site.origin],
                "includePaths": [f"^{re.escape(url)}$" for url in urls],
            }],
            "parameters": {"failOnError": True, "failOnWarning": False},
        },
        "jobs": [
            {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True}},
            {"type": "requestor", "requests": [
                {"method": "GET", "url": url, "responseCode": 200} for url in urls
            ]},
            # An internal timer can advance to the report with passive work still queued.
            # The runner enforces the hard deadline and terminates the plan on timeout.
            {"type": "passiveScan-wait", "parameters": {"maxDuration": 0}},
            {"type": "report", "parameters": {
                "template": "traditional-json",
                "reportDir": str(plan.parent),
                "reportFile": _REPORT_FILENAME,
                "displayReport": False,
            }, "sites": [site.origin]},
        ],
    }
    # The installed Automation Framework accepts JSON as a YAML subset.
    plan.write_text(json.dumps(document), encoding="utf-8")


def _command(
    java: Path, jar: Path, home: Path, plan: Path, heap_mb: int, job: _Job
) -> list[str]:
    return [
        str(java), f"-Xmx{heap_mb}m", f"-Djava.io.tmpdir={plan.parent}", "-jar", str(jar),
        "-cmd", "-dir", str(home), "-silent", *_CONTROL_OPTIONS,
        "-configfile", str(plan.parent / "api.properties"), job, str(plan),
    ]


def _stop_owned_process(process: subprocess.Popen) -> tuple[str, ...]:
    if process.poll() is not None:
        if os.name == "nt":
            return ("Java exited before Windows could verify process-tree cleanup.",)
        return ()
    errors = []
    if os.name == "nt":
        try:
            system_root = os.environ["SystemRoot"]
            taskkill = Path(system_root) / "System32" / "taskkill.exe"
            stopped = subprocess.run(
                [str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                shell=False, env={"SystemRoot": system_root}, timeout=5, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if stopped.returncode != 0:
                timing = " after Java exited" if process.poll() is not None else ""
                errors.append(
                    f"Taskkill returned exit code {stopped.returncode}{timing}. "
                    "Windows process-tree cleanup could not be verified."
                )
        except subprocess.TimeoutExpired:
            errors.append("Taskkill exceeded its cleanup limit. Windows process-tree cleanup could not be verified.")
        except (KeyError, OSError):
            errors.append("Taskkill could not start. Windows process-tree cleanup could not be verified.")
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            errors.append("The Java process group could not be stopped.")
    try:
        if process.poll() is None:
            process.kill()
    except OSError:
        # Java can exit between the poll and the kill. Confirm its exit below.
        pass
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        errors.append("The temporary Java process could not be confirmed stopped.")
    return tuple(errors)


def _wait_for_java(
    process: subprocess.Popen,
    *,
    launched_at: float,
    deadline: float,
    first_request_at: Callable[[], float | None] | None,
) -> int:
    timeout_message = "The ZAP demonstration exceeded its overall execution limit."
    if first_request_at is not None:
        startup_deadline = min(deadline, launched_at + _AUTORUN_STARTUP_TIMEOUT)
        startup_message = "Native ZAP did not reach the first demonstration request within its startup limit."
        if startup_deadline == deadline:
            startup_message = "The overall ZAP execution limit expired before the first demonstration request."
        while (started_at := first_request_at()) is None:
            remaining = startup_deadline - monotonic()
            if remaining <= 0:
                raise _ZapRunError(startup_message)
            try:
                code = process.wait(timeout=min(remaining, 0.25))
            except subprocess.TimeoutExpired:
                continue
            started_at = first_request_at()
            if started_at is not None and started_at >= startup_deadline:
                raise _ZapRunError(startup_message)
            return code
        if started_at >= startup_deadline:
            raise _ZapRunError(startup_message)
        assessment_deadline = started_at + _ASSESSMENT_TIMEOUT
        if assessment_deadline < deadline:
            deadline = assessment_deadline
            timeout_message = "The ZAP assessment exceeded its 55-second execution limit."

    remaining = deadline - monotonic()
    if remaining <= 0:
        raise _ZapRunError(timeout_message)
    try:
        return process.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        raise _ZapRunError(timeout_message) from None


def _run_java(
    command: list[str], *, cwd: Path, run_dir: Path, timeout: float,
    first_request_at: Callable[[], float | None] | None = None,
) -> int:
    if timeout <= 0:
        raise _ZapRunError("The ZAP demonstration exceeded its execution limit.")
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot")
        if not system_root:
            raise _ZapRunError("The Windows SystemRoot variable is required to start native ZAP.")
        environment = {"SystemRoot": system_root, "TEMP": str(run_dir), "TMP": str(run_dir)}
    else:
        environment = {"TMPDIR": str(run_dir)}
    launched_at = monotonic()
    process = subprocess.Popen(
        command, cwd=cwd, shell=False, env=environment,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=os.name != "nt",
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        return _wait_for_java(
            process, launched_at=launched_at, deadline=launched_at + timeout, first_request_at=first_request_at
        )
    except _ZapRunError as error:
        error.cleanup_errors = _stop_owned_process(process)
        raise
    except OSError:
        error = _ZapRunError("Native ZAP's process state could not be verified.")
        error.cleanup_errors = _stop_owned_process(process)
        raise error from None
    except BaseException as error:
        for cleanup_error in _stop_owned_process(process):
            error.add_note(cleanup_error)
        raise


def _execute_plan(
    site: DemoSite, root: Path, java: Path, jar: Path, settings: Settings, *, validate_only: bool
) -> ZapResult:
    plan = root / "plan.yaml"
    home = root / "home"
    home.mkdir(mode=0o700)
    _write_plan(site, plan)
    (root / "api.properties").write_text(
        f"api.disablekey=false\napi.key={secrets.token_hex(32)}\n", encoding="ascii"
    )
    report_path = root / _REPORT_FILENAME
    deadline = monotonic() + settings.zap_timeout_seconds
    result = ZapResult(ScanStatus.FAILED)
    try:
        check = _command(java, jar, home, plan, settings.zap_max_heap_mb, "-autocheck")
        code = _run_java(check, cwd=jar.parent, run_dir=root, timeout=deadline - monotonic())
        if code != 0 or site.first_request_at() is not None or site.request_state() != (0, False) or report_path.exists():
            return replace(result, exit_code=code, error_summary="ZAP plan validation did not pass.")
        result = replace(result, plan_validated=True)
        if validate_only:
            return replace(result, status=ScanStatus.COMPLETED, exit_code=code)

        run = _command(java, jar, home, plan, settings.zap_max_heap_mb, "-autorun")
        code = _run_java(
            run, cwd=jar.parent, run_dir=root, timeout=deadline - monotonic(), first_request_at=site.first_request_at
        )
        completed, unexpected = site.request_state()
        result = replace(result, exit_code=code, requests_completed=completed)
        if unexpected:
            return replace(result, error_summary="The demo site received traffic outside the expected requests.")
        if code not in (0, 2):
            return replace(result, error_summary="Native ZAP did not complete the passive plan.")
        if completed != len(site.urls):
            return replace(result, error_summary="The expected demonstration requests could not be verified.")

        findings, truncated = parse_report(report_path, origin=site.origin, allowed_urls=frozenset(site.urls))
        warning = "Native ZAP reported warnings." if code == 2 else None
        if truncated:
            warning = "The normalized findings exceeded the return limit."
        return replace(
            result, findings=findings, truncated=truncated,
            status=ScanStatus.PARTIAL if warning else ScanStatus.COMPLETED,
            error_summary=warning,
        )
    except _ZapRunError as error:
        completed, _ = site.request_state()
        return replace(result, error_summary=str(error), cleanup_errors=error.cleanup_errors, requests_completed=completed)
    except ZapReportError as error:
        return replace(result, error_summary=str(error))
    except OSError:
        return replace(result, error_summary="Native ZAP could not be started or its run files could not be accessed.")


def _cleanup_run_directory(directory: TemporaryDirectory[str]) -> bool:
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


def _with_cleanup_error(result: ZapResult, message: str) -> ZapResult:
    status = ScanStatus.PARTIAL if result.findings and result.status is not ScanStatus.FAILED else ScanStatus.FAILED
    return replace(
        result, status=status, error_summary=result.error_summary or message,
        cleanup_errors=(*result.cleanup_errors, message),
    )


def run_demo_scan(settings: Settings, *, validate_only: bool = False) -> ZapResult:
    """Start the fixed local fixture. No caller-supplied target or plan is accepted."""
    if not settings.zap_enabled:
        return ZapResult(ScanStatus.FAILED, error_summary="The native ZAP demonstration is disabled.")
    try:
        java, jar = _installation(settings)
        temp_parent = Path(gettempdir()).resolve()
        if temp_parent.is_relative_to(_ROOT):
            raise _ZapRunError("The system temporary directory must be outside the repository.")
        directory = TemporaryDirectory(prefix="launchshield-zap-", dir=temp_parent)
    except _ZapRunError as error:
        return ZapResult(ScanStatus.FAILED, error_summary=str(error))
    except OSError:
        return ZapResult(ScanStatus.FAILED, error_summary="Private ZAP run files could not be prepared.")

    result = None
    try:
        with open_demo_site() as site:
            result = _execute_plan(site, Path(directory.name), java, jar, settings, validate_only=validate_only)
    except (OSError, RuntimeError):
        if result is None:
            result = ZapResult(ScanStatus.FAILED, error_summary="The demonstration site or run files could not be managed.")
        else:
            result = _with_cleanup_error(result, "The demonstration listener could not be confirmed stopped.")
    finally:
        cleaned_up = _cleanup_run_directory(directory)

    if not cleaned_up:
        return _with_cleanup_error(result, "Temporary ZAP resources could not be fully removed.")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify ZAP against LaunchShield's owned loopback fixture.")
    operations = parser.add_mutually_exclusive_group(required=True)
    operations.add_argument("--check-plan", action="store_true", help="Validate the fixed plan without sending requests.")
    operations.add_argument("--demo", action="store_true", help="Run the fixed passive loopback demonstration.")
    arguments = parser.parse_args()
    try:
        settings = Settings()
    except ValidationError:
        result = ZapResult(ScanStatus.FAILED, error_summary="The project scanner settings are invalid.")
    else:
        result = run_demo_scan(settings, validate_only=arguments.check_plan)
    print(json.dumps(asdict(result), indent=2))
    return 0 if result.status is ScanStatus.COMPLETED else 1


if __name__ == "__main__":
    raise SystemExit(main())
