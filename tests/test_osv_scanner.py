import io
import json
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.services import osv_scanner
from backend.app.services.osv_parser import OsvPackage
from backend.app.utils.enums import ScannerType, ScanStatus

TARGET = osv_scanner.OsvTarget.DEMO
PRIMARY = "GHSA-2345-6789-cfgh"
VERSION = osv_scanner._Capture(0, b"osv-scanner version: 2.7.1\n")


@pytest.fixture
def settings(tmp_path, monkeypatch):
    executable = tmp_path / ("osv-scanner.exe" if os.name == "nt" else "osv-scanner")
    executable.touch()
    executable.chmod(0o700)
    runs = tmp_path / "runs"
    runs.mkdir()
    monkeypatch.setattr(osv_scanner, "gettempdir", lambda: str(runs))
    return Settings(_env_file=None, osv_enabled=True, osv_executable_path=executable, osv_timeout_seconds=90)


def _native_capture(code=0, stderr=b"", *, error=None):
    def capture(command, *, cwd, run_dir, timeout, stdout_limit=osv_scanner.MAX_REPORT_BYTES):
        if command[-1] == "--version":
            return VERSION
        if error or code not in {0, 1}:
            return osv_scanner._Capture(code, stderr=stderr, error=error, elapsed_seconds=0.1)
        if cwd.name == "PyPI":
            filename, ecosystem, name, version = "requirements.txt", "PyPI", "requests", "2.19.1"
        else:
            filename, ecosystem, name, version = "package-lock.json", "npm", "lodash", "4.17.20"
        row = {"package": {"name": name, "version": version, "ecosystem": ecosystem}}
        if code == 1:
            row.update({
                "vulnerabilities": [{"id": PRIMARY}],
                "groups": [{"ids": [PRIMARY], "aliases": None, "max_severity": ""}],
            })
        report = {"results": [{"source": {"path": filename, "type": "lockfile"}, "packages": [row]}]}
        return osv_scanner._Capture(code, json.dumps(report).encode(), stderr, elapsed_seconds=0.1)
    return capture


def test_disabled_and_unapproved_scans_do_not_start_a_process(settings, monkeypatch):
    monkeypatch.delenv("OSV_ENABLED", raising=False)
    disabled = Settings(_env_file=None)
    capture = Mock()
    monkeypatch.setattr(osv_scanner, "_capture_native", capture)
    assert disabled.osv_enabled is False
    assert osv_scanner.run_osv_scan(disabled, TARGET, allow_online=True).status is ScanStatus.FAILED
    result = osv_scanner.run_osv_scan(settings, TARGET)
    assert result.status is ScanStatus.FAILED and "Explicit approval" in result.error_summary
    capture.assert_not_called()


@pytest.mark.parametrize("value", [0, 4, 181])
def test_bounds_timeout_settings(value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, osv_timeout_seconds=value)


@pytest.mark.parametrize("path", [None, Path("osv-scanner.exe"), Path("another.exe")])
def test_invalid_executable_path_fails_without_running(settings, monkeypatch, path):
    capture = Mock()
    monkeypatch.setattr(osv_scanner, "_capture_native", capture)
    result = osv_scanner.run_osv_scan(
        settings.model_copy(update={"osv_executable_path": path}), TARGET, allow_online=True
    )
    assert result.status is ScanStatus.FAILED
    capture.assert_not_called()


def test_missing_executable_and_unsupported_installed_version(settings, monkeypatch, tmp_path):
    capture = Mock(return_value=osv_scanner._Capture(0, b"osv-scanner version: 2.8.0\n"))
    monkeypatch.setattr(osv_scanner, "_capture_native", capture)
    missing = settings.model_copy(update={"osv_executable_path": tmp_path / "missing" / "osv-scanner.exe"})
    assert osv_scanner.run_osv_scan(missing, TARGET, allow_online=True).status is ScanStatus.FAILED
    capture.assert_not_called()
    result = osv_scanner.run_osv_scan(settings, TARGET, allow_online=True)
    assert result.status is ScanStatus.FAILED and "version" in result.error_summary
    assert capture.call_args.args[0][-1] == "--version"
    assert capture.call_count == 1


@pytest.mark.parametrize("target", ["demo", "../requirements.txt", "https://example.test/package-lock.json"])
def test_caller_strings_cannot_select_scan_inputs(settings, monkeypatch, target):
    capture = Mock()
    monkeypatch.setattr(osv_scanner, "_capture_native", capture)
    assert osv_scanner.run_osv_scan(settings, target, allow_online=True).status is ScanStatus.FAILED
    capture.assert_not_called()


def test_reviewed_project_inventories_validate_without_network():
    python, npm = osv_scanner._approved_inputs(osv_scanner.OsvTarget.PROJECT)
    assert python.location == "requirements.txt" and npm.location == "frontend/package-lock.json"
    assert OsvPackage("PyPI", "fastapi", "0.165.2") in python.packages
    assert OsvPackage("npm", "react", "19.3.1") in npm.packages
    assert OsvPackage("npm", "tslib", "2.8.1") in npm.packages
    assert b"funding" not in npm.content and b"integrity" not in npm.content


@pytest.mark.parametrize("relative", ["../requirements.txt", "package-lock.json", "frontend/../requirements.txt"])
def test_path_traversal_and_other_manifests_are_rejected(tmp_path, relative):
    with pytest.raises(ValueError, match="approved project scope"):
        osv_scanner._read_project_manifest(tmp_path, relative)


@pytest.mark.parametrize(("mode", "flags", "directory"), [
    (stat.S_IFLNK, 0, False),
    (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT, True),
    (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT, False),
])
def test_symlinks_and_junction_metadata_are_rejected(monkeypatch, tmp_path, mode, flags, directory):
    monkeypatch.setattr(Path, "lstat", lambda _path: SimpleNamespace(st_mode=mode, st_file_attributes=flags))
    with pytest.raises(ValueError, match="without path redirects"):
        osv_scanner._safe_entry(tmp_path / "redirect", directory=directory)


def test_project_manifest_requires_approved_contents_and_size(tmp_path, monkeypatch):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"private-package==1.2.3\n")
    with pytest.raises(ValueError, match="changed since its public dependency review"):
        osv_scanner._read_project_manifest(tmp_path, "requirements.txt")
    monkeypatch.setattr(osv_scanner, "_MAX_MANIFEST_BYTES", 5)
    with pytest.raises(ValueError, match="size limit"):
        osv_scanner._read_project_manifest(tmp_path, "requirements.txt")


@pytest.mark.parametrize("manifest", [
    b"-r https://outside.example.test/requirements.txt",
    b"--extra-index-url https://user:synthetic-token@example.test/",
    b"package @ file:/local/path",
    b"package[extra]==1.2.3",
    b"package==1.2.3; python_version < '3.13'",
    b"package>=1.2.3",
    b"package==1.2.3\nPackage==1.2.4",
])
def test_python_manifest_rejects_unsupported_directives_and_references(manifest):
    with pytest.raises(ValueError):
        osv_scanner._python_lockfile(manifest, "requirements.txt")


@pytest.mark.parametrize("changes", [
    {"resolved": "https://private.example.test/lodash/-/lodash-4.17.20.tgz"},
    {"resolved": "https://user:synthetic-token@registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
    {"resolved": "file:../package.tgz"},
    {"resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz?token=secret"},
    {"link": True},
    {"scripts": {"install": "synthetic-command"}},
    {"dependencies": {"untrusted": "git+https://outside.example.test/other"}},
    {"dependencies": {"untrusted": "workspace:*"}},
    {"name": "a-different-package"},
])
def test_npm_manifest_rejects_unsupported_references(changes):
    demo = json.loads(osv_scanner._DEMO_NPM)
    demo["packages"]["node_modules/lodash"].update(changes)
    with pytest.raises(ValueError):
        osv_scanner._npm_lockfile(json.dumps(demo).encode(), "package-lock.json")


@pytest.mark.parametrize(("code", "state"), [
    (0, ScanStatus.COMPLETED), (1, ScanStatus.COMPLETED),
    (127, ScanStatus.FAILED), (128, ScanStatus.FAILED), (93, ScanStatus.FAILED),
])
def test_native_exit_codes_with_controlled_commands_and_cleanup(settings, monkeypatch, code, state):
    calls = []
    native = _native_capture(code)

    def inspect(command, **kwargs):
        calls.append((command, kwargs))
        if command[-1] != "--version":
            cwd, run_dir = kwargs["cwd"], kwargs["run_dir"]
            expected_file = "requirements.txt" if cwd.name == "PyPI" else "package-lock.json"
            extractor = "python/requirements" if cwd.name == "PyPI" else "javascript/packagelockjson"
            assert command[1:4] == ["scan", "source", "--lockfile=" + expected_file]
            assert set(command[4:]) == {
                "--format=json", "--all-packages", "--all-vulns", "--no-resolve",
                "--no-call-analysis=go", "--no-call-analysis=rust", "--verbosity=warn",
                "--x-no-default-plugins", "--x-plugins=" + extractor,
                f"--config={run_dir / 'osv-scanner.toml'}",
            }
            assert list(cwd.iterdir()) == [cwd / expected_file]
            assert (run_dir / "osv-scanner.toml").read_text().startswith("# Empty")
        return native(command, **kwargs)

    monkeypatch.setattr(osv_scanner, "_capture_native", inspect)
    result = osv_scanner.run_osv_scan(settings, TARGET, allow_online=True)
    assert result.status is state and result.scanner is ScannerType.OSV
    assert [item.exit_code for item in result.manifests] == [code, code]
    assert len(result.findings) == (2 if code == 1 else 0)
    assert len(calls) == 3
    assert all(not kwargs["run_dir"].exists() for _, kwargs in calls)


def test_untrusted_native_diagnostics_mark_valid_results_partial(settings, monkeypatch):
    secret = b"synthetic-token-in-native-stderr"
    monkeypatch.setattr(osv_scanner, "_capture_native", _native_capture(stderr=secret))
    result = osv_scanner.run_osv_scan(settings, TARGET, allow_online=True)
    assert result.status is ScanStatus.PARTIAL and all(item.package_count == 1 for item in result.manifests)
    assert secret.decode() not in repr(result)


def test_subprocess_environment_limits_and_no_parent_mutation(monkeypatch, tmp_path):
    names = ("OPENAI_API_KEY", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "HTTPS_PROXY", "PATH", "TEMP")
    for name in names:
        monkeypatch.setenv(name, "synthetic-parent-secret")
    process = Mock(stdout=io.BytesIO(b"0123456789"), stderr=io.BytesIO(b""))
    process.poll.return_value = 0
    popen = Mock(return_value=process)
    monkeypatch.setattr(osv_scanner.subprocess, "Popen", popen)
    result = osv_scanner._capture_native(
        [str(tmp_path / "osv-scanner.exe")], cwd=tmp_path, run_dir=tmp_path, timeout=3, stdout_limit=5
    )
    if os.name == "nt":
        expected = {"SystemRoot": os.environ["SystemRoot"], "TEMP": str(tmp_path), "TMP": str(tmp_path)}
    else:
        expected = {"TMPDIR": str(tmp_path)}
    assert popen.call_args.kwargs["env"] == expected
    assert popen.call_args.kwargs["shell"] is False
    assert "capture limit" in result.error and len(result.stdout) <= 5
    process.kill.assert_not_called()
    assert all(os.environ[name] == "synthetic-parent-secret" for name in names)


def test_timeout_stops_only_the_owned_process_and_keeps_cleanup_separate(monkeypatch, tmp_path):
    process = Mock(stdout=io.BytesIO(b""), stderr=io.BytesIO(b""))
    process.poll.return_value = None
    process.wait.side_effect = subprocess.TimeoutExpired("synthetic-secret", 5)
    monkeypatch.setattr(osv_scanner.subprocess, "Popen", Mock(return_value=process))
    result = osv_scanner._capture_native(
        [str(tmp_path / "osv-scanner.exe")], cwd=tmp_path, run_dir=tmp_path, timeout=0.001
    )
    process.kill.assert_called_once_with()
    assert "execution limit" in result.error
    assert result.cleanup_errors and "could not be confirmed stopped" in result.cleanup_errors[0]
    assert "synthetic-secret" not in repr(result)


def test_native_failure_is_preserved_across_file_cleanup_failure(settings, monkeypatch):
    cleanup = osv_scanner._cleanup

    def simulate_cleanup_failure(directory):
        assert cleanup(directory)
        return False

    monkeypatch.setattr(osv_scanner, "_capture_native", _native_capture(None, error="The overall OSV execution limit expired."))
    monkeypatch.setattr(osv_scanner, "_cleanup", simulate_cleanup_failure)
    result = osv_scanner.run_osv_scan(settings, TARGET, allow_online=True)
    assert result.status is ScanStatus.FAILED
    assert "execution limit" in result.error_summary and "fully removed" in result.cleanup_errors[0]
