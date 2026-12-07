import http.client
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.services import zap_scanner
from backend.app.utils.enums import ScannerType, ScanStatus
from scripts.zap_demo_site import open_demo_site


@pytest.fixture
def configured(tmp_path, monkeypatch):
    java = tmp_path / ("java.exe" if os.name == "nt" else "java")
    java.touch()
    java.chmod(0o700)
    installation = tmp_path / "installation"
    plugins = installation / "plugin"
    plugins.mkdir(parents=True)
    jar = installation / "zap-2.17.1.jar"
    with ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Implementation-Version: 2.17.1\n")
    for addon in zap_scanner._REQUIRED_ADDONS:
        (plugins / addon).touch()
    temp_parent = tmp_path / "runs"
    temp_parent.mkdir()
    monkeypatch.setattr(zap_scanner, "gettempdir", lambda: str(temp_parent))
    return Settings(
        _env_file=None, zap_enabled=True, zap_java_path=java, zap_jar_path=jar,
        zap_max_heap_mb=512, zap_timeout_seconds=120,
    )


def _get(url, method="GET", target=None):
    address = urlsplit(url)
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=2)
    try:
        connection.request(method, target or address.path)
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def _fake_java(exit_code=0, *, send=True, write="valid", requests=None):
    def run(command, *, cwd, run_dir, timeout, first_request_at=None):
        if requests is not None:
            requests.append((command, cwd, timeout, first_request_at))
        plan_path = Path(command[-1])
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        root = plan_path.parent
        assert run_dir == root
        origin = plan["env"]["contexts"][0]["urls"][0]
        urls = [request["url"] for request in plan["jobs"][1]["requests"]]
        report_path = root / zap_scanner._REPORT_FILENAME
        if "-autocheck" in command:
            if write == "preflight":
                report_path.write_text("{}", encoding="utf-8")
            return 0
        if send:
            for url in urls:
                assert _get(url) == (200, None)
        if write == "valid":
            report_path.write_text(
                json.dumps({"@version": "2.17.1", "site": [{"@name": origin, "alerts": []}]}),
                encoding="utf-8",
            )
        elif write == "oversized":
            report_path.write_bytes(b"x" * (1048576 + 1))
        return exit_code
    return run


def test_default_configuration_is_disabled(monkeypatch):
    monkeypatch.delenv("ZAP_ENABLED", raising=False)
    settings = Settings(_env_file=None)
    process = Mock()
    monkeypatch.setattr(zap_scanner, "_run_java", process)

    result = zap_scanner.run_demo_scan(settings)

    assert settings.zap_enabled is False and result.status is ScanStatus.FAILED
    assert result.scanner is ScannerType.ZAP
    process.assert_not_called()


@pytest.mark.parametrize(("field", "value"), [
    ("zap_timeout_seconds", 0), ("zap_timeout_seconds", 181),
    ("zap_max_heap_mb", 128), ("zap_max_heap_mb", 2048),
])
def test_resource_settings_are_bounded(field, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})


@pytest.mark.parametrize("field", ["zap_java_path", "zap_jar_path"])
def test_missing_installation_is_rejected(configured, field):
    path = getattr(configured, field)
    path.unlink()
    result = zap_scanner.run_demo_scan(configured)
    assert result.status is ScanStatus.FAILED
    assert str(path) not in result.error_summary


def test_runtime_requires_verified_addons(configured):
    (configured.zap_jar_path.parent / "plugin" / "automation-beta-0.99.0.zap").touch()
    result = zap_scanner.run_demo_scan(configured)
    assert result.status is ScanStatus.FAILED
    assert "add-ons" in result.error_summary


def test_only_exact_harness_urls_are_authorized():
    with open_demo_site() as site:
        for url in site.urls:
            site.authorize(url)
        for url in (
            "http://public.example.test/", "http://192.168.1.5/", "http://127.0.0.1:8/",
            "http://localhost:8/", "http://127.0.0.2:8/", site.origin + "/other",
            site.origin + "/?token=test", site.origin + "/#fragment",
            site.origin.replace("http://", "http://user@") + "/",
            site.origin.replace("http://", "https://") + "/",
        ):
            with pytest.raises(ValueError):
                site.authorize(url)

        with open_demo_site() as new_site:
            assert new_site.origin != site.origin
            with pytest.raises(ValueError):
                new_site.authorize(site.urls[0])


def test_demo_site_rejects_redirect_paths_methods_and_duplicate_requests():
    with open_demo_site() as site:
        assert _get(site.urls[0]) == (200, None)
        assert _get(site.urls[0]) == (404, None)
        assert _get(site.urls[1], method="POST") == (501, None)
        assert _get(site.origin + "/redirect?target=outside") == (404, None)
        assert _get(site.urls[1]) == (200, None)
        assert site.request_state() == (2, True)


def test_plan_uses_only_fixed_passive_jobs_and_owned_requests(tmp_path):
    with open_demo_site() as site:
        path = tmp_path / "plan.yaml"
        zap_scanner._write_plan(site, path)
        plan = json.loads(path.read_text(encoding="utf-8"))
        jobs = plan["jobs"]
        assert [job["type"] for job in jobs] == [
            "passiveScan-config", "requestor", "passiveScan-wait", "report",
        ]
        assert jobs[1]["requests"] == [
            {"url": url, "method": "GET", "responseCode": 200} for url in site.urls
        ]
        assert jobs[2]["parameters"]["maxDuration"] == 0
        assert jobs[3]["parameters"]["template"] == "traditional-json"


def test_does_not_accept_a_caller_supplied_target(configured):
    with pytest.raises(TypeError):
        zap_scanner.run_demo_scan(configured, target_url="http://127.0.0.1:8000/")


def test_native_command_and_run_directory_are_scoped(configured, monkeypatch):
    calls = []
    monkeypatch.setattr(zap_scanner, "_run_java", _fake_java(requests=calls))
    marker = Path(zap_scanner.gettempdir()) / "unrelated.txt"
    marker.write_text("keep", encoding="utf-8")

    result = zap_scanner.run_demo_scan(configured)

    assert result.status is ScanStatus.COMPLETED
    assert result.plan_validated and result.requests_completed == 2 and result.exit_code == 0
    assert not result.findings
    assert len(calls) == 2
    for (command, cwd, timeout, first_request_at), operation in zip(calls, ("-autocheck", "-autorun"), strict=True):
        assert Path(command[0]) == configured.zap_java_path.resolve()
        assert "-Xmx512m" in command and "-cmd" in command and "-silent" in command
        assert command[command.index("-host") + 1] == "127.0.0.1"
        assert "api.enabled=false" in command and "-daemon" not in command
        assert "network.localServers.mainProxy.api=false" in command
        assert "callback.localaddr=127.0.0.1" in command and "oast.callback.localaddr=127.0.0.1" in command
        assert command[-2] == operation and cwd == configured.zap_jar_path.parent
        assert 0 < timeout <= configured.zap_timeout_seconds
        assert (first_request_at is not None) == (operation == "-autorun")
        root = Path(command[-1]).parent
        assert Path(command[command.index("-dir") + 1]) == root / "home"
        assert not root.exists()
    assert marker.read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize(("native_code", "send", "report", "status"), [
    (0, True, "valid", ScanStatus.COMPLETED),
    (1, True, "valid", ScanStatus.FAILED),
    (2, True, "valid", ScanStatus.PARTIAL),
    (90, True, "valid", ScanStatus.FAILED),
    (0, False, "valid", ScanStatus.FAILED),
    (0, True, "missing", ScanStatus.FAILED),
    (0, True, "oversized", ScanStatus.FAILED),
])
def test_exit_codes_require_request_evidence_and_a_valid_report(configured, monkeypatch, native_code, send, report, status):
    monkeypatch.setattr(zap_scanner, "_run_java", _fake_java(native_code, send=send, write=report))
    result = zap_scanner.run_demo_scan(configured)
    assert result.status is status
    assert result.exit_code == native_code


def test_plan_preflight_report_cannot_be_reused(configured, monkeypatch):
    monkeypatch.setattr(zap_scanner, "_run_java", _fake_java(write="preflight"))
    result = zap_scanner.run_demo_scan(configured)
    assert result.status is ScanStatus.FAILED
    assert not result.plan_validated


def test_plan_check_does_not_send_requests(configured, monkeypatch):
    calls = []
    monkeypatch.setattr(zap_scanner, "_run_java", _fake_java(requests=calls))
    result = zap_scanner.run_demo_scan(configured, validate_only=True)
    assert result.status is ScanStatus.COMPLETED and result.plan_validated
    assert result.requests_completed == 0 and len(calls) == 1
    assert calls[0][0][-2] == "-autocheck"


def test_spawn_has_no_shell_or_raw_output(monkeypatch, tmp_path):
    process = Mock()
    process.wait.return_value = 0
    popen = Mock(return_value=process)
    monkeypatch.setattr(zap_scanner.subprocess, "Popen", popen)

    assert zap_scanner._run_java(["java"], cwd=tmp_path, run_dir=tmp_path, timeout=3) == 0
    options = popen.call_args.kwargs
    assert options["shell"] is False and options["cwd"] == tmp_path
    assert options["stdout"] == options["stderr"] == subprocess.DEVNULL


def test_java_child_environment_allowlists_only_runtime_variables(monkeypatch, tmp_path):
    inherited_names = (
        "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN", "DATABASE_URL", "LAUNCHSHIELD_TEST_SECRET", "ZAP_ENABLED", "PATH",
        "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy",
        "TEMP", "TMP", "TMPDIR",
    )
    for name in inherited_names:
        monkeypatch.setenv(name, "synthetic-parent-value")
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("SystemRoot", system_root)
    process = Mock()
    process.wait.return_value = 0
    popen = Mock(return_value=process)
    monkeypatch.setattr(zap_scanner.subprocess, "Popen", popen)

    run_dir = tmp_path / "private run"
    assert zap_scanner._run_java(["java"], cwd=tmp_path, run_dir=run_dir, timeout=3) == 0

    if os.name == "nt":
        expected = {"SystemRoot": system_root, "TEMP": str(run_dir), "TMP": str(run_dir)}
    else:
        expected = {"TMPDIR": str(run_dir)}
    assert popen.call_args.kwargs["env"] == expected
    assert all(os.environ[name] == "synthetic-parent-value" for name in inherited_names)


def test_timeout_preserves_the_primary_reason_and_only_stops_the_spawned_process(monkeypatch, tmp_path):
    process = Mock()
    process.pid = 4123
    process.wait.side_effect = [subprocess.TimeoutExpired("synthetic secret", 1), -1]
    process.poll.return_value = None
    stop = Mock(return_value=("Windows process-tree cleanup could not be verified.",))
    monkeypatch.setattr(zap_scanner.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(zap_scanner, "_stop_owned_process", stop)
    with pytest.raises(ValueError, match="overall execution limit") as error:
        zap_scanner._run_java(["java"], cwd=tmp_path, run_dir=tmp_path, timeout=1)
    stop.assert_called_once_with(process)
    assert error.value.cleanup_errors == stop.return_value
    assert "synthetic secret" not in str(error.value)


@pytest.mark.parametrize(("request_at", "exit_at", "deadline", "error", "expected_time"), [
    (32, 73, 120, None, 73),
    (32, 100, 120, "55-second execution limit", 87),
    (50, 100, 80, "overall execution limit", 80),
    (None, 100, 120, "startup limit", 55),
])
def test_startup_and_assessment_use_separate_budgets(
    monkeypatch, request_at, exit_at, deadline, error, expected_time
):
    now = 0.0
    monkeypatch.setattr(zap_scanner, "monotonic", lambda: now)

    def wait(*, timeout):
        nonlocal now
        if exit_at <= now + timeout:
            now = exit_at
            return 0
        now += timeout
        raise subprocess.TimeoutExpired("synthetic", timeout)

    process = Mock()
    process.wait.side_effect = wait

    def first_request_at():
        return request_at if request_at is not None and request_at <= now else None

    if error is None:
        assert zap_scanner._wait_for_java(
            process, launched_at=0, deadline=deadline, first_request_at=first_request_at
        ) == 0
    else:
        with pytest.raises(zap_scanner._ZapRunError, match=error):
            zap_scanner._wait_for_java(
                process, launched_at=0, deadline=deadline, first_request_at=first_request_at
            )
    assert now == pytest.approx(expected_time)


def test_owned_process_tree_cleanup_uses_only_its_pid(monkeypatch):
    process = Mock()
    process.pid = 4123
    process.poll.side_effect = [None, -1]
    if os.name == "nt":
        terminate_tree = Mock(return_value=Mock(returncode=0))
        monkeypatch.setattr(zap_scanner.subprocess, "run", terminate_tree)
    else:
        terminate_tree = Mock()
        monkeypatch.setattr(zap_scanner.os, "killpg", terminate_tree)
    assert zap_scanner._stop_owned_process(process) == ()
    if os.name == "nt":
        assert terminate_tree.call_args.args[0][1:] == ["/PID", "4123", "/T", "/F"]
        assert terminate_tree.call_args.kwargs["shell"] is False
        assert terminate_tree.call_args.kwargs["env"] == {"SystemRoot": os.environ["SystemRoot"]}
    else:
        assert terminate_tree.call_args.args[0] == 4123
    process.wait.assert_called_once_with(timeout=5)
    process.kill.assert_not_called()


@pytest.mark.skipif(os.name != "nt", reason="Windows taskkill race")
def test_taskkill_race_confirms_root_exit_without_inferring_tree_cleanup(monkeypatch):
    process = Mock()
    process.pid = 4123
    process.poll.side_effect = [None, 0, 0]
    process.wait.return_value = 0
    taskkill = Mock(return_value=Mock(returncode=128))
    monkeypatch.setattr(zap_scanner.subprocess, "run", taskkill)

    errors = zap_scanner._stop_owned_process(process)

    assert len(errors) == 1
    assert "exit code 128 after Java exited" in errors[0]
    assert "process-tree cleanup could not be verified" in errors[0]
    process.wait.assert_called_once_with(timeout=5)
    process.kill.assert_not_called()


def test_failed_assessment_keeps_request_evidence_and_separate_cleanup_errors(configured, monkeypatch):
    fake = _fake_java()
    cleanup = zap_scanner._cleanup_run_directory

    def fail_after_requests(command, **kwargs):
        code = fake(command, **kwargs)
        if "-autorun" in command:
            error = zap_scanner._ZapRunError("The ZAP assessment exceeded its 55-second execution limit.")
            error.cleanup_errors = ("Windows process-tree cleanup could not be verified.",)
            raise error
        return code

    def report_file_cleanup_failure(directory):
        assert cleanup(directory)
        return False

    monkeypatch.setattr(zap_scanner, "_run_java", fail_after_requests)
    monkeypatch.setattr(zap_scanner, "_cleanup_run_directory", report_file_cleanup_failure)
    result = zap_scanner.run_demo_scan(configured)

    assert result.status is ScanStatus.FAILED
    assert result.plan_validated and result.requests_completed == 2
    assert result.exit_code is None and not result.findings
    assert result.error_summary == "The ZAP assessment exceeded its 55-second execution limit."
    assert result.cleanup_errors == (
        "Windows process-tree cleanup could not be verified.",
        "Temporary ZAP resources could not be fully removed.",
    )


def test_cleanup_failure_is_reported_without_leaking_paths(configured, monkeypatch):
    original = zap_scanner.TemporaryDirectory

    class CleanupFailure(original):
        def cleanup(self):
            super().cleanup()
            raise PermissionError("private path")

    monkeypatch.setattr(zap_scanner, "TemporaryDirectory", CleanupFailure)
    monkeypatch.setattr(zap_scanner, "sleep", Mock())
    monkeypatch.setattr(zap_scanner, "_run_java", _fake_java())
    result = zap_scanner.run_demo_scan(configured)
    assert result.status is ScanStatus.FAILED
    assert "fully removed" in result.error_summary and "private path" not in result.error_summary


def test_cleanup_retries_transient_file_locks(monkeypatch, tmp_path):
    directory = Mock()
    directory.name = str(tmp_path / "already-removed")
    directory.cleanup.side_effect = [PermissionError("synthetic lock"), None]
    sleep = Mock()
    monkeypatch.setattr(zap_scanner, "sleep", sleep)

    assert zap_scanner._cleanup_run_directory(directory)
    assert directory.cleanup.call_count == 2
    sleep.assert_called_once_with(0.2)
