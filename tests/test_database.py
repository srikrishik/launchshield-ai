from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import delete, func, inspect, select
from sqlalchemy.exc import IntegrityError, StatementError

from backend.app import database
from backend.app.config import Settings
from backend.app.models import Scan, Vulnerability
from backend.app.utils.enums import ScannerType, ScanStatus, Severity


@pytest.fixture
def engine(tmp_path):
    path = tmp_path / "phase-three.sqlite3"
    settings = Settings(_env_file=None, database_url=f"sqlite:///{path.as_posix()}")
    engine = database.create_database_engine(settings)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def sessions(engine):
    database.initialize_database(engine)
    return database.create_session_factory(engine)


def test_engine_is_lazy_and_enables_foreign_keys_on_each_connection(engine):
    assert engine.url.drivername == "sqlite"
    assert engine.hide_parameters is True
    assert not engine.echo
    assert not Path(engine.url.database).exists()

    with engine.connect() as first, engine.connect() as second:
        for connection in (first, second):
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.connection.driver_connection.autocommit is False


def test_resolves_default_and_relative_paths_from_the_repository(monkeypatch, tmp_path):
    root = Path(database.__file__).resolve().parents[2]
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    default_url = Settings(_env_file=None).database_url
    assert Path(database.resolve_database_url(default_url).database) == root / "launchshield.db"
    relative = database.resolve_database_url("sqlite+pysqlite:///./data/../custom.db")
    assert relative.drivername == "sqlite+pysqlite"
    assert Path(relative.database) == root / "custom.db"


@pytest.mark.parametrize(
    "url",
    [
        "invalid-url",
        "postgresql://user:placeholder-password@db.example.test/launchshield",
        "mysql://localhost/launchshield",
        "sqlite+aiosqlite:///launchshield.db",
        "sqlite://remote.example.test/launchshield.db",
        "sqlite://///server/share/launchshield.db",
        r"sqlite:///\\server\share\launchshield.db",
        "sqlite:///C:drive-relative.db",
        "sqlite:///file:launchshield.db?uri=true",
        "sqlite:///launchshield.db?mode=ro",
        "sqlite:///:memory:",
        "sqlite://",
    ],
)
def test_rejects_unsupported_database_urls_without_echoing_inputs(url):
    with pytest.raises(ValueError) as error:
        database.resolve_database_url(url)

    assert str(error.value) == database.INVALID_DATABASE_URL
    assert url not in str(error.value)


def test_repository_databases_use_ignored_filenames(monkeypatch, tmp_path):
    monkeypatch.setattr(database, "REPOSITORY_ROOT", tmp_path / "repo")
    with pytest.raises(ValueError, match="must use an ignored"):
        database.resolve_database_url("sqlite:///./database-without-an-extension")

    outside_repository = tmp_path / "database-without-an-extension"
    url = database.resolve_database_url(f"sqlite:///{outside_repository.as_posix()}")
    assert Path(url.database) == outside_repository


def test_initialization_creates_tables_and_preserves_rows(engine, sessions):
    with database.session_scope(sessions) as session:
        scan = Scan(project_ref="demo-project", selected_scanners=[ScannerType.OSV])
        session.add(scan)
        session.flush()
        scan_id = scan.id
        assert scan.vulnerabilities == []

    database.initialize_database(engine)

    schema = inspect(engine)
    assert set(schema.get_table_names()) == {"scans", "vulnerabilities"}
    foreign_keys = schema.get_foreign_keys("vulnerabilities")
    assert len(foreign_keys) == 1
    foreign_key = foreign_keys[0]
    assert foreign_key["constrained_columns"] == ["scan_id"]
    assert foreign_key["referred_table"] == "scans"
    assert foreign_key["referred_columns"] == ["id"]
    assert foreign_key["options"]["ondelete"] == "CASCADE"
    assert {tuple(index["column_names"]) for index in schema.get_indexes("scans")} == {
        ("status",), ("created_at",)
    }
    assert [index["column_names"] for index in schema.get_indexes("vulnerabilities")] == [["scan_id"]]

    with database.session_scope(sessions) as session:
        scan = session.get(Scan, scan_id)
        assert scan.status is ScanStatus.PENDING
        assert scan.project_ref == "demo-project"
        assert scan.started_at is None and scan.completed_at is None and scan.error_message is None


def test_sessions_close_and_failed_writes_roll_back(sessions):
    with pytest.raises(IntegrityError), database.session_scope(sessions) as session:
        connection = session.connection()
        session.add(Scan(project_ref="demo", selected_scanners=[ScannerType.OSV]))
        session.flush()
        session.add(
            Vulnerability(
                scan_id=9999, scanner=ScannerType.OSV, title="Orphan", description="Synthetic finding"
            )
        )
        session.flush()

    assert connection.closed

    with database.session_scope(sessions) as next_session:
        connection = next_session.connection()
        assert next_session is not session
        assert next_session.scalar(select(func.count()).select_from(Scan)) == 0
        assert next_session.scalar(select(func.count()).select_from(Vulnerability)) == 0

    assert connection.closed


def test_persists_findings_targets_scanners_and_utc_timestamps(sessions):
    started = datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    completed = started + timedelta(minutes=5)
    before = datetime.now(UTC)

    with database.session_scope(sessions) as session:
        scan = Scan(
            website_url="https://site.example.test",
            project_ref="demo-project",
            selected_scanners=list(ScannerType),
            started_at=started,
            completed_at=completed,
        )
        scan.vulnerabilities.extend(
            Vulnerability(scanner=scanner, title=f"{scanner} finding", description="Synthetic finding")
            for scanner in ScannerType
        )
        session.add(scan)
        session.flush()
        scan_id = scan.id

    with database.session_scope(sessions) as session:
        scan = session.get(Scan, scan_id)
        assert scan.website_url == "https://site.example.test/"
        assert scan.project_ref == "demo-project"
        assert scan.selected_scanners == list(ScannerType)
        assert all(isinstance(scanner, ScannerType) for scanner in scan.selected_scanners)
        assert scan.created_at.tzinfo is UTC
        assert before <= scan.created_at <= datetime.now(UTC)
        assert scan.started_at.tzinfo is UTC and scan.started_at == started
        assert scan.completed_at.tzinfo is UTC and scan.completed_at == completed
        assert {finding.scanner for finding in scan.vulnerabilities} == set(ScannerType)
        for finding in scan.vulnerabilities:
            assert finding.scan is scan
            assert finding.severity is Severity.UNKNOWN
            assert finding.created_at.tzinfo is UTC
            assert before <= finding.created_at <= datetime.now(UTC)
            assert finding.original_severity is None and finding.remediation is None


def test_persists_enum_values_as_stable_strings(engine, sessions):
    with database.session_scope(sessions) as session:
        scans = [
            Scan(project_ref="demo", selected_scanners=[ScannerType.OSV], status=status)
            for status in ScanStatus
        ]
        scans[0].vulnerabilities.extend(
            Vulnerability(
                scanner=ScannerType.OSV, severity=severity, title="Finding", description="Synthetic finding"
            )
            for severity in Severity
        )
        session.add_all(scans)

    with engine.connect() as connection:
        assert set(connection.exec_driver_sql("SELECT status FROM scans").scalars()) == {
            "pending", "running", "completed", "partial", "failed"
        }
        assert set(connection.exec_driver_sql("SELECT severity FROM vulnerabilities").scalars()) == {
            "critical", "high", "medium", "low", "informational", "unknown"
        }
        assert connection.exec_driver_sql("SELECT scanner FROM vulnerabilities LIMIT 1").scalar_one() == "osv"
        assert connection.exec_driver_sql(
            "SELECT json_extract(selected_scanners, '$[0]') FROM scans LIMIT 1"
        ).scalar_one() == "osv"


@pytest.mark.parametrize(
    ("statement", "value"),
    [
        ("UPDATE scans SET status = ?", "unsupported"),
        ("UPDATE vulnerabilities SET scanner = ?", "unsupported"),
        ("UPDATE vulnerabilities SET severity = ?", "unsupported"),
        ("UPDATE scans SET selected_scanners = ?", "[]"),
        ("UPDATE scans SET selected_scanners = ?", "{}"),
    ],
)
def test_database_checks_reject_invalid_values(engine, sessions, statement, value):
    with database.session_scope(sessions) as session:
        scan = Scan(project_ref="demo", selected_scanners=[ScannerType.GITLEAKS])
        scan.vulnerabilities.append(
            Vulnerability(scanner=ScannerType.GITLEAKS, title="Finding", description="Synthetic finding")
        )
        session.add(scan)

    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.exec_driver_sql(statement, (value,))


@pytest.mark.parametrize("scanners", [[], ["unsupported"], ["osv", "osv"]])
def test_scanner_list_validation_also_applies_to_orm_writes(sessions, scanners):
    with pytest.raises(StatementError), database.session_scope(sessions) as session:
        session.add(Scan(project_ref="demo", selected_scanners=scanners))
        session.flush()


@pytest.mark.parametrize(
    "target",
    [
        {"website_url": "https://user:placeholder-password@site.example.test"},
        {"project_ref": "C:/private/project"},
    ],
)
def test_orm_rejects_unsafe_target_references(target):
    with pytest.raises(ValueError) as error:
        Scan(selected_scanners=[ScannerType.ZAP], **target)

    assert next(iter(target.values())) not in str(error.value)


@pytest.mark.parametrize("use_orm", [False, True])
def test_scan_deletion_cascades_to_findings(engine, sessions, use_orm):
    with database.session_scope(sessions) as session:
        scan = Scan(project_ref="demo", selected_scanners=[ScannerType.GITLEAKS])
        scan.vulnerabilities.append(
            Vulnerability(scanner=ScannerType.GITLEAKS, title="Finding", description="Synthetic finding")
        )
        session.add(scan)
        session.flush()
        scan_id = scan.id
        finding_id = scan.vulnerabilities[0].id

    if use_orm:
        with database.session_scope(sessions) as session:
            scan = session.get(Scan, scan_id)
            assert len(scan.vulnerabilities) == 1
            session.delete(scan)
    else:
        with engine.begin() as connection:
            connection.execute(delete(Scan).where(Scan.id == scan_id))

    with database.session_scope(sessions) as session:
        assert session.get(Scan, scan_id) is None
        assert session.get(Vulnerability, finding_id) is None


def test_configuring_default_database_does_not_create_a_file(monkeypatch, tmp_path):
    monkeypatch.setattr(database, "REPOSITORY_ROOT", tmp_path)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./launchshield.db")
    database.get_session_factory.cache_clear()
    factory = database.get_session_factory()
    try:
        assert database.get_session_factory() is factory
        assert Path(factory.kw["bind"].url.database) == tmp_path / "launchshield.db"
        assert list(tmp_path.iterdir()) == []
    finally:
        factory.kw["bind"].dispose()
        database.get_session_factory.cache_clear()
