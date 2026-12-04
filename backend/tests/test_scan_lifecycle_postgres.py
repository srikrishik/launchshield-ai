import importlib.util
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from pydantic import ValidationError
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.models.outbox_event import OutboxEvent
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.scan import Scan
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.scans.lifecycle_service import (
    ScanAuthorizationInvalidError,
    cancel_scan,
    create_scan,
)
from app.targets.authorization_service import revoke_authorization


MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations" / "versions"
RUN_POSTGRES = (
    os.getenv("RUN_SCAN_LIFECYCLE_POSTGRES_INTEGRATION_TEST") == "1"
)


def _load_revision(revision: str):
    matches = list(MIGRATIONS_DIR.glob(f"{revision}_*.py"))
    if not matches:
        raise AssertionError(f"Migration revision {revision} was not found.")
    spec = importlib.util.spec_from_file_location(f"migration_{revision}", matches[0])
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_migration(connection, migration_module) -> None:
    migration_context = MigrationContext.configure(connection)
    with Operations.context(migration_context):
        migration_module.upgrade()


def _database_identity(url: URL) -> tuple[str | None, int, str | None]:
    host = url.host.lower() if isinstance(url.host, str) else None
    if host in {"127.0.0.1", "::1"}:
        host = "localhost"
    return host, url.port or 5432, url.database.lower() if url.database else None


def _validated_postgres_test_url() -> URL:
    raw_url = os.getenv("AUTH_TEST_DATABASE_URL")
    if not raw_url:
        pytest.fail("AUTH_TEST_DATABASE_URL is required.", pytrace=False)

    try:
        url = make_url(raw_url)
    except ArgumentError:
        pytest.fail("AUTH_TEST_DATABASE_URL is invalid.", pytrace=False)

    if (
        url.drivername != "postgresql+psycopg"
        or url.username != "launchshield_user"
        or not url.database
        or url.database.lower() in {"launchshield_ai", "postgres"}
        or not url.database.lower().endswith("_test")
    ):
        pytest.fail(
            "Scan lifecycle integration tests require launchshield_user and a dedicated *_test database.",
            pytrace=False,
        )

    try:
        settings = Settings()
    except ValidationError:
        pytest.fail(
            "The development DATABASE_URL could not be loaded; refusing to run.",
            pytrace=False,
        )
    if settings.database_url is None:
        pytest.fail("DATABASE_URL is not configured; refusing to run.", pytrace=False)
    try:
        development_url = make_url(settings.database_url.get_secret_value())
    except ArgumentError:
        pytest.fail(
            "The development DATABASE_URL could not be parsed; refusing to run.",
            pytrace=False,
        )
    if _database_identity(url) == _database_identity(development_url):
        pytest.fail(
            "AUTH_TEST_DATABASE_URL identifies the development database; refusing to run.",
            pytrace=False,
        )
    return url


@pytest.fixture
def scan_lifecycle_postgres_engine():
    url = _validated_postgres_test_url()
    schema_name = f"scan_lifecycle_test_{uuid4().hex}"
    schema_sql_name = f'"{schema_name}"'
    admin_engine = create_engine(
        url,
        pool_pre_ping=True,
        echo=False,
        hide_parameters=True,
    )
    schema_created = False
    test_engine = None
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f"CREATE SCHEMA {schema_sql_name}"))
        schema_created = True
        test_engine = create_engine(
            url,
            connect_args={"options": f"-csearch_path={schema_name}"},
            pool_pre_ping=True,
            echo=False,
            hide_parameters=True,
        )
        for revision in (
            "20260610_01",
            "20261129_01",
            "20261129_02",
            "20261129_03",
            "20261203_01",
        ):
            migration = _load_revision(revision)
            with test_engine.begin() as connection:
                _run_migration(connection, migration)
        yield test_engine
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f"DROP SCHEMA {schema_sql_name} CASCADE"))
        admin_engine.dispose()


def _seed_postgres_context(
    engine,
) -> tuple[sessionmaker[Session], User, Project, ProjectTarget, TargetAuthorization]:
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    now = datetime.now(UTC)
    with factory() as session:
        owner = User(
            email=f"scan-lifecycle-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(owner)
        session.flush()
        project = Project(
            owner_id=owner.id,
            name="Scan lifecycle PostgreSQL test",
            target_url="https://example.com",
        )
        session.add(project)
        session.flush()
        target = ProjectTarget(project_id=project.id, hostname="example.com")
        session.add(target)
        session.flush()
        challenge = VerificationChallenge(
            target_id=target.id,
            method="dns_txt",
            token_hash=uuid4().bytes * 2,
            status="verified",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=now,
            created_at=now,
        )
        session.add(challenge)
        session.flush()
        authorization = TargetAuthorization(
            project_id=project.id,
            target_id=target.id,
            user_id=owner.id,
            verified_challenge_id=challenge.id,
            status="active",
            declaration_accepted=True,
            hostname=target.hostname,
            declaration_version=1,
            accepted_at=now,
            expires_at=now + timedelta(days=30),
        )
        session.add(authorization)
        session.commit()
        for item in (owner, project, target, authorization):
            session.refresh(item)
        return factory, owner, project, target, authorization


pytestmark = pytest.mark.skipif(
    not RUN_POSTGRES,
    reason=(
        "Set RUN_SCAN_LIFECYCLE_POSTGRES_INTEGRATION_TEST=1 with a safe "
        "AUTH_TEST_DATABASE_URL to enable isolated PostgreSQL tests."
    ),
)


def test_postgres_scan_and_outbox_are_caller_committed_atomically(
    scan_lifecycle_postgres_engine,
) -> None:
    factory, owner, project, target, authorization = _seed_postgres_context(
        scan_lifecycle_postgres_engine
    )
    with factory() as session:
        scan = create_scan(
            session,
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=owner.id,
        )
        scan_id = scan.id
        assert session.scalar(
            select(OutboxEvent).where(OutboxEvent.scan_id == scan_id)
        ) is not None
        with factory() as other_session:
            assert other_session.get(Scan, scan_id) is None
        session.commit()

    with factory() as session:
        scan = session.get(Scan, scan_id)
        outbox = session.scalar(
            select(OutboxEvent).where(OutboxEvent.scan_id == scan_id)
        )
        assert scan is not None
        assert outbox is not None
        assert outbox.payload == {"scan_id": str(scan_id)}
        assert outbox.execution_generation == scan.execution_generation


def test_postgres_create_and_revoke_race_respects_authorization_lock_order(
    scan_lifecycle_postgres_engine,
) -> None:
    factory, owner, project, target, authorization = _seed_postgres_context(
        scan_lifecycle_postgres_engine
    )
    barrier = Barrier(2)

    def create() -> str:
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                create_scan(
                    session,
                    project_id=project.id,
                    target_id=target.id,
                    authorization_id=authorization.id,
                    requested_by_user_id=owner.id,
                )
                session.commit()
                return "created"
            except ScanAuthorizationInvalidError:
                session.rollback()
                return "invalid"

    def revoke() -> str:
        with factory() as session:
            barrier.wait(timeout=10)
            revoke_authorization(
                session,
                project.id,
                target.id,
                authorization.id,
                owner.id,
            )
            return "revoked"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda fn: fn(), (create, revoke)))
    assert sorted(results) in (["created", "revoked"], ["invalid", "revoked"])


def test_postgres_concurrent_scan_cancellation_is_idempotent(
    scan_lifecycle_postgres_engine,
) -> None:
    factory, owner, project, target, authorization = _seed_postgres_context(
        scan_lifecycle_postgres_engine
    )
    with factory() as session:
        scan = create_scan(
            session,
            project_id=project.id,
            target_id=target.id,
            authorization_id=authorization.id,
            requested_by_user_id=owner.id,
        )
        scan_id = scan.id
        session.commit()

    barrier = Barrier(2)

    def cancel() -> tuple[bool, str]:
        with factory() as session:
            barrier.wait(timeout=10)
            result = cancel_scan(session, scan_id=scan_id, owner_id=owner.id)
            value = (result.changed, result.scan.status)
            session.commit()
            return value

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: cancel(), range(2)))
    assert sorted(changed for changed, _ in results) == [False, True]
    assert all(status == "cancelled" for _, status in results)

    with factory() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert scan.status == "cancelled"
