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
from sqlalchemy.exc import ArgumentError, DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.target_authorization import TargetAuthorization
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.targets.authorization_service import (
    ActiveAuthorizationExistsError,
    grant_authorization,
    revoke_authorization,
)


MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations" / "versions"
RUN_POSTGRES = os.getenv("RUN_AUTHORIZATION_POSTGRES_INTEGRATION_TEST") == "1"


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
    port = url.port or 5432
    database = url.database.lower() if isinstance(url.database, str) else None
    return host, port, database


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
            "Authorization integration tests require launchshield_user and a dedicated *_test database.",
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
        pytest.fail(
            "DATABASE_URL is not configured; refusing to run.",
            pytrace=False,
        )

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
def authorization_postgres_engine():
    url = _validated_postgres_test_url()
    schema_name = f"authorization_test_{uuid4().hex}"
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
) -> tuple[sessionmaker[Session], User, Project, ProjectTarget, list[VerificationChallenge]]:
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    now = datetime.now(UTC)
    with factory() as session:
        owner = User(
            email=f"auth-postgres-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(owner)
        session.flush()
        project = Project(
            owner_id=owner.id,
            name="Authorization PostgreSQL test",
            target_url="https://example.com",
        )
        session.add(project)
        session.flush()
        target = ProjectTarget(project_id=project.id, hostname="example.com")
        session.add(target)
        session.flush()
        challenges = [
            VerificationChallenge(
                target_id=target.id,
                method=method,
                token_hash=uuid4().bytes * 2,
                status="verified",
                attempt_count=0,
                expires_at=now + timedelta(minutes=30),
                verified_at=now,
                created_at=now,
            )
            for method in ("dns_txt", "http")
        ]
        session.add_all(challenges)
        session.commit()
        session.refresh(owner)
        session.refresh(project)
        session.refresh(target)
        for challenge in challenges:
            session.refresh(challenge)
        return factory, owner, project, target, challenges


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason=(
        "Set RUN_AUTHORIZATION_POSTGRES_INTEGRATION_TEST=1 with a safe "
        "AUTH_TEST_DATABASE_URL to enable isolated PostgreSQL tests."
    ),
)
def test_postgres_trigger_rejects_unverified_challenge(
    authorization_postgres_engine,
) -> None:
    factory, owner, project, target, _ = _seed_postgres_context(
        authorization_postgres_engine
    )
    now = datetime.now(UTC)
    with factory() as session:
        pending = VerificationChallenge(
            target_id=target.id,
            method="dns_txt",
            token_hash=uuid4().bytes * 2,
            status="pending",
            attempt_count=0,
            expires_at=now + timedelta(minutes=30),
            verified_at=None,
            created_at=now,
        )
        session.add(pending)
        session.flush()
        session.add(
            TargetAuthorization(
                project_id=project.id,
                target_id=target.id,
                user_id=owner.id,
                verified_challenge_id=pending.id,
                status="active",
                declaration_accepted=True,
                hostname=target.hostname,
                declaration_version=1,
                accepted_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason=(
        "Set RUN_AUTHORIZATION_POSTGRES_INTEGRATION_TEST=1 with a safe "
        "AUTH_TEST_DATABASE_URL to enable isolated PostgreSQL tests."
    ),
)
def test_postgres_referenced_challenge_cannot_be_downgraded(
    authorization_postgres_engine,
) -> None:
    factory, owner, project, target, challenges = _seed_postgres_context(
        authorization_postgres_engine
    )
    with factory() as session:
        authorization = grant_authorization(
            session,
            project.id,
            target.id,
            owner.id,
            challenges[0].id,
            declaration_version=1,
            declaration_accepted=True,
        )

    with factory() as session:
        challenge = session.get(VerificationChallenge, authorization.verified_challenge_id)
        assert challenge is not None
        challenge.status = "failed"
        challenge.verified_at = None
        with pytest.raises(DBAPIError):
            session.commit()


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason=(
        "Set RUN_AUTHORIZATION_POSTGRES_INTEGRATION_TEST=1 with a safe "
        "AUTH_TEST_DATABASE_URL to enable isolated PostgreSQL tests."
    ),
)
def test_postgres_grant_and_revoke_race_is_safe(
    authorization_postgres_engine,
) -> None:
    factory, owner, project, target, challenges = _seed_postgres_context(
        authorization_postgres_engine
    )
    with factory() as session:
        original = grant_authorization(
            session,
            project.id,
            target.id,
            owner.id,
            challenges[0].id,
            declaration_version=1,
            declaration_accepted=True,
        )

    barrier = Barrier(2)

    def revoke_original() -> str:
        with factory() as session:
            barrier.wait(timeout=10)
            revoked = revoke_authorization(
                session,
                project.id,
                target.id,
                original.id,
                owner.id,
            )
            return revoked.status

    def grant_second() -> str:
        with factory() as session:
            barrier.wait(timeout=10)
            try:
                granted = grant_authorization(
                    session,
                    project.id,
                    target.id,
                    owner.id,
                    challenges[1].id,
                    declaration_version=1,
                    declaration_accepted=True,
                )
                return granted.status
            except ActiveAuthorizationExistsError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda fn: fn(), (revoke_original, grant_second)))

    assert sorted(results) in (
        ["conflict", "revoked"],
        ["active", "revoked"],
    )
    with factory() as session:
        active = session.scalars(
            select(TargetAuthorization).where(
                TargetAuthorization.target_id == target.id,
                TargetAuthorization.status == "active",
            )
        ).all()
        assert len(active) <= 1


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason=(
        "Set RUN_AUTHORIZATION_POSTGRES_INTEGRATION_TEST=1 with a safe "
        "AUTH_TEST_DATABASE_URL to enable isolated PostgreSQL tests."
    ),
)
def test_postgres_concurrent_grants_preserve_single_active_authorization(
    authorization_postgres_engine,
) -> None:
    factory, owner, project, target, challenges = _seed_postgres_context(
        authorization_postgres_engine
    )
    start_barrier = Barrier(2)

    def attempt_grant(challenge_id) -> str:
        with factory() as session:
            start_barrier.wait(timeout=10)
            try:
                grant_authorization(
                    session,
                    project.id,
                    target.id,
                    owner.id,
                    challenge_id,
                    declaration_version=1,
                    declaration_accepted=True,
                )
                return "granted"
            except ActiveAuthorizationExistsError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(attempt_grant, (challenge.id for challenge in challenges))
        )

    assert sorted(results) == ["conflict", "granted"]
    with factory() as session:
        active = session.scalars(
            select(TargetAuthorization).where(
                TargetAuthorization.target_id == target.id,
                TargetAuthorization.status == "active",
            )
        ).all()
        assert len(active) == 1
