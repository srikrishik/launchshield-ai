import importlib.util
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID, uuid4

from alembic.migration import MigrationContext
from alembic.operations import Operations
import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.db.base import Base
from app.models.project import Project
from app.models.project_target import ProjectTarget
from app.models.user import User
from app.models.verification_challenge import VerificationChallenge
from app.targets import challenge_service
from app.targets.challenge_service import (
    ChallengeCreationLimitError,
    ChallengeNotVerifiableError,
    cancel_challenge,
    create_challenge,
    verify_challenge,
)


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "versions"
    / "20261129_03_add_pending_challenge_unique_index.py"
)
MIGRATIONS_DIR = MIGRATION_PATH.parent
PENDING_INDEX_NAME = "ux_verification_challenges_pending_target_method"


def _load_migration_module():
    spec = importlib.util.spec_from_file_location(
        "migration_20261129_03",
        MIGRATION_PATH,
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def _run_migration(connection, migration_module, action: str) -> None:
    migration_context = MigrationContext.configure(connection)
    with Operations.context(migration_context):
        getattr(migration_module, action)()


def test_model_metadata_contains_pending_partial_unique_index() -> None:
    table = Base.metadata.tables["verification_challenges"]
    matching = [
        index
        for index in table.indexes
        if index.name == "ux_verification_challenges_pending_target_method"
    ]

    assert len(matching) == 1
    index = matching[0]
    assert index.unique is True
    assert [column.name for column in index.columns] == ["target_id", "method"]
    assert str(index.dialect_options["postgresql"]["where"]) == "status = 'pending'"
    assert str(index.dialect_options["sqlite"]["where"]) == "status = 'pending'"


def test_duplicate_preflight_detects_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    migration = _load_migration_module()

    duplicate_row = Mock()
    duplicate_row.target_id = "11111111-1111-1111-1111-111111111111"
    duplicate_row.method = "dns_txt"
    duplicate_row.pending_count = 2

    bind = Mock()
    bind.execute.side_effect = [Mock(), Mock(fetchall=Mock(return_value=[duplicate_row]))]
    monkeypatch.setattr(migration.op, "get_bind", Mock(return_value=bind))

    with pytest.raises(RuntimeError) as error:
        migration.upgrade()

    message = str(error.value)
    assert "11111111-1111-1111-1111-111111111111" in message
    assert "dns_txt" in message
    assert "count=2" in message
    assert "Existing challenge records were not modified" in message


def test_duplicate_preflight_aborts_before_creating_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    migration = _load_migration_module()

    duplicate_row = Mock()
    duplicate_row.target_id = "22222222-2222-2222-2222-222222222222"
    duplicate_row.method = "http"
    duplicate_row.pending_count = 3

    bind = Mock()
    bind.execute.side_effect = [Mock(), Mock(fetchall=Mock(return_value=[duplicate_row]))]
    create_index = Mock()
    monkeypatch.setattr(migration.op, "get_bind", Mock(return_value=bind))
    monkeypatch.setattr(migration.op, "create_index", create_index)

    with pytest.raises(RuntimeError):
        migration.upgrade()

    create_index.assert_not_called()


def test_clean_preflight_creates_named_index(monkeypatch: pytest.MonkeyPatch) -> None:
    migration = _load_migration_module()

    bind = Mock()
    bind.execute.side_effect = [Mock(), Mock(fetchall=Mock(return_value=[]))]
    create_index = Mock()
    monkeypatch.setattr(migration.op, "get_bind", Mock(return_value=bind))
    monkeypatch.setattr(migration.op, "create_index", create_index)

    migration.upgrade()

    create_index.assert_called_once()
    args = create_index.call_args.args
    kwargs = create_index.call_args.kwargs
    assert args[:3] == (
        "ux_verification_challenges_pending_target_method",
        "verification_challenges",
        ["target_id", "method"],
    )
    assert kwargs["unique"] is True
    assert str(kwargs["postgresql_where"]) == "status = 'pending'"


def test_downgrade_removes_only_named_index(monkeypatch: pytest.MonkeyPatch) -> None:
    migration = _load_migration_module()
    drop_index = Mock()
    monkeypatch.setattr(migration.op, "drop_index", drop_index)

    migration.downgrade()

    drop_index.assert_called_once_with(
        "ux_verification_challenges_pending_target_method",
        table_name="verification_challenges",
    )


def _sqlite_challenge_context():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    return engine, factory


def _create_target(factory: sessionmaker[Session]):
    with factory() as session:
        user = User(
            email=f"challenge-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(user)
        session.flush()

        project = Project(
            owner_id=user.id,
            name="Challenge Project",
            description=None,
            target_url="https://example.com",
        )
        session.add(project)
        session.flush()

        target = ProjectTarget(project_id=project.id, hostname="example.com")
        session.add(target)
        session.commit()
        session.refresh(target)
        return target.id


def _challenge(target_id, method: str, status: str = "pending"):
    now = datetime.now(UTC)
    return VerificationChallenge(
        target_id=target_id,
        method=method,
        token_hash=uuid4().bytes * 2,
        status=status,
        attempt_count=0,
        expires_at=now + timedelta(minutes=30),
        verified_at=now if status == "verified" else None,
        created_at=now,
    )


def test_duplicate_pending_dns_challenge_is_rejected_in_isolated_sqlite() -> None:
    engine, factory = _sqlite_challenge_context()
    try:
        target_id = _create_target(factory)
        with factory() as session:
            session.add(_challenge(target_id, "dns_txt"))
            session.commit()

        with factory() as session:
            session.add(_challenge(target_id, "dns_txt"))
            with pytest.raises(IntegrityError):
                session.commit()
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_duplicate_pending_http_challenge_is_rejected_in_isolated_sqlite() -> None:
    engine, factory = _sqlite_challenge_context()
    try:
        target_id = _create_target(factory)
        with factory() as session:
            session.add(_challenge(target_id, "http"))
            session.commit()

        with factory() as session:
            session.add(_challenge(target_id, "http"))
            with pytest.raises(IntegrityError):
                session.commit()
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_dns_and_http_pending_challenges_can_coexist_in_isolated_sqlite() -> None:
    engine, factory = _sqlite_challenge_context()
    try:
        target_id = _create_target(factory)
        with factory() as session:
            session.add_all([
                _challenge(target_id, "dns_txt"),
                _challenge(target_id, "http"),
            ])
            session.commit()
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_terminal_status_challenges_do_not_conflict_in_isolated_sqlite() -> None:
    engine, factory = _sqlite_challenge_context()
    try:
        target_id = _create_target(factory)
        with factory() as session:
            session.add_all([
                _challenge(target_id, "dns_txt", "verified"),
                _challenge(target_id, "dns_txt", "failed"),
                _challenge(target_id, "dns_txt", "expired"),
                _challenge(target_id, "dns_txt", "cancelled"),
                _challenge(target_id, "dns_txt", "pending"),
            ])
            session.commit()
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def _database_identity(url):
    host = url.host
    if isinstance(host, str):
        host = host.strip().lower()
        if host in {"127.0.0.1", "::1"}:
            host = "localhost"
    if host is None:
        host = "localhost"
    port = url.port or 5432
    database = url.database.lower() if isinstance(url.database, str) else None
    return host, port, database


RUN_POSTGRES = os.getenv("RUN_CHALLENGE_MIGRATION_INTEGRATION_TEST") == "1"
RUN_CHALLENGE_CONCURRENCY = (
    os.getenv("RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST") == "1"
)


def _validated_postgres_test_url() -> URL:
    raw_url = os.getenv("AUTH_TEST_DATABASE_URL")
    if not raw_url:
        pytest.fail("AUTH_TEST_DATABASE_URL is required.", pytrace=False)

    try:
        url = make_url(raw_url)
    except ArgumentError:
        pytest.fail("AUTH_TEST_DATABASE_URL is not a valid SQLAlchemy URL.", pytrace=False)

    if (
        url.drivername != "postgresql+psycopg"
        or url.username != "launchshield_user"
        or not url.database
        or url.database.lower() in {"launchshield_ai", "postgres"}
        or not url.database.lower().endswith("_test")
    ):
        pytest.fail(
            "Challenge migration tests require the launchshield_user role and a dedicated *_test database.",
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
def isolated_postgres_migration_engine():
    url = _validated_postgres_test_url()
    schema_name = f"challenge_migration_{uuid4().hex}"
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
        yield test_engine
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f"DROP SCHEMA {schema_sql_name} CASCADE"))
        admin_engine.dispose()


def _apply_parent_revision(engine) -> None:
    migration_users = _load_revision("20260610_01")
    migration_01 = _load_revision("20261129_01")
    migration_02 = _load_revision("20261129_02")
    with engine.begin() as connection:
        _run_migration(connection, migration_users, "upgrade")
    with engine.begin() as connection:
        _run_migration(connection, migration_01, "upgrade")
    with engine.begin() as connection:
        _run_migration(connection, migration_02, "upgrade")


def _apply_authorization_parent_revision(engine) -> None:
    _apply_parent_revision(engine)
    migration_03 = _load_revision("20261129_03")
    with engine.begin() as connection:
        _run_migration(connection, migration_03, "upgrade")


def _insert_postgres_target(connection, target_id: UUID) -> None:
    user_id = uuid4()
    project_id = uuid4()
    connection.execute(
        text(
            """
            INSERT INTO users (id, email, password_hash, is_active)
            VALUES (:id, :email, :password_hash, TRUE)
            """
        ),
        {
            "id": user_id,
            "email": f"{user_id.hex}@example.com",
            "password_hash": "test-password-hash",
        },
    )
    connection.execute(
        text(
            """
            INSERT INTO projects (id, owner_id, name, description, target_url)
            VALUES (:id, :owner_id, 'Migration test', NULL, 'https://example.com')
            """
        ),
        {"id": project_id, "owner_id": user_id},
    )
    connection.execute(
        text(
            """
            INSERT INTO project_targets (id, project_id, hostname)
            VALUES (:id, :project_id, 'example.com')
            """
        ),
        {"id": target_id, "project_id": project_id},
    )


def _insert_postgres_user(connection) -> UUID:
    user_id = uuid4()
    connection.execute(
        text(
            """
            INSERT INTO users (id, email, password_hash, is_active)
            VALUES (:id, :email, 'test-password-hash', TRUE)
            """
        ),
        {"id": user_id, "email": f"{user_id.hex}@example.com"},
    )
    return user_id


def _insert_postgres_challenge(
    connection,
    *,
    target_id: UUID,
    method: str,
    status: str = "pending",
    challenge_id: UUID | None = None,
) -> UUID:
    challenge_id = challenge_id or uuid4()
    now = datetime.now(UTC)
    connection.execute(
        text(
            """
            INSERT INTO verification_challenges
                (id, target_id, method, token_hash, status, attempt_count,
                 expires_at, verified_at, created_at)
            VALUES
                (:id, :target_id, :method, :token_hash, :status, 0,
                 :expires_at, :verified_at, :created_at)
            """
        ),
        {
            "id": challenge_id,
            "target_id": target_id,
            "method": method,
            "token_hash": uuid4().bytes * 2,
            "status": status,
            "expires_at": now + timedelta(minutes=30),
            "verified_at": now if status == "verified" else None,
            "created_at": now,
        },
    )
    return challenge_id


def _insert_legacy_authorization(
    connection,
    *,
    target_id: UUID,
    challenge_id: UUID,
    status: str,
    user_id: UUID | None = None,
    expires_in_days: int = 120,
) -> UUID:
    authorization_id = uuid4()
    if user_id is None:
        user_id = connection.execute(
            text(
                """
                SELECT project.owner_id
                FROM project_targets AS target
                JOIN projects AS project ON project.id = target.project_id
                WHERE target.id = :target_id
                """
            ),
            {"target_id": target_id},
        ).scalar_one()
    now = datetime.now(UTC)
    connection.execute(
        text(
            """
            INSERT INTO target_authorizations
                (id, target_id, user_id, verified_challenge_id, status,
                 hostname, declaration_version, accepted_at, expires_at, revoked_at)
            VALUES
                (:id, :target_id, :user_id, :challenge_id, :status,
                 'example.com', 1, :accepted_at, :expires_at, :revoked_at)
            """
        ),
        {
            "id": authorization_id,
            "target_id": target_id,
            "user_id": user_id,
            "challenge_id": challenge_id,
            "status": status,
            "accepted_at": now,
            "expires_at": now + timedelta(days=expires_in_days),
            "revoked_at": now if status == "revoked" else None,
        },
    )
    return authorization_id


def _index_exists(connection) -> bool:
    return connection.execute(
        text(
            """
            SELECT EXISTS (
                SELECT 1
                FROM pg_indexes
                WHERE schemaname = current_schema()
                  AND tablename = 'verification_challenges'
                  AND indexname = :index_name
            )
            """
        ),
        {"index_name": PENDING_INDEX_NAME},
    ).scalar_one()


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason="Set RUN_CHALLENGE_MIGRATION_INTEGRATION_TEST=1 to enable isolated PostgreSQL migration tests.",
)
@pytest.mark.parametrize(
    ("failure_case", "expected_diagnostic"),
    [
        ("legacy_active", "legacy active authorizations without consent=1"),
        ("inconsistent_owner", "inconsistent project/target/user rows=1"),
        ("unverified_challenge", "authorizations with unverified challenges=1"),
    ],
)
def test_postgresql_scan_migration_preflight_aborts_without_schema_changes(
    isolated_postgres_migration_engine,
    failure_case: str,
    expected_diagnostic: str,
) -> None:
    engine = isolated_postgres_migration_engine
    _apply_parent_revision(engine)
    target_id = uuid4()
    migration_03 = _load_revision("20261129_03")
    migration = _load_revision("20261203_01")

    with engine.begin() as connection:
        _insert_postgres_target(connection, target_id)
        challenge_status = "pending" if failure_case == "unverified_challenge" else "verified"
        challenge_id = _insert_postgres_challenge(
            connection,
            target_id=target_id,
            method="dns_txt",
            status=challenge_status,
        )
        user_id = None
        if failure_case == "inconsistent_owner":
            user_id = _insert_postgres_user(connection)
        _insert_legacy_authorization(
            connection,
            target_id=target_id,
            challenge_id=challenge_id,
            status="active" if failure_case == "legacy_active" else "expired",
            user_id=user_id,
        )
        _run_migration(connection, migration_03, "upgrade")

    with pytest.raises(RuntimeError, match=expected_diagnostic):
        with engine.begin() as connection:
            _run_migration(connection, migration, "upgrade")

    with engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT COUNT(*) FROM information_schema.columns "
                "WHERE table_schema = current_schema() "
                "AND table_name = 'target_authorizations' "
                "AND column_name = 'project_id'"
            )
        ).scalar_one() == 0
        assert connection.execute(
            text("SELECT COUNT(*) FROM target_authorizations")
        ).scalar_one() == 1


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason="Set RUN_CHALLENGE_MIGRATION_INTEGRATION_TEST=1 to enable isolated PostgreSQL migration tests.",
)
def test_postgresql_scan_migration_backfill_triggers_outbox_and_downgrade_guard(
    isolated_postgres_migration_engine,
) -> None:
    engine = isolated_postgres_migration_engine
    _apply_parent_revision(engine)
    migration_03 = _load_revision("20261129_03")
    migration = _load_revision("20261203_01")
    target_id = uuid4()

    with engine.begin() as connection:
        _insert_postgres_target(connection, target_id)
        verified_challenge_id = _insert_postgres_challenge(
            connection,
            target_id=target_id,
            method="dns_txt",
            status="verified",
        )
        pending_challenge_id = _insert_postgres_challenge(
            connection,
            target_id=target_id,
            method="http",
            status="pending",
        )
        authorization_id = _insert_legacy_authorization(
            connection,
            target_id=target_id,
            challenge_id=verified_challenge_id,
            status="expired",
            expires_in_days=120,
        )
        _run_migration(connection, migration_03, "upgrade")
        _run_migration(connection, migration, "upgrade")

        backfilled = connection.execute(
            text(
                """
                SELECT project_id, declaration_accepted, accepted_at, expires_at
                FROM target_authorizations
                WHERE id = :authorization_id
                """
            ),
            {"authorization_id": authorization_id},
        ).one()
        assert backfilled.project_id is not None
        assert backfilled.declaration_accepted is False
        assert (backfilled.expires_at - backfilled.accepted_at).days >= 120

        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(
                    text(
                        "UPDATE verification_challenges SET status = 'failed', "
                        "verified_at = NULL WHERE id = :challenge_id"
                    ),
                    {"challenge_id": verified_challenge_id},
                )

        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(
                    text(
                        """
                        INSERT INTO target_authorizations
                            (id, project_id, target_id, user_id,
                             verified_challenge_id, status, declaration_accepted,
                             hostname, declaration_version, accepted_at, expires_at)
                        SELECT :id, target.project_id, target.id, project.owner_id,
                               :challenge_id, 'expired', FALSE, 'example.com', 1,
                               :accepted_at, :expires_at
                        FROM project_targets AS target
                        JOIN projects AS project ON project.id = target.project_id
                        WHERE target.id = :target_id
                        """
                    ),
                    {
                        "id": uuid4(),
                        "target_id": target_id,
                        "challenge_id": pending_challenge_id,
                        "accepted_at": datetime.now(UTC),
                        "expires_at": datetime.now(UTC) + timedelta(days=1),
                    },
                )

        active_challenge_id = _insert_postgres_challenge(
            connection,
            target_id=target_id,
            method="dns_txt",
            status="verified",
        )
        active_authorization_id = uuid4()
        active_accepted_at = datetime.now(UTC)
        connection.execute(
            text(
                """
                INSERT INTO target_authorizations
                    (id, project_id, target_id, user_id, verified_challenge_id,
                     status, declaration_accepted, hostname, declaration_version,
                     accepted_at, expires_at)
                SELECT :id, target.project_id, target.id, project.owner_id,
                       :challenge_id, 'active', TRUE, 'example.com', 1,
                       :accepted_at, :expires_at
                FROM project_targets AS target
                JOIN projects AS project ON project.id = target.project_id
                WHERE target.id = :target_id
                """
            ),
            {
                "id": active_authorization_id,
                "target_id": target_id,
                "challenge_id": active_challenge_id,
                "accepted_at": active_accepted_at,
                "expires_at": active_accepted_at + timedelta(days=30),
            },
        )

        over_duration_challenge_id = _insert_postgres_challenge(
            connection,
            target_id=target_id,
            method="http",
            status="verified",
        )
        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(
                    text(
                        """
                        INSERT INTO target_authorizations
                            (id, project_id, target_id, user_id,
                             verified_challenge_id, status, declaration_accepted,
                             hostname, declaration_version, accepted_at, expires_at)
                        SELECT :id, target.project_id, target.id, project.owner_id,
                               :challenge_id, 'expired', TRUE, 'example.com', 1,
                               :accepted_at, :expires_at
                        FROM project_targets AS target
                        JOIN projects AS project ON project.id = target.project_id
                        WHERE target.id = :target_id
                        """
                    ),
                    {
                        "id": uuid4(),
                        "target_id": target_id,
                        "challenge_id": over_duration_challenge_id,
                        "accepted_at": active_accepted_at,
                        "expires_at": active_accepted_at + timedelta(days=31),
                    },
                )

        with pytest.raises(DBAPIError):
            with connection.begin_nested():
                connection.execute(
                    text(
                        "UPDATE target_authorizations "
                        "SET declaration_accepted = TRUE "
                        "WHERE id = :authorization_id"
                    ),
                    {"authorization_id": authorization_id},
                )

        scan_id = uuid4()
        connection.execute(
            text(
                """
                INSERT INTO scans
                    (id, project_id, target_id, authorization_id, requested_by_user_id)
                SELECT :scan_id, target.project_id, target.id, ta.id,
                       ta.user_id
                FROM project_targets AS target
                JOIN target_authorizations AS ta
                  ON ta.project_id = target.project_id
                WHERE target.id = :target_id
                  AND ta.id = :authorization_id
                """
            ),
            {
                "scan_id": scan_id,
                "target_id": target_id,
                "authorization_id": active_authorization_id,
            },
        )
        event_id = uuid4()
        connection.execute(
            text(
                """
                INSERT INTO outbox_events
                    (id, scan_id, execution_generation)
                VALUES (:id, :scan_id, 1)
                """
            ),
            {"id": event_id, "scan_id": scan_id},
        )
        with pytest.raises(IntegrityError):
            with connection.begin_nested():
                connection.execute(
                    text(
                        """
                        INSERT INTO outbox_events
                            (id, scan_id, execution_generation)
                        VALUES (:id, :scan_id, 1)
                        """
                    ),
                    {"id": uuid4(), "scan_id": scan_id},
                )

    with engine.begin() as connection:
        with pytest.raises(RuntimeError) as error:
            _run_migration(connection, migration, "downgrade")
        message = str(error.value)
        assert "scans=1" in message
        assert "outbox_events=1" in message
        assert "accepted_consent_authorizations=1" in message
        assert connection.execute(text("SELECT COUNT(*) FROM scans")).scalar_one() == 1
        assert connection.execute(
            text("SELECT COUNT(*) FROM outbox_events")
        ).scalar_one() == 1


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL downgrade concurrency tests."
    ),
)
def test_postgresql_downgrade_guard_blocks_concurrent_scan_insert(
    isolated_postgres_migration_engine,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    engine = isolated_postgres_migration_engine
    _apply_authorization_parent_revision(engine)
    migration = _load_revision("20261203_01")
    with engine.begin() as connection:
        _run_migration(connection, migration, "upgrade")
    migration_ready = Event()
    migration_pid: list[int] = []
    writer_ready = Event()
    writer_pid: list[int] = []

    def run_downgrade() -> None:
        with engine.connect() as connection:
            transaction = connection.begin()
            migration_pid.append(
                connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            migration_ready.set()
            try:
                _run_migration(connection, migration, "downgrade")
                transaction.commit()
            except Exception:
                transaction.rollback()
                raise

    def insert_scan() -> bool:
        with engine.connect() as connection:
            transaction = connection.begin()
            writer_pid.append(
                connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
            )
            writer_ready.set()
            try:
                connection.execute(
                    text(
                        """
                        INSERT INTO scans
                            (id, project_id, target_id, authorization_id,
                             requested_by_user_id)
                        VALUES (:id, :project_id, :target_id, :authorization_id,
                                :user_id)
                        """
                    ),
                    {
                        "id": uuid4(),
                        "project_id": uuid4(),
                        "target_id": uuid4(),
                        "authorization_id": uuid4(),
                        "user_id": uuid4(),
                    },
                )
                transaction.commit()
                return True
            except DBAPIError:
                transaction.rollback()
                return False

    def wait_until_blocked(connection, waiting_pid: int, blocker_pid: int) -> None:
        deadline = monotonic() + 10
        while monotonic() < deadline:
            blocked = connection.execute(
                text(
                    "SELECT :blocker_pid = ANY(pg_blocking_pids(:waiting_pid))"
                ),
                {"waiting_pid": waiting_pid, "blocker_pid": blocker_pid},
            ).scalar_one()
            if blocked:
                return
            sleep(0.05)
        pytest.fail(
            f"PostgreSQL backend {waiting_pid} was not blocked by {blocker_pid}."
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        with engine.connect() as blocker:
            blocker_transaction = blocker.begin()
            blocker_pid = blocker.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()
            blocker.execute(
                text("LOCK TABLE target_authorizations IN ACCESS EXCLUSIVE MODE")
            )

            downgrade_future = executor.submit(run_downgrade)
            assert migration_ready.wait(timeout=10)
            wait_until_blocked(blocker, migration_pid[0], blocker_pid)

            writer_future = executor.submit(insert_scan)
            assert writer_ready.wait(timeout=10)
            wait_until_blocked(blocker, writer_pid[0], migration_pid[0])

            blocker_transaction.commit()

        downgrade_future.result(timeout=30)
        assert writer_future.result(timeout=30) is False

    with engine.connect() as connection:
        assert connection.execute(
            text("SELECT to_regclass('scans') IS NULL")
        ).scalar_one()


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL trigger concurrency tests."
    ),
)
def test_postgresql_authorization_trigger_serializes_both_lock_orders(
    isolated_postgres_migration_engine,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    engine = isolated_postgres_migration_engine
    _apply_authorization_parent_revision(engine)
    migration = _load_revision("20261203_01")
    target_ids = [uuid4(), uuid4()]
    challenge_ids = [uuid4(), uuid4()]

    with engine.begin() as connection:
        for target_id, challenge_id in zip(target_ids, challenge_ids):
            _insert_postgres_target(connection, target_id)
            _insert_postgres_challenge(
                connection,
                target_id=target_id,
                method="dns_txt",
                status="verified",
                challenge_id=challenge_id,
            )
        _run_migration(connection, migration, "upgrade")

    def insert_authorization(connection, target_id: UUID, challenge_id: UUID) -> None:
        now = datetime.now(UTC)
        connection.execute(
            text(
                """
                INSERT INTO target_authorizations
                    (id, project_id, target_id, user_id,
                     verified_challenge_id, status, declaration_accepted,
                     hostname, declaration_version, accepted_at, expires_at)
                SELECT :id, target.project_id, target.id, project.owner_id,
                       :challenge_id, 'expired', FALSE, 'example.com', 1,
                       :accepted_at, :expires_at
                FROM project_targets AS target
                JOIN projects AS project ON project.id = target.project_id
                WHERE target.id = :target_id
                """
            ),
            {
                "id": uuid4(),
                "target_id": target_id,
                "challenge_id": challenge_id,
                "accepted_at": now,
                "expires_at": now + timedelta(days=1),
            },
        )

    # Authorization holds the challenge lock first; a concurrent downgrade
    # must wait and then observe the committed authorization.
    backend_pid_ready = Event()
    worker_backend_pid: list[int] = []

    def downgrade_after_authorization() -> bool:
        try:
            with engine.connect() as connection:
                transaction = connection.begin()
                worker_backend_pid.append(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                backend_pid_ready.set()
                connection.execute(
                    text(
                        "UPDATE verification_challenges SET status = 'failed', "
                        "verified_at = NULL WHERE id = :challenge_id"
                    ),
                    {"challenge_id": challenge_ids[0]},
                )
                transaction.commit()
        except DBAPIError:
            return False
        return True

    def wait_until_worker_is_blocked(connection) -> None:
        deadline = monotonic() + 5
        while monotonic() < deadline:
            blocked = connection.execute(
                text("SELECT cardinality(pg_blocking_pids(:backend_pid)) > 0"),
                {"backend_pid": worker_backend_pid[0]},
            ).scalar_one()
            if blocked:
                return
            sleep(0.05)
        pytest.fail("Concurrent PostgreSQL operation did not block on the challenge row.")

    with ThreadPoolExecutor(max_workers=1) as executor:
        with engine.connect() as connection:
            transaction = connection.begin()
            connection.execute(
                text(
                    "SELECT id FROM verification_challenges "
                    "WHERE id = :challenge_id FOR UPDATE"
                ),
                {"challenge_id": challenge_ids[0]},
            )
            future = executor.submit(downgrade_after_authorization)
            assert backend_pid_ready.wait(timeout=5)
            insert_authorization(connection, target_ids[0], challenge_ids[0])
            wait_until_worker_is_blocked(connection)
            transaction.commit()
        assert future.result(timeout=15) is False

    # A downgrade holding the challenge lock first must make the subsequent
    # authorization insert fail after it resumes.
    backend_pid_ready = Event()
    worker_backend_pid.clear()

    def authorize_after_downgrade() -> bool:
        try:
            with engine.connect() as connection:
                transaction = connection.begin()
                worker_backend_pid.append(
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                backend_pid_ready.set()
                insert_authorization(connection, target_ids[1], challenge_ids[1])
                transaction.commit()
        except DBAPIError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=1) as executor:
        with engine.connect() as connection:
            transaction = connection.begin()
            connection.execute(
                text(
                    "SELECT id FROM verification_challenges "
                    "WHERE id = :challenge_id FOR UPDATE"
                ),
                {"challenge_id": challenge_ids[1]},
            )
            connection.execute(
                text(
                    "UPDATE verification_challenges SET status = 'failed', "
                    "verified_at = NULL WHERE id = :challenge_id"
                ),
                {"challenge_id": challenge_ids[1]},
            )
            future = executor.submit(authorize_after_downgrade)
            assert backend_pid_ready.wait(timeout=5)
            wait_until_worker_is_blocked(connection)
            transaction.commit()
        assert future.result(timeout=15) is False


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason="Set RUN_CHALLENGE_MIGRATION_INTEGRATION_TEST=1 to enable isolated PostgreSQL migration tests.",
)
def test_postgresql_actual_upgrade_uniqueness_and_downgrade(
    isolated_postgres_migration_engine,
) -> None:
    _apply_parent_revision(isolated_postgres_migration_engine)
    migration = _load_migration_module()
    target_id = uuid4()

    with isolated_postgres_migration_engine.begin() as connection:
        _insert_postgres_target(connection, target_id)
        _run_migration(connection, migration, "upgrade")
        assert _index_exists(connection)
        index_definition = connection.execute(
            text(
                """
                SELECT indexdef
                FROM pg_indexes
                WHERE schemaname = current_schema()
                  AND indexname = :index_name
                """
            ),
            {"index_name": PENDING_INDEX_NAME},
        ).scalar_one()
        assert "UNIQUE INDEX" in index_definition.upper()
        assert "TARGET_ID, METHOD" in index_definition.upper()
        assert "STATUS" in index_definition.upper()

        dns_id = _insert_postgres_challenge(
            connection, target_id=target_id, method="dns_txt"
        )
        with pytest.raises(IntegrityError):
            with connection.begin_nested():
                _insert_postgres_challenge(
                    connection, target_id=target_id, method="dns_txt"
                )

        http_id = _insert_postgres_challenge(
            connection, target_id=target_id, method="http"
        )
        with pytest.raises(IntegrityError):
            with connection.begin_nested():
                _insert_postgres_challenge(
                    connection, target_id=target_id, method="http"
                )

        historical_ids = [
            _insert_postgres_challenge(
                connection, target_id=target_id, method="dns_txt", status=status
            )
            for status in ("verified", "failed", "expired", "cancelled")
        ]
        before_downgrade = connection.execute(
            text(
                """
                SELECT id, target_id, method, status, attempt_count,
                       expires_at, verified_at, created_at
                FROM verification_challenges
                ORDER BY id
                """
            )
        ).all()
        assert {dns_id, http_id, *historical_ids} == {
            row.id for row in before_downgrade
        }

    with isolated_postgres_migration_engine.begin() as connection:
        _run_migration(connection, migration, "downgrade")
        assert not _index_exists(connection)
        rows_after_downgrade = connection.execute(
            text(
                """
                SELECT id, target_id, method, status, attempt_count,
                       expires_at, verified_at, created_at
                FROM verification_challenges
                ORDER BY id
                """
            )
        ).all()
        assert rows_after_downgrade == before_downgrade
        assert connection.execute(
            text(
                """
                SELECT to_regclass('project_targets') IS NOT NULL
                   AND to_regclass('verification_challenges') IS NOT NULL
                """
            )
        ).scalar_one()


@pytest.mark.skipif(
    not RUN_POSTGRES,
    reason="Set RUN_CHALLENGE_MIGRATION_INTEGRATION_TEST=1 to enable isolated PostgreSQL migration tests.",
)
def test_postgresql_actual_migration_duplicate_preflight_preserves_records(
    isolated_postgres_migration_engine,
) -> None:
    _apply_parent_revision(isolated_postgres_migration_engine)
    target_id = uuid4()
    with isolated_postgres_migration_engine.begin() as connection:
        _insert_postgres_target(connection, target_id)
        _insert_postgres_challenge(
            connection, target_id=target_id, method="dns_txt", status="pending"
        )
        _insert_postgres_challenge(
            connection, target_id=target_id, method="dns_txt", status="pending"
        )

    with isolated_postgres_migration_engine.connect() as connection:
        before = connection.execute(
            text(
                """
                SELECT id, target_id, method, status, attempt_count,
                       expires_at, verified_at, created_at
                FROM verification_challenges
                ORDER BY id
                """
            )
        ).all()

    migration = _load_migration_module()
    with pytest.raises(RuntimeError) as error:
        with isolated_postgres_migration_engine.begin() as connection:
            _run_migration(connection, migration, "upgrade")

    diagnostic = str(error.value)
    assert str(target_id) in diagnostic
    assert "dns_txt" in diagnostic
    assert "count=2" in diagnostic


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL challenge concurrency tests."
    ),
)
def test_postgresql_concurrent_creation_cannot_bypass_rolling_limit(
    isolated_postgres_migration_engine,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    Base.metadata.create_all(isolated_postgres_migration_engine)
    with isolated_postgres_migration_engine.connect() as connection:
        assert _index_exists(connection)

    factory = sessionmaker(
        bind=isolated_postgres_migration_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    with factory() as session:
        user = User(
            email=f"challenge-concurrency-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(user)
        session.flush()
        project = Project(
            owner_id=user.id,
            name="Challenge concurrency test",
            description=None,
            target_url="https://example.com",
        )
        session.add(project)
        session.flush()
        target = ProjectTarget(
            project_id=project.id,
            hostname="example.com",
        )
        session.add(target)
        session.flush(        )

        now = datetime.now(UTC)
        seeded_challenges = [
            VerificationChallenge(
                id=uuid4(),
                target_id=target.id,
                method="dns_txt",
                token_hash=uuid4().bytes * 2,
                status=status,
                attempt_count=0,
                expires_at=now + timedelta(minutes=30),
                verified_at=None,
                created_at=now - timedelta(minutes=1),
            )
            for status in ("cancelled", "failed", "expired", "cancelled")
        ]
        seeded_ids = {challenge.id for challenge in seeded_challenges}
        session.add_all(seeded_challenges)
        project_id = project.id
        target_id = target.id
        user_id = user.id
        session.commit()

    start_barrier = Barrier(2)

    def attempt_creation() -> str:
        with factory() as session:
            start_barrier.wait(timeout=10)
            try:
                create_challenge(
                    session,
                    project_id,
                    target_id,
                    user_id,
                    "http",
                )
            except ChallengeCreationLimitError:
                return "limited"
            return "created"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: attempt_creation(), range(2)))

    assert sorted(results) == ["created", "limited"]

    with factory() as session:
        recent_count = session.scalar(
            select(func.count())
            .select_from(VerificationChallenge)
            .where(
                VerificationChallenge.target_id == target_id,
                VerificationChallenge.created_at
                >= datetime.now(UTC) - timedelta(minutes=30),
            )
        )
    assert recent_count == 5
    with factory() as session:
        recent_challenges = session.scalars(
            select(VerificationChallenge).where(
                VerificationChallenge.target_id == target_id,
                VerificationChallenge.created_at
                >= datetime.now(UTC) - timedelta(minutes=30),
            )
        ).all()
    assert seeded_ids <= {challenge.id for challenge in recent_challenges}
    assert [
        challenge for challenge in recent_challenges
        if challenge.method == "http" and challenge.status == "pending"
    ]


def _seed_postgres_verification_challenge(
    engine,
    *,
    attempt_count: int = 0,
):
    Base.metadata.create_all(engine)
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with factory() as session:
        user = User(
            email=f"verify-concurrency-{uuid4().hex}@example.com",
            password_hash="test-password-hash",
            is_active=True,
        )
        session.add(user)
        session.flush()
        project = Project(
            owner_id=user.id,
            name="Verification concurrency test",
            description=None,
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
            status="pending",
            attempt_count=attempt_count,
            expires_at=datetime.now(UTC) + timedelta(minutes=30),
            verified_at=None,
            created_at=datetime.now(UTC),
        )
        session.add(challenge)
        session.commit()
        return factory, project.id, target.id, challenge.id, user.id


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL challenge concurrency tests."
    ),
)
def test_postgresql_concurrent_invalid_verifications_cannot_exceed_attempt_limit(
    isolated_postgres_migration_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    factory, project_id, target_id, challenge_id, user_id = (
        _seed_postgres_verification_challenge(
            isolated_postgres_migration_engine,
            attempt_count=4,
        )
    )
    verification_barrier = Barrier(2)

    def return_invalid_after_both_start(**kwargs):
        verification_barrier.wait(timeout=10)
        return challenge_service.InvalidProof()

    monkeypatch.setattr(
        challenge_service,
        "verify_dns_txt_proof",
        return_invalid_after_both_start,
    )

    def attempt_verification() -> str:
        with factory() as session:
            try:
                challenge = verify_challenge(
                    session,
                    project_id,
                    target_id,
                    challenge_id,
                    user_id,
                )
                return challenge.status
            except ChallengeNotVerifiableError:
                return "terminal"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: attempt_verification(), range(2)))

    assert sorted(results) == ["failed", "terminal"]
    with factory() as session:
        challenge = session.get(VerificationChallenge, challenge_id)
        assert challenge is not None
        assert challenge.status == "failed"
        assert challenge.attempt_count == 5


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL challenge concurrency tests."
    ),
)
def test_postgresql_cancellation_wins_over_in_flight_verification(
    isolated_postgres_migration_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    factory, project_id, target_id, challenge_id, user_id = (
        _seed_postgres_verification_challenge(
            isolated_postgres_migration_engine,
        )
    )
    network_started = Event()
    allow_network_result = Event()

    def return_valid_after_release(**kwargs):
        network_started.set()
        if not allow_network_result.wait(timeout=10):
            raise TimeoutError("test synchronization timed out")
        return challenge_service.ValidProof()

    monkeypatch.setattr(
        challenge_service,
        "verify_dns_txt_proof",
        return_valid_after_release,
    )

    def attempt_verification() -> str:
        with factory() as session:
            try:
                verify_challenge(
                    session,
                    project_id,
                    target_id,
                    challenge_id,
                    user_id,
                )
                return "verified"
            except ChallengeNotVerifiableError:
                return "terminal"

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(attempt_verification)
        assert network_started.wait(timeout=10)
        with factory() as session:
            cancelled = cancel_challenge(
                session,
                project_id,
                target_id,
                challenge_id,
                user_id,
            )
            assert cancelled.status == "cancelled"
        allow_network_result.set()
        assert future.result(timeout=10) == "terminal"

    with factory() as session:
        challenge = session.get(VerificationChallenge, challenge_id)
        assert challenge is not None
        assert challenge.status == "cancelled"
        assert challenge.attempt_count == 0


def _run_postgresql_valid_invalid_proof_race(
    engine,
    monkeypatch: pytest.MonkeyPatch,
    *,
    winner: str,
) -> VerificationChallenge:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Event, local

    factory, project_id, target_id, challenge_id, user_id = (
        _seed_postgres_verification_challenge(engine, attempt_count=4)
    )
    verifications_ready = Barrier(2)
    winner_committed = Event()
    request_context = local()
    original_finalize = challenge_service._finalize_verification

    def fake_dns_verification(**kwargs):
        assert request_context.session.in_transaction() is False
        verifications_ready.wait(timeout=10)
        if request_context.role == winner:
            return (
                challenge_service.ValidProof()
                if winner == "valid"
                else challenge_service.InvalidProof()
            )
        return (
            challenge_service.InvalidProof()
            if winner == "valid"
            else challenge_service.ValidProof()
        )

    def ordered_finalize(session, *args, **kwargs):
        role = request_context.role
        if role != winner and not winner_committed.wait(timeout=10):
            raise TimeoutError("winning verification did not commit in time")

        result = original_finalize(
            session,
            *args,
            **kwargs,
        )
        if role == winner:
            winner_committed.set()
        return result

    monkeypatch.setattr(
        challenge_service,
        "verify_dns_txt_proof",
        fake_dns_verification,
    )
    monkeypatch.setattr(
        challenge_service,
        "_finalize_verification",
        ordered_finalize,
    )

    def verify_as(role: str) -> str:
        with factory() as session:
            request_context.role = role
            request_context.session = session
            try:
                challenge = verify_challenge(
                    session,
                    project_id,
                    target_id,
                    challenge_id,
                    user_id,
                )
                return challenge.status
            except ChallengeNotVerifiableError:
                return "terminal"

    with ThreadPoolExecutor(max_workers=2) as executor:
        valid_future = executor.submit(verify_as, "valid")
        invalid_future = executor.submit(verify_as, "invalid")
        try:
            valid_result = valid_future.result(timeout=15)
            invalid_result = invalid_future.result(timeout=15)
        finally:
            winner_committed.set()

    expected_winner_result = "verified" if winner == "valid" else "failed"
    expected_valid_result = expected_winner_result if winner == "valid" else "terminal"
    expected_invalid_result = expected_winner_result if winner == "invalid" else "terminal"
    assert valid_result == expected_valid_result
    assert invalid_result == expected_invalid_result

    with factory() as session:
        challenge = session.get(VerificationChallenge, challenge_id)
        assert challenge is not None
        return challenge


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL challenge concurrency tests."
    ),
)
def test_postgresql_valid_proof_wins_race_with_fifth_invalid_proof(
    isolated_postgres_migration_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    challenge = _run_postgresql_valid_invalid_proof_race(
        isolated_postgres_migration_engine,
        monkeypatch,
        winner="valid",
    )

    assert challenge.status == "verified"
    assert challenge.attempt_count == 4
    assert challenge.verified_at is not None


@pytest.mark.skipif(
    not RUN_CHALLENGE_CONCURRENCY,
    reason=(
        "Set RUN_CHALLENGE_CONCURRENCY_INTEGRATION_TEST=1 to enable "
        "isolated PostgreSQL challenge concurrency tests."
    ),
)
def test_postgresql_fifth_invalid_proof_wins_race_with_valid_proof(
    isolated_postgres_migration_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    challenge = _run_postgresql_valid_invalid_proof_race(
        isolated_postgres_migration_engine,
        monkeypatch,
        winner="invalid",
    )

    assert challenge.status == "failed"
    assert challenge.attempt_count == 5
    assert challenge.verified_at is None
