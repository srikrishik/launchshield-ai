import importlib
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
from celery import Celery
from kombu.exceptions import OperationalError
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings

BACKEND_DIR = Path(__file__).resolve().parents[1]
CELERY_MODULE = "app.workers.celery_app"
TEST_REDIS_URL = "redis://test-user:test-password@redis.example.com:6379/0"


@pytest.fixture
def celery_module(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("LAUNCHSHIELD_REDIS_URL", raising=False)
    monkeypatch.setenv("REDIS_URL", TEST_REDIS_URL)
    from app.core.config import get_settings

    get_settings.cache_clear()
    sys.modules.pop(CELERY_MODULE, None)
    module = importlib.import_module(CELERY_MODULE)
    yield module
    sys.modules.pop(CELERY_MODULE, None)
    get_settings.cache_clear()


def test_celery_app_has_broker_only_json_configuration(celery_module) -> None:
    app: Celery = celery_module.celery_app

    assert app.conf.broker_url == TEST_REDIS_URL
    assert app.conf.result_backend is None
    assert app.conf.task_ignore_result is True
    assert app.conf.task_serializer == "json"
    assert app.conf.accept_content == ("json",)
    assert app.conf.result_serializer == "json"
    assert app.conf.worker_concurrency == 1
    assert app.conf.worker_prefetch_multiplier == 1
    assert app.conf.task_acks_late is True
    assert app.conf.task_reject_on_worker_lost is True
    assert app.conf.broker_connection_retry_on_startup is True
    assert app.conf.broker_connection_max_retries == 5
    assert app.conf.broker_connection_timeout == 5
    assert "visibility_timeout" not in app.conf.broker_transport_options
    assert app.tasks.keys() >= {"celery.chord", "celery.group"}
    assert not any(name.startswith("scan.") for name in app.tasks)


def test_importing_celery_app_does_not_connect_to_redis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connect = Mock(side_effect=AssertionError("Broker connection attempted."))
    monkeypatch.setattr("kombu.Connection.connect", connect)

    from app.core.config import get_settings

    monkeypatch.setenv("REDIS_URL", TEST_REDIS_URL)
    get_settings.cache_clear()
    sys.modules.pop(CELERY_MODULE, None)

    importlib.import_module(CELERY_MODULE)

    connect.assert_not_called()
    sys.modules.pop(CELERY_MODULE, None)
    get_settings.cache_clear()


def test_missing_redis_fails_before_constructing_celery(
    celery_module,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(celery_module, "Celery", Mock())
    settings = Settings(_env_file=None, REDIS_URL=None)

    with pytest.raises(celery_module.CeleryConfigurationError) as error:
        celery_module.create_celery_app(settings)

    assert "REDIS_URL is required" in str(error.value)
    assert "test-password" not in str(error.value)
    celery_module.Celery.assert_not_called()


def test_celery_cli_import_fails_without_redis_without_fallback() -> None:
    environment = os.environ.copy()
    environment.pop("REDIS_URL", None)
    environment.pop("LAUNCHSHIELD_REDIS_URL", None)
    isolated_import = (
        "import os\n"
        "from app.core.config import Settings\n"
        "assert 'REDIS_URL' not in os.environ\n"
        "assert 'LAUNCHSHIELD_REDIS_URL' not in os.environ\n"
        "Settings.model_config['env_file'] = None\n"
        "import app.workers.celery_app\n"
    )

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            isolated_import,
        ],
        cwd=BACKEND_DIR,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "REDIS_URL is required to start the Celery worker." in result.stderr
    assert "amqp://" not in result.stderr
    assert "test-password" not in result.stderr


def test_kombu_retry_loop_is_bounded_and_redacted(
    celery_module,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test Kombu retries directly; this does not start a Celery worker."""
    app: Celery = celery_module.celery_app
    assert app.conf.broker_connection_retry is True
    assert app.conf.broker_connection_retry_on_startup is True
    assert app.conf.broker_connection_max_retries == 5
    assert app.conf.broker_connection_timeout == 5

    connection = celery_module.celery_app.connection()
    connect = Mock(side_effect=RedisConnectionError("simulated broker unavailable"))
    connection._connection_factory = connect

    with pytest.raises(OperationalError):
        connection.ensure_connection(
            max_retries=app.conf.broker_connection_max_retries,
            interval_start=0,
            interval_step=0,
            interval_max=0,
        )

    assert connect.call_count == 6
    assert TEST_REDIS_URL not in caplog.text
    assert "test-password" not in caplog.text
