from celery import Celery
from pydantic import SecretStr

from app.core.config import Settings, get_settings


class CeleryConfigurationError(RuntimeError):
    """Raised when the Celery worker lacks its required broker configuration."""


def create_celery_app(settings: Settings | None = None) -> Celery:
    worker_settings = settings or get_settings()
    redis_url: SecretStr | None = worker_settings.redis_url
    if redis_url is None:
        raise CeleryConfigurationError(
            "REDIS_URL is required to start the Celery worker."
        ) from None

    app = Celery(
        "launchshield",
        broker=redis_url.get_secret_value(),
        backend=None,
    )
    app.conf.update(
        result_backend=None,
        task_ignore_result=True,
        task_serializer="json",
        accept_content=("json",),
        result_serializer="json",
        worker_concurrency=1,
        worker_prefetch_multiplier=1,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        broker_connection_retry=True,
        broker_connection_retry_on_startup=True,
        broker_connection_max_retries=5,
        broker_connection_timeout=5,
    )
    return app


celery_app = create_celery_app()
