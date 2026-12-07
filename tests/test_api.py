import logging
import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import AnyHttpUrl, ValidationError

from backend.app.config import Settings
from backend.app.main import app, create_app


@pytest.fixture(autouse=True)
def clear_app_environment(monkeypatch):
    setting_names = {field.upper() for field in Settings.model_fields}
    for name in tuple(os.environ):
        if name.upper() in setting_names:
            monkeypatch.delenv(name)


@pytest.fixture
def client():
    with TestClient(create_app(Settings(_env_file=None))) as test_client:
        yield test_client


def test_application_import():
    assert isinstance(app, FastAPI)


def test_default_settings():
    settings = Settings(_env_file=None)

    assert settings.app_name == "LaunchShield AI"
    assert settings.app_version == "0.1.0"
    assert settings.app_env == "development"
    assert settings.backend_host == "127.0.0.1"
    assert settings.backend_port == 8000
    assert settings.database_url == "sqlite:///./launchshield.db"
    assert str(settings.frontend_origin).removesuffix("/") == "http://127.0.0.1:5173"


def test_environment_overrides_dotenv_and_defaults(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("APP_NAME=File name\nAPP_ENV=testing\nBACKEND_PORT=8001\n", encoding="utf-8")
    monkeypatch.setenv("APP_NAME", "Override name")
    monkeypatch.setenv("BACKEND_PORT", "9000")
    monkeypatch.setenv("FRONTEND_ORIGIN", "https://ui.example.test")

    settings = Settings(_env_file=env_file)

    assert settings.app_name == "Override name"
    assert settings.app_env == "testing"
    assert settings.backend_port == 9000
    assert str(settings.frontend_origin).removesuffix("/") == "https://ui.example.test"


def test_default_dotenv_path_is_relative_to_repository(monkeypatch, tmp_path):
    repository = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(tmp_path)

    assert Settings.model_config["env_file"] == repository / ".env"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("APP_ENV", "unknown"),
        ("BACKEND_PORT", "0"),
        ("BACKEND_PORT", "65536"),
        ("BACKEND_PORT", "not-a-port"),
        ("BACKEND_HOST", "0.0.0.0"),
        ("FRONTEND_ORIGIN", "*"),
        ("FRONTEND_ORIGIN", "ftp://localhost:5173"),
        ("FRONTEND_ORIGIN", "http://localhost:65536"),
        ("FRONTEND_ORIGIN", "http://localhost:5173/a/.."),
        ("FRONTEND_ORIGIN", "http://localhost:5173?"),
        ("FRONTEND_ORIGIN", "http://localhost:5173#"),
    ],
)
def test_invalid_settings_are_rejected(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_credentials_are_hidden_in_origin_validation_errors(monkeypatch):
    password = "test-password"
    monkeypatch.setenv("FRONTEND_ORIGIN", f"https://user:{password}@ui.example.test")

    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None)

    assert password not in str(error.value)


def test_parsed_frontend_origin_cannot_include_a_path():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, frontend_origin=AnyHttpUrl("https://ui.example.test/path"))


def test_application_information(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "name": "LaunchShield AI",
        "version": "0.1.0",
        "description": client.app.description,
    }
    assert "pre-launch security auditing" in response.json()["description"]


def test_health(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "LaunchShield AI",
        "version": "0.1.0",
        "environment": "development",
    }


@pytest.mark.parametrize(("path", "marker"), [("/docs", "Swagger UI"), ("/redoc", "ReDoc")])
def test_documentation_pages(client, path, marker):
    response = client.get(path)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert marker in response.text


def test_openapi_schema_matches_the_routes(client):
    response = client.get("/openapi.json")

    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["version"] == "0.1.0"
    assert set(schema["paths"]) == {"/", "/api/health"}
    for path, model in [("/", "ApplicationInfo"), ("/api/health", "HealthResponse")]:
        route = schema["paths"][path]["get"]
        assert route["description"]
        responses = route["responses"]
        success = responses["200"]["content"]["application/json"]
        server_error = responses["500"]["content"]["application/json"]
        assert success["schema"]["$ref"] == f"#/components/schemas/{model}"
        assert server_error["example"] == {"detail": "Internal server error"}


def test_unknown_route(client):
    assert client.get("/missing").status_code == 404


def test_unsupported_method_preserves_allow_header(client):
    response = client.post("/api/health")

    assert response.status_code == 405
    assert "GET" in response.headers["allow"]


def test_request_validation_retains_422():
    application = create_app(Settings(_env_file=None))

    @application.get("/test-validation")
    def validated_route(quantity: int):
        return {"quantity": quantity}

    with TestClient(application) as client:
        response = client.get("/test-validation", params={"quantity": "not-an-int"})

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["query", "quantity"]


@pytest.mark.parametrize("origin", ["http://127.0.0.1:5173", "http://localhost:5173"])
def test_development_origins_are_permitted(client, origin):
    response = client.get("/api/health", headers={"Origin": origin})
    preflight = client.options(
        "/api/health", headers={"Origin": origin, "Access-Control-Request-Method": "GET"}
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == origin
    assert preflight.headers["access-control-allow-methods"] == "GET"
    assert "access-control-allow-credentials" not in preflight.headers


def test_unauthorized_origin_is_rejected(client):
    origin = "https://other.example.test"
    response = client.get("/api/health", headers={"Origin": origin})
    preflight = client.options(
        "/api/health", headers={"Origin": origin, "Access-Control-Request-Method": "GET"}
    )

    assert response.status_code == 200
    assert preflight.status_code == 400
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-origin" not in preflight.headers


@pytest.mark.parametrize(
    "preflight_headers",
    [{"Access-Control-Request-Method": "POST"}, {"Access-Control-Request-Headers": "Authorization"}],
)
def test_preflight_rejects_unneeded_methods_and_headers(client, preflight_headers):
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
            **preflight_headers,
        },
    )

    assert response.status_code == 400


@pytest.mark.parametrize("environment", ["development", "production"])
def test_configured_origin_and_environment_behavior(environment):
    configured = "https://ui.example.test"
    application = create_app(
        Settings(
            _env_file=None,
            app_name="Custom name",
            app_env=environment,
            frontend_origin=AnyHttpUrl(f"{configured}/"),
        )
    )

    with TestClient(application) as client:
        response = client.get("/api/health", headers={"Origin": configured})
        assert response.headers["access-control-allow-origin"] == configured
        assert response.json()["service"] == "Custom name"
        assert response.json()["environment"] == environment

        for origin in ("http://127.0.0.1:5173", "http://localhost:5173"):
            response = client.get("/api/health", headers={"Origin": origin})
            expected = origin if environment == "development" else None
            assert response.headers.get("access-control-allow-origin") == expected


def test_unexpected_error_is_generic_and_safe_to_log(caplog):
    sensitive = "test-secret-value"
    application = create_app(Settings(_env_file=None))

    @application.get("/test-error")
    def failing_route():
        raise RuntimeError(sensitive)

    origin = "http://127.0.0.1:5173"
    with TestClient(application) as client, caplog.at_level(logging.ERROR):
        response = client.get("/test-error", headers={"Origin": origin})

    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    assert response.headers["access-control-allow-origin"] == origin
    assert sensitive not in response.text
    assert sensitive not in caplog.text
    assert "Unexpected error while handling an API request" in caplog.messages
    assert not any(record.exc_info for record in caplog.records)


def test_startup_and_routes_do_not_create_a_database(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    configured_database = tmp_path / "configured.db"
    application = create_app(
        Settings(_env_file=None, database_url=f"sqlite:///{configured_database.as_posix()}")
    )

    with TestClient(application) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/health").status_code == 200

    assert list(tmp_path.iterdir()) == []
