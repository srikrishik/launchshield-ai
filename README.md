# LaunchShield AI

LaunchShield AI is a pre-launch security auditing project for Homongo Hack Days. It aims to help developers identify security issues, understand their impact, and prioritize remediation before releasing an application.

## MVP objectives

- Assess authorized web targets with OWASP ZAP Baseline and inspect approved project files with OSV-Scanner and Gitleaks.
- Normalize and store findings with scanner provenance and severity. Redact secrets before storing or displaying findings.
- Present scan history, findings, AI-assisted remediation guidance, and downloadable HTML reports.

## Stack and project structure

| Location | Purpose |
| --- | --- |
| `backend/` | Python 3.13 backend foundation for FastAPI, Uvicorn, Pydantic, SQLAlchemy, and SQLite |
| `frontend/` | React and Vite in JavaScript, with Tailwind CSS |
| `tests/` | Backend tests using pytest and HTTPX |
| `requirements.txt` | Pinned direct Python dependencies |
| `.env.example` | Optional local backend configuration |
| `AGENTS.md` | Approved scope, security requirements, and development phases |

## Prerequisites

- Python 3.13 with `venv` and pip
- Node.js 24 and npm
- Git

## Set up the Python environment

From the repository root in Windows CMD with the Python launcher available, run:

```cmd
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip check
```

On macOS or Linux, run:

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
```

If the Windows Python launcher is unavailable, run the first command with your Python 3.13 executable instead of `py -3.13`.

## Run the backend

From the repository root in Windows CMD, run:

```cmd
.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

On macOS or Linux, run:

```sh
.venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

- Backend information at `http://127.0.0.1:8000/`
- Process health at `http://127.0.0.1:8000/api/health`
- Swagger UI at `http://127.0.0.1:8000/docs`
- ReDoc at `http://127.0.0.1:8000/redoc`

The documentation pages load their frontend assets from external CDNs. The OpenAPI schema is available directly at `http://127.0.0.1:8000/openapi.json`.

The backend runs with development defaults. Use environment variables or an optional `.env` file at the repository root to override settings. See `.env.example` for the variable names. Environment variables take precedence, and `APP_ENV` accepts `development`, `testing`, or `production`. Keep the Uvicorn listener on loopback during development.

Run the backend tests from the repository root:

```cmd
.venv\Scripts\python.exe -m pytest -q
```

On macOS or Linux, use `.venv/bin/python -m pytest -q`.

## Run the frontend

From the repository root on Windows, run:

```cmd
cd frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`. Use `npm.cmd run lint` to lint and `npm.cmd run build` to generate the production bundle in `frontend/dist/`. On macOS or Linux, use `npm` for the same commands.

## Development status

LaunchShield AI is under development. Phase 2 provides a FastAPI foundation with application information, a process health check, and API documentation alongside the starter frontend. Database access, scanner integrations, the AI assistant, and report generation are planned for later phases.

Assess only sites, repositories, and files that you own or have explicit permission to assess. Scan results can help prioritize fixes. They cannot guarantee that an application is secure.
