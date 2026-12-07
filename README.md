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

## Initialize the local database

LaunchShield AI stores scans and their vulnerability findings in SQLite. The default `DATABASE_URL=sqlite:///./launchshield.db` resolves to `launchshield.db` at the repository root. Configure `DATABASE_URL` in the environment or the optional root `.env` to use a different local SQLite file. Database files inside the repository require a `.db`, `.sqlite`, or `.sqlite3` suffix so Git ignores the database and its SQLite sidecars.

From the repository root in Windows CMD, run:

```cmd
.venv\Scripts\python.exe -m backend.app.database
```

On macOS or Linux, run:

```sh
.venv/bin/python -m backend.app.database
```

SQLAlchemy's `create_all` creates missing tables and preserves existing rows. Schema changes to existing tables require a separate migration process. API startup and the process health check are independent of SQLite.

A scan stores the selected scanners, applicable target identifiers, status, and UTC timestamps. Each vulnerability belongs to one scan and records its scanner, normalized and original severity, and any scanner-provided remediation. Deleting a scan also deletes its findings. Callers must sanitize target references, findings, and error summaries before persistence. The schemas validate structure, and scanner-specific secret redaction must be implemented and tested before actual Gitleaks findings are stored.

The complete backend test command above includes the database and schema tests. Those tests use temporary SQLite files.

## Run the frontend

From the repository root on Windows, run:

```cmd
cd frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`. Use `npm.cmd run lint` to lint and `npm.cmd run build` to generate the production bundle in `frontend/dist/`. On macOS or Linux, use `npm` for the same commands.

## Development status

LaunchShield AI is under development. Phase 3 adds the SQLite data layer, scan and vulnerability models, and validation schemas alongside the FastAPI foundation and starter frontend. Scanner integrations, scan orchestration, AI explanations, dashboards, and reports are planned for later phases.

Assess only sites, repositories, and files that you own or have explicit permission to assess. Scan results can help prioritize fixes. They cannot guarantee that an application is secure.
