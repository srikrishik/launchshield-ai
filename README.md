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
| `tests/` | Planned Python tests using pytest and HTTPX |
| `requirements.txt` | Pinned direct Python dependencies |
| `.env.example` | Local configuration examples for future backend use |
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

## Run the frontend

From the repository root on Windows, run:

```cmd
cd frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`. Use `npm.cmd run lint` to lint and `npm.cmd run build` to generate the production bundle in `frontend/dist/`. On macOS or Linux, use `npm` for the same commands.

## Development status

LaunchShield AI is under development. The Phase 1 scaffold provides a starter frontend and a Python environment setup. Backend routes, scanner integrations, AI explanations, and report generation are planned for later phases.

Assess only sites, repositories, and files that you own or have explicit permission to assess. Scan results can help prioritize fixes. They cannot guarantee that an application is secure.
