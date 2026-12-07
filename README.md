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

## Verify native ZAP on the local demonstration

Phase 4A uses native OWASP ZAP 2.17.1 with 64-bit Java. The supported installation bundles Automation Framework 0.62.0, Network 0.33.0, Passive Scanner 0.6.0, Passive Scan Rules 79, Report Generation 0.46.0, and OAST 0.26.0. The integration checks these versions because it relies on the installed Requestor, listener configuration, and report format. The passive plan has no OAST jobs or callback targets.

From Windows CMD at the repository root, set the absolute paths for your installation. These example paths use a common Windows installation layout:

```cmd
set "ZAP_ENABLED=true"
set "ZAP_JAVA_PATH=%ProgramFiles%\Java\jdk-25\bin\java.exe"
set "ZAP_JAR_PATH=%ProgramFiles%\ZAP\Zed Attack Proxy\zap-2.17.1.jar"
.venv\Scripts\python.exe -B -m backend.app.services.zap_scanner --check-plan
.venv\Scripts\python.exe -B -m backend.app.services.zap_scanner --demo
```

The scanner is off by default. `ZAP_TIMEOUT_SECONDS` defaults to 120 seconds and `ZAP_MAX_HEAP_MB` to 512 MiB. The runner binds ZAP's proxy and built-in callback listeners to loopback, disables API mode on the proxy, and provides a per-run API key as a fallback. Native execution lacks a network isolation boundary. The timeout and heap settings do not impose operating-system resource limits.

The Java subprocess environment is limited to `SystemRoot` and private run-directory values for `TEMP` and `TMP` on Windows, or `TMPDIR` on other platforms. This keeps application secrets and inherited Java and proxy overrides out of the scanner process.

The harness binds to `127.0.0.1` on an assigned port and serves two fixed GET responses. It has no redirects, external resources, authentication, or state-changing actions. The scanner takes its complete target scope from this harness. Arbitrary external sites, LAN targets, and existing loopback services are outside the supported scope.

The generated plan passes `-autocheck` before execution. It configures passive rules, requests the two exact pages, waits for the passive queue, and writes a Traditional JSON report. The scanner requires evidence of both requests and a report scoped to the current site before it reports completion. Native exit code `0` indicates a plan without errors or warnings, `1` indicates plan errors, and `2` indicates plan warnings. A warning or truncated set of findings produces a partial result when the report and request evidence are valid.

The overall timeout covers plan validation and execution. Once Java launches the assessment plan, startup has up to 55 seconds to reach the fixture. The first accepted GET starts a separate 55-second assessment budget. The passive wait job has no internal timer, so it waits for queued and running passive work before advancing to the report. The runner terminates the owned process if either applicable deadline expires. Cleanup diagnostics appear separately from the assessment failure.

The parser maps ZAP risk codes `0`, `1`, `2`, and `3` to informational, low, medium, and high, and uses unknown for unsupported or missing codes. It retains validated rule identifiers, safe metadata, and exact fixture locations, while discarding evidence, raw HTTP data, and arbitrary report text. Each run uses a private temporary ZAP home, session, plan, and report outside the repository. The demo process and fixture are stopped and their resources are cleaned up after the run.

Normal automated tests use synthetic reports and mocked Java execution. They run with `.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider` and require no ZAP installation or internet access. The two ZAP commands above are explicit native checks.

## Verify native OSV-Scanner on public dependencies

Phase 4B uses the trusted native OSV-Scanner **2.7.1** executable. It is disabled by default. Configure its absolute path and use an explicit online opt-in after approval. The demo declares `requests==2.19.1` and `lodash==4.17.20` in temporary lockfiles. It uses those declarations for vulnerability lookups and leaves both packages uninstalled.

From Windows CMD at the repository root, replace the path placeholder with the installed executable before running the approved demo.

```cmd
set "OSV_ENABLED=true"
set "OSV_EXECUTABLE_PATH=C:\path\to\osv-scanner.exe"
.venv\Scripts\python.exe -B -m backend.app.services.osv_scanner --demo --allow-online
```

The separate project option covers only the reviewed `requirements.txt` and `frontend/package-lock.json`. Use `--project-public --allow-online` only after separate approval to query the public project inventory. Changed project manifests require a new review because the runner checks their reviewed digests. Python inputs use bare public package names and exact pins. npm inputs use package-lock version 3, with public-registry packages and reviewed bundled packages from those parents.

Each manifest is staged separately with an empty runner-owned configuration and its matching lockfile extractor. The runner uses `--no-resolve` and explicitly disables call analysis. Online lookups send public package identities to the official OSV service. The runner restricts the subprocess environment and strips unrelated manifest metadata before staging. Native execution has no operating-system network containment boundary.

Native exit codes `0` and `1` are accepted only when a valid JSON report accounts for the entire staged inventory and agrees with the exit code. Code `127` reports a general error and `128` reports no packages. Diagnostics or truncated findings can produce a partial result, and invalid or missing provenance fails validation. Severity uses compatible numeric CVSS evidence or an authoritative advisory label when supported. Other cases are recorded as unknown. The integration leaves remediation unset until an applicable fix can be established.

`OSV_TIMEOUT_SECONDS` defaults to 90 seconds for the overall native run. Captured output and results have explicit size limits. The runner stops its owned scanner process on timeout or capture failure and removes its private temporary files, with cleanup failures reported separately. Regular tests use synthetic JSON and mocked subprocesses and run without internet access or a local OSV-Scanner installation.

## Run the frontend

From the repository root on Windows, run:

```cmd
cd frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`. Use `npm.cmd run lint` to lint and `npm.cmd run build` to generate the production bundle in `frontend/dist/`. On macOS or Linux, use `npm` for the same commands.

## Development status

LaunchShield AI is under development. Phase 4B adds native OSV assessment of approved public Python and npm dependency inventories alongside the controlled passive ZAP demonstration, SQLite data layer, and FastAPI foundation. Secret scanning, orchestration, AI explanations, dashboards, and application reports are planned for later phases.

Assess only sites, repositories, and files that you own or have explicit permission to assess. Scan results can help prioritize fixes. They cannot guarantee that an application is secure.
