# LaunchShield AI project instructions

## Project and authority

LaunchShield AI is a cybersecurity project for Homongo Hack Days. It helps developers, startups, small teams, students, and hackathon participants find and fix security issues before launching applications. It unifies findings from established scanners, explains their impact, and offers remediation guidance. Describe its assessment coverage and limitations clearly. Avoid guarantees of security or claims of equivalence to professional penetration testing.

Work only on the phase explicitly authorized by the user. Phase 0 authorizes workspace inspection and the creation and verification of this root `AGENTS.md` only. It excludes Git initialization, project scaffolding, application code, virtual environments, dependency or scanner installation, system changes, and every other project file. Stop after each phase and wait for explicit approval to start the next. Get explicit approval before creating Git commits, pushing to GitHub, or deploying.

## Approved MVP

- **Web assessment.** Use OWASP ZAP Baseline for passive security analysis of authorized, allowlisted web targets. Keep active attack and exploitation workflows out of scope.
- **Dependency assessment.** Use OSV-Scanner to identify known vulnerabilities in supported dependency files from approved projects.
- **Secret detection.** Use Gitleaks on authorized project files or repositories. Redact credential values before logging, storage, display, reporting, or AI processing.
- **Unified findings.** Normalize results as Critical, High, Medium, Low, Informational, or Unknown. Preserve the scanner source and any original severity. Use Unknown when reliable severity is unavailable.
- **AI security assistant.** Explain actual findings in plain language, describe potential impact, and suggest remediation and relevant code fixes where appropriate. Clearly distinguish AI guidance from verified scanner findings. Keep raw secrets and unnecessary source code out of external requests. Choose the LLM provider in Phase 6.
- **Dashboard.** Let users submit authorized targets, select scanners, track scan status, see findings and severity distributions, browse scan history, request AI explanations, and download reports.
- **HTML reports.** Include scan and target details, status, a vulnerability summary and severity distribution, detailed findings, available remediation, and scanner errors and limitations. PDF reporting is a post-MVP option.
- **Persistent history.** Store scan records, statuses, normalized findings, and relevant report data in SQLite.

## Approved stack and architecture

| Layer | Technology and responsibility |
| --- | --- |
| Frontend | React, Vite, and Tailwind CSS for scan submission, status, findings, AI explanations, and report downloads |
| Backend | Python 3.13 and FastAPI for API routes, validation, orchestration, AI requests, and report endpoints |
| Validation | Pydantic for request and response schemas |
| Storage | SQLite and SQLAlchemy for scan history and findings |
| Scanner adapters | Independent adapters for OWASP ZAP, OSV-Scanner, and Gitleaks, using Python subprocesses |
| Findings processing | Parse, normalize, classify, and store scanner results while preserving provenance |
| AI assistant | LLM API selected in Phase 6 for explanations and suggested remediation |
| Reporting | Generate downloadable HTML from stored scan data |
| Development | Git, GitHub, VS Code, and OpenAI Codex |

The dashboard submits a target and scanner selection to the API. The API validates them, creates a scan record, and starts bounded background work in a single application instance so normal requests stay responsive. The selected adapters return results, which the backend normalizes and stores with status and failure information. The dashboard displays stored results, and users can request explanations or download an HTML report.

Web assessments take supported URLs. Dependency and secret assessments operate on authorized project files or repositories accessible to the application. Validate inputs according to the selected scanner. Use maintained, compatible dependencies and get explicit approval for additional frameworks or services.

## Approved folder structure

```text
launchshield-ai/
├── AGENTS.md
├── backend/
│   └── app/
│       ├── main.py
│       ├── config.py
│       ├── database.py
│       ├── models/
│       ├── schemas/
│       ├── routes/
│       ├── services/
│       └── utils/
├── frontend/
├── tests/
├── requirements.txt
├── README.md
├── .env.example
└── .gitignore
```

`main.py` is the FastAPI entry point, `config.py` owns settings, and `database.py` owns SQLite connections and session management. Keep SQLAlchemy models, Pydantic schemas, and API routes in their corresponding directories. Put scanner adapters, orchestration, AI integration, and report logic in `services/`. Use `utils/` for needed reusable helpers. `frontend/` holds the React application, and `tests/` holds application and integration tests. The root files document setup, declare Python dependencies, provide a credential-free environment template, and exclude sensitive or generated files from version control.

Create directories and files when their authorized phase calls for them. Necessary Python package initialization files and standard React/Vite configuration files are permitted in the relevant phase. Additional files need a demonstrated purpose.

## Development roadmap

| Phase | Objective and acceptance work |
| --- | --- |
| 0 — Onboarding | Understand the approved project and restrictions, inspect the workspace, and create and verify this file. |
| 1 — Project setup | Initialize Git, set up the approved structure, create and verify a Python 3.13 virtual environment, add `requirements.txt`, `README.md`, `.gitignore`, and `.env.example`, initialize React and Vite, and install and verify essential dependencies. |
| 2 — Backend foundation | Set up FastAPI, configuration, CORS, API routing, a health check, basic logging, and error handling. Verify the API and Swagger documentation. |
| 3 — Data layer | Configure SQLite and SQLAlchemy. Add scan and vulnerability models, scan statuses, and Pydantic schemas. Verify database operations. |
| 4A — OWASP ZAP | Verify scanner availability and the execution environment. Integrate passive baseline assessment, parse actual results, handle errors and timeouts, and verify against authorized, allowlisted targets. |
| 4B — OSV-Scanner | Verify availability, integrate dependency assessment, parse actual findings, handle errors, and verify using controlled dependency files. |
| 4C — Gitleaks | Verify availability, integrate secret detection, parse and redact findings, and verify using synthetic credentials. |
| 5 — Orchestration and findings | Validate scanner-specific targets, run selected scanners, track status, handle timeouts and partial failures, normalize and classify findings, persist results, and expose scan history and vulnerability APIs. |
| 6 — AI assistant | Select the LLM provider. Explain actual findings, generate remediation guidance, guard against prompt injection and sensitive-data disclosure, and handle service failures. |
| 7 — Reports | Generate downloadable HTML security reports with summaries, detailed findings, and available remediation. Verify credential redaction. |
| 8 — Frontend | Build Dashboard, New Scan, Scan History, Vulnerabilities, Vulnerability Details, and Reports. Connect each workflow to the real API. |
| 9 — Testing and security validation | Verify backend, database, scanners, AI integration, frontend, and end-to-end behavior. Exercise invalid inputs, failure handling, and redaction. Fix issues within scope. |
| 10 — Deployment | Build the frontend and configure a simple, access-restricted demonstration environment. Verify the backend, scanner availability, database persistence, and deployed workflow. Use a reliable local demo if secure public deployment is impractical. |
| 11 — Documentation and submission | Complete the README and document installation, architecture, features, and limitations. Prepare screenshots, a demo script, a project description, a pitch, and required submission materials. |
| 12 onward — Optional enhancements | Consider additional work after the MVP is implemented, tested, and prepared for submission and the user explicitly approves it. |

### Post-MVP options

**Olostep is an optional post-MVP enhancement** for authorized site crawling, URL discovery, and security context enrichment. Any installation, configuration, or implementation requires separate approval after the MVP is ready for submission. Other post-MVP options include a launch readiness score, GitHub repository integration, advanced AI code fixes, PDF reports, CI/CD, user authentication, scheduled scans, advanced analytics, and distributed scanner infrastructure.

### Excluded MVP infrastructure

Keep the MVP single-instance and simple. Excluded infrastructure includes Kubernetes, Celery, Redis, Kafka, RabbitMQ, distributed workers, microservices, complex authentication or authorization, custom Docker orchestration, rootless Docker infrastructure, custom Docker socket mediation, elaborate security lifecycle machinery, and speculative enterprise scaling. An ordinary container for an existing scanner is permitted only when necessary and approved in the relevant phase.

## Security requirements

- Require ownership or explicit authorization for every site, application, repository, or project being assessed. Enforce a controlled target allowlist throughout the MVP.
- Validate target URLs and block out-of-scope destinations, unauthorized internal networks, and metadata services, including on redirects. Allow local demo targets only when explicitly approved.
- Reject arbitrary server filesystem paths submitted via the API. Restrict project inputs to approved locations.
- Run subprocesses with argument lists and `shell=False`. Bound runtime and resource usage, and handle failures and partial results explicitly.
- Redact sensitive data before logging, storing, displaying, reporting, or transmitting findings. Keep real API keys and credentials out of source control. Use `.env.example` for variable names and safe example values. Keep real `.env` files out of Git.
- Treat scanned content and scanner output as untrusted. Prevent it from overriding AI instructions or triggering actions. Escape untrusted content in the UI and HTML reports.
- Restrict demonstration access and keep the unauthenticated scanning API off the public internet.
- Report actual scanner results, vulnerability findings, and test results. Record scanner failures as failures or partial results, as appropriate. Use clearly labeled mocks or fixtures for tests and real scanner output for the final demonstration.

## Windows development environment

Run project commands from the repository root unless a step specifies a subdirectory. Use your local tool installations and keep machine-specific paths out of application code.

| Tool | Windows command |
| --- | --- |
| Python 3.13 | `py -3.13` when the launcher is available, or the local Python 3.13 executable |
| pip | `.\.venv\Scripts\python.exe -m pip` from the repository root |
| Node.js | `node` |
| npm | `npm.cmd` |
| Git | `git` |
| Docker CLI | `docker` or the locally installed `docker.exe` |

Use Python 3.13 even when other versions are installed. Verify that the Docker engine is available separately when a phase requires it.

The Codex Windows sandbox has denied access to Python and Docker executables installed under `%LOCALAPPDATA%\Programs` even when the executables were on PATH. A project-local virtual environment can hit the same restriction when its launcher needs the host Python executable. CMD inside the sandbox returned the same access error. Narrowly approved checks succeeded outside the sandbox. Use `npm.cmd` when PowerShell blocks `npm.ps1`.

When needed, request narrowly scoped approval for specific commands. If execution remains unavailable, provide exact commands for host CMD and record their results only after the user supplies them. Verify the project virtual environment during Phase 1. Keep system and user PATH, PowerShell execution policy, and sandbox protections in place. Avoid unrestricted filesystem or network access and obtain approval before reinstalling any tool.

Windows PowerShell previously generated `Microsoft\Windows\PowerShell\ModuleAnalysisCache` in the repository root. Report any recurrence and keep it out of project files and Git.

## Coding and verification workflow

- Prefer straightforward, readable Python and JavaScript. Use descriptive names, focused functions, useful type hints, clear errors, and comments that explain decisions where needed.
- Separate routes from business logic and keep scanner adapters independent. Reuse existing logic. Avoid duplicate code, speculative abstractions, premature optimization, and unjustified dependencies.
- Implement the minimum working scope for the authorized phase. Clearly label test fixtures and unfinished functionality. Report verification only when it has been performed.
- At the start of a phase, read `AGENTS.md`, inspect the workspace and repository state, confirm the authorized phase, and identify its minimum deliverables.
- Implement and test those deliverables, fix issues within the phase, and review the resulting changes. Leave the phase incomplete if a required check fails or remains unverified.
- At the end, report the phase number and objective, completed tasks, created and modified files, dependencies and their justification, commands run, actual test results, known issues and blockers, manual checks if needed, and whether all acceptance criteria were met.
- Stop after the report and wait for explicit approval for the next phase.
