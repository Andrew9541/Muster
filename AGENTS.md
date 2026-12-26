# AGENTS.md: Muster

Instructions for AI coding tools working in this repo. Read this file and `docs/SPEC.md` before doing anything else. If the two ever disagree, stop and ask.

**Current milestone:** 1 (Foundations). Update this line as the project moves forward. Work only on the current milestone.

## What this project is

Muster is a self-hosted dashboard and job runner for a handful of personal devices. A server (an always-on machine) stores devices, metrics, and jobs. Agents on each device report status and run allowlisted jobs. A phone-friendly web dashboard (PWA) is served by the server. The full design is in `docs/SPEC.md`.

The project is built as a learning exercise, so favor clear, simple, well-explained code over clever code.

## Stack

- **Server:** Python 3.12, FastAPI, Pydantic, SQLAlchemy with Alembic migrations, SQLite (WAL mode)
- **Agent:** Python, psutil, packaged later with PyInstaller. Windows and macOS are both first-class; Linux comes later.
- **Dashboard:** React, TypeScript, Vite. Built to static files and served by FastAPI.
- **Tests:** pytest (Playwright for a few end-to-end tests)
- **Lint and format:** Ruff
- **CI:** GitHub Actions on Windows, macOS, and Linux runners

Use `uv` for Python dependencies and virtual environments.

## Project layout

```
muster/
  AGENTS.md
  docs/SPEC.md
  server/
    app/
      api/          # thin route handlers, request/response models
      services/     # business logic
      db/           # models, repositories, migrations
      jobs/         # job type definitions (allowlist)
      core/         # config, security, logging
    tests/
  agent/
    muster_agent/
      collectors/   # metrics and inventory, one module per platform
      jobs/         # job runners
      config.py
    tests/
      fixtures/     # saved sample outputs of OS commands
  dashboard/
  .github/workflows/
```

Keep the layers separate: route handlers call services, services call repositories. Routes never touch the database directly.

## How to work

- Work in small steps. After each one, tell me what changed and why, then wait.
- Explain every new file and any non-obvious code in plain language.
- Ask before adding any dependency. Say what it does and why the standard library or an existing dependency will not do.
- Do not refactor or reformat code unrelated to the current task.
- Do not add features beyond the current milestone, even if they seem useful.
- Do not edit `docs/SPEC.md` without asking.
- Every database schema change needs an Alembic migration.
- Run `ruff check`, `ruff format --check`, and `pytest` before saying a task is done, and report the results honestly, including failures.
- Suggest a short commit message after each working step.

## Security rules (non-negotiable)

This project runs jobs on real machines, so these rules matter more than speed or convenience.

1. **No shell execution.** Never use `shell=True`, `os.system`, `eval`, or `exec`. Run commands with `subprocess` using an argument list.
2. **Allowlisted job types only.** A job type is a defined schema with typed, validated parameters and a command builder that returns an argument list. Never accept a command string from the API.
3. **The agent decides what it will run.** An agent runs only job types enabled in its own local config file. The server cannot enable new ones.
4. **Devices must be approved.** Enrolling a device creates it in a `pending` state. A pending device receives no jobs and no file downloads until an admin approves it in the dashboard. Enrollment codes are single-use and expire in about 10 minutes.
5. **Validate everything.** Use strict Pydantic models. Prefer enums and bounded values. Reference input files by id, never by a client-supplied path.
6. **Contain file paths.** Store files under a per-job directory, sanitize filenames, resolve the final path, and verify it is inside the base directory.
7. **Default-deny auth.** Every endpoint requires authentication unless it is explicitly marked public (only health and login). Agent endpoints use per-device tokens; dashboard endpoints use the admin session.
8. **Handle secrets carefully.** No secrets in code, logs, or error messages. Store tokens hashed. Hash passwords with argon2. Compare secrets in constant time. Keep `.env` out of git and provide `.env.example`.
9. **Bind privately.** The server listens on `127.0.0.1` by default. Listening on all interfaces needs an explicit config option with a documented warning.
10. **Limit resources.** Every job has a timeout, an output size cap, and a disk quota.
11. **Log sensitive actions.** Logins, enrollments, device approvals and rejections, job submissions, and wake requests go in the audit log.
12. **No outside network calls** unless the spec says so. No telemetry.
13. **Stop for review.** If a change touches authentication, enrollment or approval, file handling, or command execution, stop after writing it, summarize exactly what it does and what could go wrong, and wait for the owner to review it before continuing.

## Tests

- Write tests first for anything involving auth, enrollment, file handling, or command execution.
- Include tests that try to break things: shell metacharacters in parameters, path traversal in filenames, expired or revoked tokens, reused or expired enrollment codes, a pending device trying to claim a job, a claimed job whose agent disappears.
- Unit tests must not use the real network or run real OS commands.
- Keep the code that parses OS command output separate from the code that runs the commands. Test parsers with saved samples in `agent/tests/fixtures/`.

## Platform rules

- Use `pathlib`. No hardcoded path separators.
- Keep platform-specific code inside the platform's collector or runner modules, behind a common interface.
- Do not write code that runs `softwareupdate`, changes system settings, or does anything with side effects on the machine in tests or by default. Anything like that is opt-in and documented.
- Do not assume particular hardware. Devices describe themselves through reported capabilities and tags.

## Do not

- Add public-internet exposure, a remote shell, or an arbitrary command feature.
- Install, run, or test anything on the owner's other devices without being asked.
- Commit secrets, tokens, or real device data. Use generated sample data.
- Disable a test, loosen a validation rule, or skip a check to make something pass.
- Claim something works without running it.
