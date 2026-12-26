# Muster: Design Spec

A self-hosted dashboard and job runner for the computers you already own.

Status: draft v0.2

## 1. Summary

Muster is a small server plus a lightweight agent on each device. The agents report health and inventory to the server. You watch everything from a phone-friendly web dashboard, and you can queue jobs from the dashboard that run on a chosen machine (for example, transcribing audio on a PC with a GPU).

It is built for a handful of personal devices, not for companies. It is meant to be easy to download and set up with whatever hardware someone has.

### Goals

- Show every enrolled device at a glance: online or offline, OS and version, disk, memory, battery, GPU, uptime, last check-in.
- Alert when something looks wrong (device offline for too long, disk almost full).
- Run jobs on a suitable device from the dashboard, returning logs and results.
- Wake a sleeping or powered-off PC with Wake-on-LAN.
- Support Windows and macOS agents from the start; leave room for Linux.
- Be secure enough for personal use: private network only, approved devices only, allowlisted job types, per-device credentials, audit log.
- Be packaged so a stranger can install it from the README in under 30 minutes.

### Non-goals (version 1)

- Not a true cluster. Each job runs on one machine; models and tasks are not split across devices.
- Not an MDM. It cannot enforce policy or install software on managed devices.
- No multi-user accounts, teams, or permissions. One admin user.
- No public-internet exposure, native mobile app, or app store release.
- No arbitrary remote shell. Ever.

### Phases

- **Phase 1 (monitoring):** enrollment, approval, device inventory, health metrics, alerts, dashboard. This is a complete, useful tool on its own and involves no remote command execution.
- **Phase 2 (jobs):** the allowlisted job system and Wake-on-LAN. Phase 2 is optional and should only start once Phase 1 is solid and the security-critical code is understood.

## 2. Use Cases

1. See that a PC is online and has 40 GB free, from a phone.
2. Get an alert that a laptop has not checked in for three days.
3. Upload a recording from the phone, queue "transcribe audio", and get the transcript when a PC with a GPU finishes.
4. Queue a video conversion on the machine with a GPU.
5. Wake a PC remotely so a queued job can run.
6. Run "report disk usage" on every device.

## 3. Architecture

Three components:

- **Server:** runs on an always-on machine. Holds the database and job queue, serves the REST API and the dashboard, and sends Wake-on-LAN packets.
- **Agent:** a small background program on each device. It polls the server for work, reports status, and runs allowed jobs.
- **Dashboard:** a web app served by the server, installable on a phone as a progressive web app (PWA). No app store involved.

### Communication

Agents always initiate connections: they send heartbeats and ask "any jobs for me?" every few seconds. Devices never accept inbound connections, so there are no open ports on agent machines. The server is reachable only on the home network or a private mesh network (see section 9).

### Enrolling a device

1. The admin creates a one-time enrollment code in the dashboard. It expires in about 10 minutes and works once.
2. On the new device, the user runs the agent installer and enters the server address and the code.
3. The server creates the device in the `pending` state and issues a device token that works only for checking approval status.
4. The dashboard shows the pending device (name, OS, address, agent version). The admin approves or rejects it.
5. On approval the device becomes `approved` and can send heartbeats and claim jobs. On rejection its token is revoked.

A pending device receives no jobs and no file downloads, so a leaked or guessed enrollment code alone cannot be used to receive work or data.

### Data flow for a job

1. The user picks a job type in the dashboard and fills in its parameters (and uploads an input file if needed).
2. The server validates the parameters against the job type's schema and stores the job as queued.
3. A matching approved agent claims the job on its next poll. The claim is atomic, so two agents cannot take the same job.
4. The agent downloads the input, runs the job, and streams logs back.
5. The agent uploads output files and marks the job succeeded or failed.
6. The dashboard shows the result; an optional notification is sent.

## 4. Tech Stack

| Layer | Choice | Why |
|---|---|---|
| Server | Python 3.12, FastAPI, Pydantic | Fast to build, automatic API docs, strong request validation |
| Database | SQLite (WAL mode) with SQLAlchemy and Alembic migrations | Zero setup, one file, plenty for a handful of devices. Can swap to Postgres later |
| Agent | Python with psutil, packaged with PyInstaller | psutil reports CPU, memory, disk, and battery on Windows, macOS, and Linux. PyInstaller makes a single executable so users need not install Python |
| Dashboard | React, TypeScript, Vite, built to static files served by FastAPI | Common full-stack skills. HTMX with server-rendered templates is the fallback if time runs short |
| Phone access | PWA (web app manifest, service worker) | Add to home screen; no app store |
| Networking | Tailscale (recommended, optional) | Private mesh network, so nothing is exposed to the internet. Can also provide HTTPS for the server's private name |
| Auth | Password hashed with argon2, session cookies; per-agent tokens stored hashed | Standard and simple |
| Notifications | In-dashboard alerts first; optional ntfy push later | Web push on iPhone only works for installed PWAs, so ntfy is simpler |
| Testing | pytest, Playwright for a few end-to-end tests | Tests that try to break the security-critical parts |
| CI | GitHub Actions on Windows, macOS, and Linux runners | Tests the macOS agent without owning a Mac |
| Packaging | Plain Python run first; Docker Compose later | Docker Desktop is heavy on an old laptop |

The agent and server talk over a documented HTTP and JSON API, so the agent could be rewritten in Go later (single static binary) without touching the server.

### Server machine notes

- Plug it in and set the power plan so it never sleeps (including when the lid closes).
- Give it a fixed address on the local network.
- Run the server automatically at startup (Task Scheduler or a service wrapper on Windows).
- Back up the SQLite file on a schedule.

## 5. Data Model

- **devices:** id, name, os, os_version, arch, capabilities (GPU, RAM, tags), mac_address (for Wake-on-LAN), status (`pending`, `approved`, `disabled`), last_seen, enrolled_at, approved_at, disabled_at.
- **agent_credentials:** device_id, token_hash, created_at, revoked_at.
- **enrollment_codes:** code_hash, created_at, expires_at (about 10 minutes), used_at.
- **metrics:** device_id, timestamp, cpu_percent, memory_percent, disk_free, battery_percent, and similar. Retain a limited window (for example 30 days) and downsample older data.
- **job_types:** defined in code (see section 7), not in the database.
- **jobs:** id, type, params (JSON), requirements, status, device_id, created_at, claimed_at, lease_expires_at, started_at, finished_at, exit_code, attempt, max_attempts, timeout_seconds.
- **job_logs:** job_id, sequence, timestamp, stream, line.
- **job_files:** job_id, role (input or output), filename, size, sha256, path.
- **alerts:** device_id, type, message, created_at, acknowledged_at.
- **users:** a single admin account.
- **audit_log:** timestamp, actor, action, target, details.

## 6. API Outline

### Agent endpoints (authenticated with the device token)

- `POST /agent/enroll`: exchange a one-time enrollment code for a device token. The device starts as `pending`.
- `GET /agent/status`: report whether the device is `pending`, `approved`, or `disabled`.
- `POST /agent/heartbeat`: send metrics and capabilities; receive pending instructions such as "cancel job 12". Approved devices only.
- `POST /agent/jobs/claim`: atomically claim one matching queued job, with a lease. Approved devices only.
- `POST /agent/jobs/{id}/logs`: append log lines (also renews the lease).
- `POST /agent/jobs/{id}/complete`: report final status, exit code, and output files.
- `GET /agent/jobs/{id}/files/{file_id}`: download an input file.

### Dashboard endpoints (authenticated with the admin session)

- `GET /api/devices`, `GET /api/devices/{id}`, `POST /api/devices/{id}/approve`, `POST /api/devices/{id}/reject`, `POST /api/devices/{id}/wake`, `POST /api/devices/{id}/disable`.
- `POST /api/enrollment-codes`: create a one-time code for a new device.
- `GET /api/job-types`: list job types and their parameter schemas.
- `POST /api/jobs`, `GET /api/jobs`, `GET /api/jobs/{id}`, `POST /api/jobs/{id}/cancel`.
- `GET /api/alerts`, `POST /api/alerts/{id}/ack`.

## 7. Job System Design

### Job types are allowlisted, on both sides

A job type is a declared definition, not a command string:

- A name and description.
- A parameter schema (typed and validated; file inputs referenced by id, never by path).
- Requirements (for example: OS, needs GPU, tags).
- A command builder that returns an argument list. Commands are never built by string concatenation and never run through a shell.
- A timeout and resource limits.

The key security rule: **each agent also has a local config file listing the job types it is willing to run.** If the server is compromised, it still cannot make an agent run anything the device owner has not enabled locally.

### First job types

1. `echo_test`: prints a message. Used to prove the whole pipeline.
2. `disk_report`: reports disk usage on the device.
3. `transcribe_audio`: runs a local speech-to-text tool on an uploaded file.
4. `convert_video`: runs ffmpeg with a fixed set of presets.

### State machine

queued, claimed, running, then succeeded, failed, cancelled, timed_out, or lease_expired (which returns to queued until max_attempts is reached).

### Scheduling and reliability

- Match requirements against each device's reported capabilities. Prefer online, approved devices with the least load.
- Claims use a lease. If an agent stops sending logs or heartbeats, the lease expires and the job is retried or failed.
- Cancellation is delivered in the heartbeat response; the agent terminates the process tree.
- Enforce a timeout, an output size cap, and a disk quota per job.
- If a required device is offline, jobs wait in the queue. Optionally wake the device with Wake-on-LAN when a job is waiting on it.

### Wake-on-LAN

The server sends a magic packet to the device's MAC address. It needs BIOS and OS network card settings on the target and works far more reliably on wired Ethernet than Wi-Fi. Treat it as best-effort. The server must be on the same local network as the target.

## 8. Platform Notes

### Windows (agent)

- Run at startup via Task Scheduler (later, a proper Windows service).
- Report OS version and build, uptime, disk, memory, battery (psutil), and GPU (parse `nvidia-smi` output if present).
- Job processes run under the agent's user account with a working directory per job.

### macOS (agent)

- Run via a launchd LaunchAgent.
- Same metrics through psutil. OS version via `sw_vers`.
- Checking for pending updates uses `softwareupdate`, which is slow and can have side effects, so make it opt-in.
- A Mac is not required to build this. Keep the code that parses command output separate from the code that runs commands, test the parsers with saved sample outputs, and run the macOS agent tests on GitHub's macOS runners.

### Linux (later)

Largely the same as macOS, with systemd instead of launchd.

## 9. Security and Threat Model

### What we protect

The devices themselves, the files they hold, the job inputs and outputs, and the credentials.

### Who we worry about

- Someone on the same network, or anyone who finds the server exposed.
- Someone who steals a phone or session cookie.
- Someone who obtains an enrollment code and tries to enroll a rogue device.
- A malicious or malformed file uploaded as a job input.
- A compromised server.
- Mistakes by the owner (a leaked token, an overly permissive job type).

### Trust boundaries

User to server, device to server, agent to local operating system, and job process to the rest of the machine.

### Threats and mitigations

| Threat | Mitigation |
|---|---|
| Command injection through job parameters | No shell, argument lists only, strict schemas, enumerated options, file inputs by id |
| Server compromise leading to remote code execution on agents | Agents run only job types enabled in their local config; the server cannot add new ones |
| Rogue device enrolled with a stolen or guessed code | Codes are single-use and expire in about 10 minutes; new devices stay `pending` and get no jobs or files until the admin approves them; the server is reachable only on a private network |
| Stolen login or session | Strong password hashing, short session lifetime, rate limiting, HTTPS |
| Stolen agent token | Per-device tokens, stored hashed, instantly revocable |
| Exposure to the internet | Bind to private network or Tailscale only; no port forwarding; document this prominently |
| Malicious input files | Size limits, file type checks, run converters with a timeout and a limited working directory |
| Resource abuse | Timeouts, CPU and disk limits, output size caps, max concurrent jobs per device |
| Path traversal on file download and upload | Files referenced by id, stored under a per-job directory, filenames sanitized |
| Secrets in logs | Never log tokens; redact known secret patterns |
| Vulnerable dependencies | Automated vulnerability alerts, pinned versions, regular updates |
| No visibility after an incident | Audit log of logins, enrollments, approvals, job submissions, and device actions; kill switch to disable a device or pause all jobs |

### Deployment hardening checklist

- Turn on multi-factor authentication for the account used to sign in to the private network (for example, Tailscale), and enable device approval there if available.
- Restrict network access rules so only the devices that need the server can reach it, and only on its port.
- Do not enable features that expose the server publicly (for example, Tailscale Funnel) or share wider networks.
- Keep the server machine's operating system updated, use disk encryption and a strong local password, and do not enable remote desktop.
- Keep dependencies pinned and updated; remove packages that are not needed.

### Known limits

Jobs run as the agent's user, so a vulnerability in ffmpeg or a transcription tool is still exploitable by a crafted file. Containers or sandboxing for jobs are a future improvement. The v1 answer is: private network only, a short allowlist, approved devices only, and only process files you trust.

## 10. Making It Usable by Others

- No hardcoded device names, paths, or hardware assumptions. Devices describe themselves through capabilities and tags.
- Everything configurable through one server config file and one agent config file, with documented defaults.
- Enrollment by one-time code with admin approval: run the installer, enter the code, approve in the dashboard.
- Job types live in a simple, documented format so others can add their own (agent-side enabling still required).
- A README with a quick start, an architecture diagram, security guidance, and a troubleshooting section.
- Pick a license (MIT or Apache 2.0 for easy use).

## 11. Milestones

Milestones are ordered by priority. Cut from the bottom.

### Phase 1: monitoring

1. **Foundations:** repo, project layout, CI on three operating systems, this spec saved as `docs/SPEC.md`, and `AGENTS.md`.
2. **Monitoring core:** server, database, enrollment with approval, heartbeats, devices list, offline detection, first version of the dashboard.
3. **Windows agent:** metrics, packaging with PyInstaller, startup task, running on real devices.
4. **Alerts and PWA:** offline and disk alerts, phone-friendly layout, installable PWA.

### Phase 2: jobs (optional)

5. **Job system:** `echo_test` first, then `disk_report`, logs, cancel, timeouts, leases, retries, then one real job (`transcribe_audio` or `convert_video`).
6. **Wake-on-LAN, hardening, and packaging:** wake button, rate limiting, Docker Compose, README, demo notes.

### In parallel or stretch

7. **macOS agent:** parsers with saved outputs, tests on CI, launchd file.
8. **Stretch:** recurring job schedules, a device security posture view, patch exposure view (match OS versions against public vulnerability feeds), ntfy notifications, Linux agent, Postgres option, job sandboxing.

## 12. Testing

- Unit tests for parameter validation, scheduling, state transitions, and output parsers.
- Security tests that try to break things: shell metacharacters in parameters, path traversal in filenames, expired and revoked tokens, reused or expired enrollment codes, a pending device trying to claim a job, a claimed job whose agent disappears.
- Integration tests with a fake agent talking to a test server.
- A few end-to-end browser tests for login, device approval, device list, and job submission.
- A manual checklist on real devices before calling a milestone done.

## 13. Definition of Done

- A new person can install the server and enroll and approve a device from the README alone.
- Devices show accurate status; offline devices are detected.
- Phase 1 works end to end without any job features enabled.
- If Phase 2 is built: at least two job types run end to end, with logs, cancel, and timeout.
- Security tests pass and the threat model is up to date.
- The README includes a "why this exists" section comparing it honestly to existing tools such as Netdata, Uptime Kuma, Nomad, and GitHub Actions self-hosted runners.
- The author can explain every security-sensitive part of the code without help.

## 14. Open Decisions

- License.
- Tailscale for networking, or plain home network with a self-signed certificate.
- React dashboard or HTMX fallback, decided by how milestone 2 goes.
- Which real job to build first: audio transcription or video conversion.
