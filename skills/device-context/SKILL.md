---
name: device-context
description: DeviceOS shared device knowledge for agents operating on this Windows workstation. Load before inspecting, modifying, installing, updating or executing anything on the device.
---

# DeviceOS — Shared Device Context

## Operating contract
- The human operator owns the device and decides scope, priorities and acceptance.
- DeviceOS is independent of any AI application, coding agent or project. Applications are consumers, not system authorities.
- Inspect before changing. Preserve uncommitted work, user data, credentials, settings and existing workflows.
- Prefer read-only discovery first. Never expose secret values in reports, terminal output or commits.
- Never install, upgrade, uninstall, migrate, delete or upload data without explicit task-level authorization.
- Use isolated environments and project-local dependencies where possible. Record changes and rollback steps.
- A CLI wrapper does not prove its desktop/backend application is installed.
- Report what was actually done and tested. Distinguish PASS, PARTIAL, BLOCKED and NOT TESTED.
- Never invent paths, tool availability, device specs or test results. Read the current manifest.

## Source of truth
- Device manifest: D:\spideyy\DeviceOS\state\device-manifest.json
- Work-report schema: D:\spideyy\DeviceOS\schemas\work-report.schema.json
- Work event ledger: D:\spideyy\DeviceOS\reports\work-events.jsonl
- DeviceOS root: D:\spideyy\DeviceOS

If the manifest is missing or stale, run:
python D:\spideyy\DeviceOS\scripts\inventory.py

## Agent work reporting
At meaningful milestones and task completion, emit a JSON event conforming to the DeviceOS work-report schema. Include agent/provider/model/session where known; task/project/work ID and working directory; status and summary; created/modified/deleted files and artifact paths; verification commands and honest results; duration/resources/cost only when measurable; blockers and next actions.
Use the unified registry command for new reports:
python D:\spideyy\DeviceOS\scripts\deviceos_core.py report event.json

This validates required fields, stores the event in SQLite, updates the work registry and appends the JSONL ledger. The older report_event.py remains a basic JSONL-only utility; prefer deviceos_core.py.

Refresh inventory:
python D:\spideyy\DeviceOS\scripts\deviceos_core.py inventory

Run health checks:
python D:\spideyy\DeviceOS\scripts\deviceos_core.py selftest

Inspect registry counts:
python D:\spideyy\DeviceOS\scripts\deviceos_core.py status

## Agent integrations and recovery
- Native reporting adapters are configured for Claude Code, Gemini CLI and Antigravity. Restart the client and inspect its hook list before assuming live capture is active.
- Hook payloads are metadata-only. Never persist prompt/completion text, raw tool arguments, tool outputs, transcripts, credentials, environment variables or file contents.
- Repair/install hook settings (preserves unrelated settings and makes per-client backups):
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py install-hooks
- Reconcile SQLite and JSONL after an interrupted write:
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py reconcile
- Test crash recovery:
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py crash-test
- Rebuild dependency/capability graph:
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py dependency-scan
- Create/verify backups:
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py backup
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py restore-test D:\spideyy\DeviceOS\backups\snapshot-...
  python D:\spideyy\DeviceOS\scripts\deviceos_reliability.py rollback-test D:\spideyy\DeviceOS\backups\snapshot-...
- Operating instructions and limitations: D:\spideyy\DeviceOS\OPERATIONS.md

Never write secrets, tokens, private prompt contents or full environment variables. A report is not proof of success; include verifiable evidence. Hook simulation is not proof of live client loading. The DeviceOS policy command is not an OS sandbox.

## Device constraints
Use the manifest as the current source for hardware, storage and tool versions. Prior inventory described an HP ProBook 440 G8 with Intel i5-1135G7, 15.7 GB RAM and Intel Iris Xe; revalidate against the manifest before resource-heavy work.

## Safe execution
- Keep changes inside the requested project or DeviceOS directories unless the operator authorizes otherwise.
- Ask before paid API calls, external uploads, destructive changes, system-wide installs, privilege escalation or security-control changes.
- Prefer dry-run and backup before migrations.
- Stop if an action conflicts with data preservation or least privilege; report the blocker.
