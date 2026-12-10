# DeviceOS

Human-owned, agent-independent operating environment for this Windows workstation. It is designed to remain useful with every AI agent offline.

## Principles
- The human operator owns priorities, permissions, approvals and acceptance.
- A machine-readable manifest describes the device and its capabilities.
- Compatible agents receive shared DeviceOS context and emit metadata-only work reports.
- SQLite is the canonical work/event registry; JSONL is a rebuildable interchange ledger.
- Backups, integrity checks and tested recovery paths are part of the system.
- No silent software updates, destructive actions or external uploads.

## Core files
- scripts/deviceos_core.py — inventory, capability catalogue, work registry, report ingestion and health checks
- scripts/deviceos_ops.py — onboarding, compatibility, resource sampling, policy gate, dashboard and weekly update discovery
- scripts/deviceos_reliability.py — native agent hooks, reconciliation, crash tests, backup/restore tests and dependency graph
- scripts/agent_hook.py — common adapter used by agent-native lifecycle hooks
- state/device-manifest.json — generated device source of truth
- state/deviceos.sqlite3 — local event, work and capability database
- state/dependency-graph.json — machine-readable package/tool/skill capability graph
- state/agent-integrations.json — installed hook configuration and backup references
- schemas/work-report.schema.json — versioned work-report contract
- skills/device-context/SKILL.md — shared device operating instructions
- reports/work-events.jsonl — append-only reporting ledger
- reports/weekly/ — weekly ecosystem and update discovery reports
- dashboard.html — searchable local snapshot of work and resource history
- OPERATIONS.md — operational commands, recovery runbook and limitations

## Quick commands
Refresh inventory:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_core.py inventory

Run health checks:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_core.py selftest

Reconcile reports:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py reconcile

Test crash recovery:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py crash-test

Rebuild dependency graph:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py dependency-scan

Create a verified snapshot:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py backup

Open dashboard:
  start D:\spideyy\DeviceOS\dashboard.html

## Agent integrations
Claude Code, Gemini CLI and Antigravity have native hook configurations installed. Restart each application and confirm hooks are loaded before relying on automatic real-session reporting. Hooks capture metadata only, never prompt or file contents.

## Reliability status
- Simulated session lifecycle and tool hooks passed for all three clients.
- SQLite/JSONL crash-recovery simulations passed in both directions.
- Backup restore-copy, integrity, foreign-key, event-count and SHA-256 checks passed.
- Isolated transaction rollback passed without modifying the live database.
- Dependency/capability graph built from available manifests, supported lockfiles, detected tools and shared skills.

See OPERATIONS.md before performing a restore or authorizing a software update. Current system limitations and unverified integrations are explicitly recorded there.


## Scheduled operations and policy
- `DeviceOSResourceSampler`: Windows Task Scheduler, every 10 minutes during interactive logon.
- `DeviceOSWeeklyUpdateScan`: every Sunday 09:00; discovery only.
- Agent pre-tool permission gates installed for Claude Code, Gemini CLI and Antigravity. Risky actions are asked/denied inside the client; this is not an OS sandbox.
- Update candidates are discovered, staged and approved per package. Applying requires explicit `--approved --execute` and creates a safety backup first.

Run integration tests:
  py -3 D:\spideyy\DeviceOS\scripts\test_integrations.py

See OPERATIONS.md for policy, update, scheduled tasks and recovery details.
