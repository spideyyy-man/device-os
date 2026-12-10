# DeviceOS Operations and Recovery Runbook

## Agent-session integrations
Native lifecycle hooks are configured for Claude Code, Gemini CLI and Antigravity. The hooks use scripts/agent_hook.py and scripts/deviceos_reliability.py. They record session start/end, tool completion and stop/failure metadata. SessionStart also injects the DeviceOS operating contract.

Capture policy: metadata only. Do not persist user prompts, model completions, raw tool arguments, tool outputs, transcripts, credentials, environment variables or file contents. Hook errors are recorded by exception type only and must not break the agent loop.

After a configuration change, restart the relevant agent client. Confirm Claude with /hooks, Gemini using its hooks inspection interface, and Antigravity with /hooks or Customizations > Hooks. Simulated hooks passed; live hook-loader confirmation requires the clients to be restarted.

## Core commands
Refresh the inventory:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_core.py inventory

Inspect registry state:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_core.py status

Run core health checks:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_core.py selftest

Install/repair native hook configuration (backs up each config first):
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py install-hooks

Reconcile database and JSONL:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py reconcile

Run crash-recovery simulation:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py crash-test

Generate dependency/capability graph:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py dependency-scan

Create a snapshot:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py backup

Validate a snapshot without touching the live database:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py restore-test D:\spideyy\DeviceOS\backups\snapshot-...

Validate transactional rollback on an isolated copy:
  py -3 D:\spideyy\DeviceOS\scripts\deviceos_reliability.py rollback-test D:\spideyy\DeviceOS\backups\snapshot-...

## Storage and recovery model
SQLite is the canonical event store. The JSONL ledger is an append-only interchange/export view and can be rebuilt atomically from SQLite. Reconciliation imports valid legacy JSONL-only rows and regenerates the ledger from the event table. SQLite uses WAL mode and recovery tests check integrity and event-count parity.

Backups use SQLite's online backup API, include the manifest, ledger, schema, skill, graph, integrations manifest and dashboard, and record SHA-256 hashes. Restore tests operate on a temporary copy; they do not overwrite the live database. The explicit restore operation is not automated by this runbook.

## Dependency and capability graph
The graph contains project, package, tool, capability and skill nodes. It scans package.json, package-lock.json, npm-shrinkwrap.json, pyproject.toml, requirements files, uv.lock, poetry.lock and Pipfile.lock, plus detected CLI tools and shared SKILL.md metadata. Edges distinguish declared dependencies, lockfile entries, package relationships and inferred skill capability support.

The graph is evidence-bounded: projects without manifests, unsupported lock formats, hidden/excluded directories, and private dependency internals of installed desktop applications are not inferable. Skill-to-capability edges are explicitly marked inferred.

## Current verified baseline
- Agent hook simulations: Claude Code, Gemini CLI and Antigravity; SessionStart context output plus tool/session lifecycle reports.
- Reconciliation crash test: SQLite-to-ledger recovery and legacy ledger-to-SQLite import passed.
- Latest snapshot: D:\spideyy\DeviceOS\backups\snapshot-20261201-001340-957540
- Restore copy: SQLite integrity, foreign keys, event counts and all eight file hashes passed.
- Rollback test: isolated transaction reverted; live database unchanged.
- Dependency graph: 6,329 nodes; 12,197 edges; 295 manifests; 476 shared skills scanned.
- Dashboard: D:\spideyy\DeviceOS\dashboard.html (static snapshot; regenerate to refresh).

## Important limits
Agent hook simulations validate the adapter contracts, not that each application has loaded hooks in a live session. Restart each client and inspect its hook list before relying on it.
The DeviceOS policy command is an application-level gate, not an OS security boundary. Direct shell access can bypass it. Do not treat it as a sandbox.
Resource monitoring currently records on-demand samples, not a permanent background monitor.
The weekly scan discovers available winget updates without installing them. Staged/approved package rollout remains a separate workflow and updates are not applied automatically.


## Additional integrations — 1 December 2026

### Native permission gates
- Claude Code: `PreToolUse` — ask for operator approval for package/system/global/remote-state changes; deny hard-destructive patterns.
- Gemini CLI: `BeforeTool` — deny risky actions with an explanation; the agent must ask the operator and retry after approval.
- Antigravity: `PreToolUse` — ask/deny decisions.
- The hook fails closed if policy evaluation fails. This is still an agent-client gate, not a Windows OS sandbox. A separate shell, script or application can bypass it.
- Policy patterns are conservative but not complete. Review `classify_tool_risk` before relying on them for high-assurance environments.

### Resource monitoring schedule
Windows Task Scheduler task `DeviceOSResourceSampler` samples CPU, RAM, logical disks and process count every 10 minutes while the current user is logged in. Run `py -3 D:spideyyDeviceOSscriptsdeviceos_ops.py monitor` manually for a one-off sample.

### Weekly package update workflow
- Task `DeviceOSWeeklyUpdateScan` runs every Sunday at 09:00 local time.
- Discovery command: `py -3 D:spideyyDeviceOSscriptsdeviceos_updates.py scan`
- Inspect candidates: `...deviceos_updates.py status`
- Stage for review: `...deviceos_updates.py stage <winget-package-id>`
- Approve one candidate: `...deviceos_updates.py approve <winget-package-id>`
- Application requires both `--approved --execute` and creates a DeviceOS backup first. No application step runs during discovery or staging.
- Latest scan discovered 32 available updates. Nothing was installed.

### Integration test
Run:
  py -3 D:\spideyy\DeviceOS\scripts\test_integrations.py

The tests exercise policy outcomes for all three hook adapters and the update staging/approval gate. Simulated tests are not a substitute for restarting each live client and checking that the hooks actually loaded.
