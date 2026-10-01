# Python automation architecture audit

Audit date: 2026-09-30

## Decision

**Phases 1–5 are implemented and tested; the migration is not complete.** Python is authoritative for signed operation-proposal decisions, the simulator lifecycle, configured Linux SSH, configured Windows HTTPS/Health, and configured network HTTPS discovery: action allow-list and schemas, risk, policy, authorization context, discovery, plan, approval gate, execution, verification, correlation, idempotency and structured audit evidence. Node remains the guarded fallback for Linux, Windows and network.

The Python service is an active internal dependency in the isolated application configuration. Its v1 HMAC contract fails closed on invalid signatures or authorization context. Existing Node execution remains until equivalent Python execution and adapter tests exist.

## Current implementation

| Component | Current language / mechanism | Assessment |
| --- | --- | --- |
| Action allow-list and parameter validation | Python: `automation/opspilot_automation/actions/` | **Migrated Phase 1**. Node retains its legacy fallback catalogue only when Python is not configured. |
| Risk policy and proposal lifecycle decision | Python: `automation/opspilot_automation/policy/`, `risk/`, `lifecycle/` | **Migrated Phase 1**. Approval persistence, execution and verification remain Node until their Python migration. |
| Device discovery and monitoring orchestration | Python: `automation/opspilot_automation/adapters/` for simulator, Linux, Windows and network HTTPS discovery | **Phases 3–5 migrated and tested.** Node calls signed Python discovery for configured Linux, Windows and network devices and retains a fallback when Python is unavailable. |
| Simulator adapter | Python: `automation/opspilot_automation/adapters/simulator.py` | **Migrated Phase 2.** Deterministic, shell-free discovery, execution and verification evidence. Node simulator remains as the guarded legacy path. |
| Linux adapter | Python Paramiko: `automation/opspilot_automation/adapters/linux.py`; Node.js `ssh2` fallback | **Migrated Phase 3.** Paramiko verifies a pinned SHA-256 host fingerprint before public-key authentication. Commands are a fixed internal catalogue; no generic remote-shell API exists. Fake-transport tests cover discovery, execution, failure, verification and timeout outcomes. Live-device validation remains planned. |
| Windows adapter | Python HTTPS client to Bridge; Node.js fallback | **Migrated Phase 4.** Python calls only fixed authenticated Health API routes, matches the approved target, enforces timeout and accepts no shell or PowerShell input. The Health API uses PowerShell/CIM only inside the Windows-specific service. |
| Network adapter | Python HTTPS reachability; Node.js fallback | **Migrated Phase 5.** Python makes only a fixed `HEAD /` HTTPS probe with host/DNS validation and pinning, TLS validation, SNI, redirect rejection and timeout bounds. SNMP, SSH, NETCONF and vendor APIs remain unimplemented. |
| Bridge | Node.js HTTPS proxy / audit API | Not an OS automation engine. It remains a service during staged migration; the Python Windows adapter is its configured caller. |
| n8n | Node-based workflow runtime | Internal event transport only; it does not authorize or execute OpsPilot operations. No change is required for this requirement. |
| Deployment and E2E scripts | PowerShell | Operator/test tooling, not the product automation core. No change is required. |

## What is correctly isolated and must remain so

- `WindowsHealthApi/HealthApi.ps1` contains Windows CIM and event/service calls. It is a Windows-only read-only adapter endpoint, not a core orchestration dependency.
- Linux commands are constant, bounded adapter commands; action parameters are allow-listed and validated before use. There is no arbitrary shell execution route.
- No core path invokes PowerShell, Bash or CMD. n8n excludes command, filesystem and SSH nodes.
- Authentication, tenant isolation, approvals, immutable action snapshots, post-action verification, and audit persistence remain authoritative in OpsPilot and must not move into scripts or AI prompts.

## Required migration to meet the requirement

1. Add Python SNMP, NETCONF, network SSH, macOS or cloud adapters only when each is separately implemented and independently tested.
2. Retain the Node fallbacks until each corresponding Python path has production validation.

## Status by platform

| Platform | Status |
| --- | --- |
| Python core automation decisions | **Implemented/Tested, Phase 1** — signed v1 decision authority. |
| Python simulator lifecycle | **Implemented/Tested, Phase 2** — signed discovery, planning, policy/approval gate, execution, verification and audit evidence; six isolated Python tests pass. |
| Python Linux SSH lifecycle | **Implemented/Tested, Phase 3** — signed discovery, planning, policy/approval gate, fixed-command execution and fresh verification. Pinned SHA-256 host key precedes public-key authentication; 12 isolated fake-transport tests pass. Live endpoint testing is **Planned**. |
| Windows adapter | **Implemented/Tested in Python with fake Health API transport, Phase 4**; Node Bridge fallback remains. Live endpoint validation is **Planned**. |
| Linux adapter | **Implemented/Tested in Python with fake SSH transport**; Node fallback remains. Live endpoint validation is **Planned**. |
| macOS adapter | **Unsupported**. |
| Network HTTPS reachability | **Implemented/Tested in Python with fake transport, Phase 5**; Node fallback remains. Live endpoint validation is **Planned**. |
| SNMP, NETCONF, network SSH, vendor APIs | **Unsupported**. |
| Cloud adapters | **Unsupported**. |
