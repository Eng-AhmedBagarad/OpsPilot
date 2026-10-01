# OpsPilot deployment readiness

**Deployment decision: NOT PRODUCTION READY.** Product behavior is implemented and verified in a disposable, isolated Docker environment. No live database, n8n instance, Cloudflare configuration, firewall, production credential, or operator-owned setting was read or changed.

## Verified isolated test gate — 2026-09-30

The `Test-E2E.ps1` equivalent Compose gate used a fresh disposable `opspilot-e2e` environment, rebuilt the frontend and Docker images, and completed all checks successfully. A stale ACL-protected prior `.env.e2e` file prevented reuse of that file; it was not read or used.

| Check | Result | Evidence |
| --- | --- | --- |
| Backend, PostgreSQL lifecycle, security, adapters, approval and workflow fixtures | **Tested** — 23 passed, 0 failed | [Test-E2E.ps1](../scripts/Test-E2E.ps1), backend test suite output |
| Chromium customer journey | **Tested** — 3 passed, 0 failed | [browser report](evidence/browser-test-report.md), [Playwright HTML report](evidence/playwright-report/index.html) |
| n8n signed event consumer | **Tested** — real isolated webhook accepted valid event and returned the app result; duplicate returned idempotently; tampered payload rejected | [workflow report](evidence/n8n-workflow-test-report.md), [workflow](../n8n/workflows/opspilot-event-consumer.json) |
| Docker / Compose | **Tested** — isolated app, PostgreSQL, Bridge and n8n became healthy; application, Bridge, E2E and browser images built | [docker-compose.e2e.yaml](../docker-compose.e2e.yaml) |
| Frontend production build | **Tested** — Vite production build included in application and E2E image builds | [Dockerfile](../Dockerfile) |
| Python automation, Phase 2 simulator lifecycle | **Tested** — 6 Python tests passed for signed lifecycle discovery, policy and authorization checks, approval gate, execution, verification outcomes, idempotency and audit evidence | [Phase 2 evidence](evidence/python-automation-phase-2-test-report.md) |
| Python automation, Phases 3–5 Linux SSH, Windows HTTPS/Health and network HTTPS | **Tested** — 20 Python tests passed using fake transports | [Phase 3 evidence](evidence/python-automation-phase-3-linux-test-report.md), [Phase 4 evidence](evidence/python-automation-phase-4-windows-test-report.md), [Phase 5 evidence](evidence/python-automation-phase-5-network-test-report.md) |

Browser coverage includes registration, successful and incorrect-password login, dashboard, six-step onboarding and discovery, device details, alerts, incidents, operations, approvals, audit, capabilities, organization settings, invalid device input, tenant isolation, independent approval rejection, session expiry, and logout. It also verifies unchecked Email and Telegram choices persist and an alert delivery is recorded as `suppressed` for an opt-out device using a test-only SMTP configuration.

Screenshots: [dashboard](evidence/browser-dashboard.png), [devices](evidence/browser-devices.png), [device details](evidence/browser-device-details.png), [alerts](evidence/browser-alerts.png), [approvals](evidence/browser-approvals.png), [audit](evidence/browser-audit-log.png), and [settings](evidence/browser-organization-settings.png).

## Capability and product status

| Area | Status | Scope of evidence |
| --- | --- | --- |
| Customer UI, onboarding and capability disclosure | **Implemented, Tested** | Browser flow and capability registry pass in isolation. |
| PostgreSQL persistence, audit, alerts, history and tenant isolation | **Implemented, Tested** | Disposable PostgreSQL lifecycle test passes. |
| Authentication, CSRF, session expiry and permissions | **Implemented, Tested** | API and browser checks pass. |
| AI analysis | **Implemented, Tested** | Local advisory fallback tested; external provider is **Planned** until configured by an operator. |
| Approval, exact action snapshot and verification | **Implemented, Tested** | Rejection, expiry, tamper detection and simulator verification tested. |
| Windows Health / Bridge safe diagnostics | **Implemented, Tested** | Controlled adapter and Bridge tests; a real Windows endpoint is **Planned** pending operator configuration. |
| Linux SSH diagnostics | **Implemented, Tested** | Host-key and bounded-adapter tests; a real SSH endpoint is **Planned**. |
| Network HTTPS reachability | **Implemented, Tested** | Python is canonical for configured discovery and fixed HTTPS reachability. Vendor APIs, SNMP, NETCONF, ICMP, SSH and appliance actions are **Unsupported**. |
| n8n event consumer and example workflows | **Implemented, Tested** | HMAC, timestamp, expiry, replay, event-ID deduplication, payload tampering, and isolated n8n response flow tested. Example Email/Telegram, approval, and recovery workflows are **Simulated** and inactive. |
| Email / Telegram delivery | **Implemented, Tested** for preference persistence and suppression | Real provider delivery is **Planned** until customer credentials are supplied. |
| Cloudflare and live cutover | **Blocked by operator configuration** | Not in this testing scope. |
| Python cross-platform automation core, Phase 1 | **Implemented, Tested** | Signed v1 Python decision authority covers action validation, risk, policy, authorization, lifecycle, adapter selection and verification requirements. [Evidence](evidence/python-automation-phase-1-test-report.md). Node adapters/execution remain pending migration. |
| Python simulator lifecycle, Phase 2 | **Implemented, Tested** | Python is authoritative for the signed simulator path: discovery, plan, policy decision, approval gate, execution, verification and structured audit evidence. [Evidence](evidence/python-automation-phase-2-test-report.md). Real-device execution remains in Node during staged migration. |
| Python Linux SSH lifecycle, Phase 3 | **Implemented, Tested** | Python is canonical for configured Linux discovery and operations: pinned host-key verification, bounded action execution, fresh verification and structured audit evidence. Tests use a fake SSH transport; live Linux validation remains **Planned**. [Evidence](evidence/python-automation-phase-3-linux-test-report.md). |
| Python Windows HTTPS/Health lifecycle, Phase 4 | **Implemented, Tested** | Python is canonical for configured Windows discovery and read-only Health API operations. It uses fixed authenticated HTTPS routes, target matching, timeout and fresh verification. Tests use a fake transport; live Windows validation remains **Planned**. Node Bridge remains a guarded fallback. [Evidence](evidence/python-automation-phase-4-windows-test-report.md). |
| Python network HTTPS discovery, Phase 5 | **Implemented, Tested** | Python is canonical for configured network discovery using one fixed, validated HTTPS reachability probe. It provides no operation actions or vendor protocols. Tests use fake transport, DNS and TLS dependencies; live network validation remains **Planned**. Node network adapter remains a guarded fallback. [Evidence](evidence/python-automation-phase-5-network-test-report.md). |

The customer does not receive n8n, PostgreSQL, or Bridge controls. n8n forwards only signed internal events; OpsPilot remains the authority for policy, approvals, execution permissions, verification, and audit records.

## Remaining external/operator work

- Production environment variables and secret-store values.
- An approved live Windows Health API target, real Linux/device endpoints, and scoped provider credentials if those integrations are required.
- Operator-authorized deployment, backup, network and Cloudflare procedures.
- Python migration of remaining adapters: macOS and cloud adapters remain planned or unsupported; network vendor protocols remain unsupported until separately implemented and tested.

These are intentionally outside the isolated product test and have not been attempted.
