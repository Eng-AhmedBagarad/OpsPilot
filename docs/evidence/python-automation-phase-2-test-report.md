# Python automation Phase 2 test report

Date: 2026-09-29

## Scope

The signed Python `v1` lifecycle contract was tested with the deterministic, shell-free simulator adapter only. The tested lifecycle is `DISCOVER → PLAN → POLICY_CHECK → APPROVAL/AUTO_APPROVAL → EXECUTE → VERIFY → VERIFIED/FAILED/UNKNOWN → AUDIT`.

The simulator performs no shell, PowerShell, Bash, CMD, SSH, WinRM, device, provider, or external-service operation. It returns deterministic capability, execution, verification, correlation, tenant and audit evidence.

## Results

| Suite | Result |
| --- | --- |
| Isolated Node/backend regression, PostgreSQL lifecycle, security, adapters and n8n webhook checks | **21 passed, 0 failed** |
| Python automation service tests | **6 passed, 0 failed** |
| Chromium Playwright customer journey | **3 passed, 0 failed** |
| Compose validation, frontend production build and Docker image builds | **Passed** within `scripts/Test-E2E.ps1` |

The Python tests cover signed contract acceptance, forged-signature rejection, unknown-action and invalid-parameter rejection, risk/policy/authorization/tenant checks, adapter selection, approval-required lifecycle, safe automatic lifecycle, discovery and capabilities, simulated execution, successful/failed/unknown verification, idempotency, correlation and structured audit evidence.

## Boundary

Python execution is verified only for `deviceType: simulator`. The current Node Windows, Linux and network adapters remain in use for real-device work, with the Phase 1 guarded Node fallback retained. This evidence does not certify real-device Python automation or production readiness.
