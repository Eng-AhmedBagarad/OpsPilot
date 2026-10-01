# Python automation Phase 4 Windows HTTPS/Health test report

Date: 2026-09-30

## Scope

Phase 4 moves configured Windows Health discovery and operation lifecycle calls to the signed Python automation service. The existing Node `WindowsBridgeAdapter` remains the guarded fallback whenever Python automation is not configured.

The Python adapter calls only the authenticated, server-side Windows Health API using four fixed read-only routes: status, exact service, exact drive, and System or Application events. It contains no PowerShell, CMD, Bash, shell, or generic command interface. HTTPS is required outside the isolated test mode; test-only HTTP is explicitly supplied only for the disposable Docker Bridge network.

## Results

| Suite | Result |
| --- | --- |
| Backend, PostgreSQL, security, Bridge, n8n, adapters and workflow regression | **22 passed, 0 failed** |
| Python automation, Linux and Windows fake-transport tests | **16 passed, 0 failed** |
| Chromium Playwright customer journey | **3 passed, 0 failed** |
| Compose validation, frontend production build in the Docker image, and disposable Docker image builds | **Passed** |

The Windows tests cover successful discovery and capability detection; supported and unsupported actions; malformed Health API data; timeout, unreachable endpoint, API authentication failure and non-success response; strict parameter checks; verification success, failure and unknown timeout; policy and authorization denial; tenant context, correlation and audit evidence; idempotent signed contract selection; target-host pinning; fixed route/limit enforcement; and absence of the Bridge key from discovery output.

## Boundary

All Windows behavior used a deterministic fake HTTP transport. No PDC-SRV, production or real Windows device, production credential, Cloudflare service, firewall rule, live PostgreSQL, or live n8n instance was accessed.
