# Python automation Phase 1 test report

Run date: 2026-09-29  
Environment: disposable `opspilot-e2e` Docker project only.

Result: **28 automated checks passed, 0 failed**.

| Suite | Result | Coverage |
| --- | --- | --- |
| Python automation contract | 4 passed | Action allow-list; unknown action and invalid parameter rejection; risk/policy/authorization denial; tenant context; HMAC signature; idempotency; high-risk approval lifecycle; adapter selection; v1 contract output. |
| Existing backend / PostgreSQL / security suite | 21 passed | Regression of tenant isolation, approvals, verification, n8n, Bridge, adapters, HTTP security and workflow fixtures. |
| Chromium customer suite | 3 passed | Isolated application configured to call the Python automation service during operation proposal, plus customer UI flow, approval rejection, session handling and notification opt-outs. |

The automation service is reachable only on the internal Docker network. The Node API signs the v1 decision request with the generated isolated shared secret; the Python service rejects missing, stale or invalid signatures and does not expose command-text execution endpoints.

Two test-assembly defects were found and fixed during verification: an invalid pinned Python image digest and omission of the Python test directory from its test image. No production configuration or live service was accessed.
