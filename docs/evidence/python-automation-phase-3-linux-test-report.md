# Python automation Phase 3 Linux SSH test report

Date: 2026-09-30

## Scope

Phase 3 moves the configured Linux SSH discovery and operation lifecycle to the signed Python automation service. The Node Linux `ssh2` path remains a guarded fallback when Python automation is not configured.

The Python adapter uses Paramiko at the Linux adapter boundary. It opens a timed connection, computes the presented SSH host-key SHA-256 fingerprint, compares it with the enrolled pin before public-key authentication, and rejects mismatches. It provides no generic command interface: the adapter selects fixed internal command templates only after action allow-list and parameter-schema validation.

## Results

| Suite | Result |
| --- | --- |
| Backend, PostgreSQL, security, Bridge, n8n, adapter and workflow regression | **21 passed, 0 failed** |
| Python automation and Linux fake-SSH tests | **12 passed, 0 failed** |
| Chromium Playwright customer journey | **3 passed, 0 failed** |
| Compose validation, frontend production build and disposable Docker image builds | **Passed** |

The Python suite covers the signed contract; unknown actions; schema validation; policy, authorization and tenant rejection; idempotency; correlation and audit evidence; discovery and capability reporting; unsupported action rejection; approved action execution; execution failure; verification success, failure and unknown timeout; host-key mismatch before authentication; and secret absence from capability/audit output.

## Boundary

All SSH behavior was exercised using an isolated fake transport. No production or real Linux endpoint, credential, host key, network, or shell was used. This validates the Python adapter contract and security behavior, while live Linux connectivity remains **Planned**.
