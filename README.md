# OpsPilot

OpsPilot is a multi-tenant IT operations console and API for authenticated device inventory, health monitoring, alerting, incident investigation, policy-gated operations, human approvals, post-action verification, and audit history. AI analysis is advisory. Destructive actions are disabled.

## Components

- `frontend/` is the React and TypeScript single-page console. It uses the same-origin API, secure sessions, and CSRF protection.
- `backend/` is the Express API and scheduler. It encrypts organization credentials with AES-256-GCM, hashes passwords with scrypt, scopes all operational data by organization, and stores a signed n8n webhook outbox.
- `backend/src/database/schema.sql` creates the SaaS data model in the separate `opspilot_app` schema. Existing `public` n8n tables and any legacy `opspilot` tables are left intact.
- `database/create-service-roles.sql` creates separate least-privilege application and Bridge database roles. It prompts for role names and passwords interactively and does not echo passwords.
- `Bridge/` provides a server-side, API-key-protected route to the configured Windows Health API. Its tables live in `opspilot_bridge`.
- `WindowsHealthApi/HealthApi.ps1` exposes read-only Windows host, service, disk, and event-log diagnostics.
- `n8n/` keeps existing workflow data. Workflows remain operator-managed; OpsPilot does not activate notification or remediation workflows.
- `docker-compose.yaml` binds PostgreSQL, n8n, and the Bridge to host loopback. The SaaS app, Bridge, and Cloudflare Tunnel are opt-in profiles.

## Deployment configuration

Copy `.env.example` to a private `.env`, retain the existing PostgreSQL database name, owner credentials, data directory, n8n data directory, and n8n encryption key. Do not rotate or replace the existing database or n8n credentials during an upgrade.

As a database administrator, run `database/create-service-roles.sql` in an interactive psql session connected to the existing database. Use distinct high-entropy passwords at its silent prompts. Put the same values in `OPSPILOT_DB_USER`, `OPSPILOT_DB_PASSWORD`, `OPSPILOT_BRIDGE_DB_USER`, and `OPSPILOT_BRIDGE_DB_PASSWORD` in `.env`. The application role owns only `opspilot_app`; the Bridge role owns only `opspilot_bridge`. The API refuses to start until its session secret, credential-encryption key, and database connection are configured.

For production, provide the real public HTTPS editor and webhook URLs, set `N8N_PROTOCOL=https`, `N8N_SECURE_COOKIE=true`, and `COOKIE_SECURE=true`, and use an existing Cloudflare Tunnel token and configured Cloudflare ingress/Access policy. Start only the profiles required by the environment. A tunnel does not create DNS, Access rules, ingress routes, or a Windows network path. Keep PostgreSQL and Bridge unpublished outside host loopback; publish only the intended authenticated web entry point through the existing edge configuration.

Windows onboarding uses one server-configured Bridge target (`OPSPILOT_WINDOWS_HOST`) and a pre-existing Health API reachable from the Docker network. Supply its actual URL, a TLS certificate trusted by the container's trust store, and a distinct `OPSPILOT_API_KEY` through the operator-owned environment. HTTP is rejected by default. No host, tunnel, credential, certificate, or public hostname is fabricated by the repository.

## Operations and safety

The simulator is isolated and is the only built-in test target. Linux uses SSH with a pinned SHA-256 host fingerprint and fixed diagnostic commands. Windows uses the existing read-only Health API. Network devices currently support only bounded HTTPS reachability; hostname resolution is checked once and pinned to the request, metadata/local service targets are blocked, normal TLS verification remains enabled, and redirects are not followed. Vendor inventory and SNMP/NETCONF/SSH/ICMP operations are explicitly reported unsupported.

Read-only actions can run under the organization policy. Medium-risk actions require explicit policy allowance. State-changing high-risk actions require approval from a different organization member, bind to an action snapshot, expire, and are checked against fresh post-action evidence. Destructive actions cannot be proposed or executed. AI can recommend allow-listed diagnostics but has no execution path. Audit events redact credential-like fields.

## Verification

`backend` unit tests cover the role matrix, credential encryption/redaction, action allowlists, simulator execution and verification, target validation, and Linux parsing. `backend/test/integration.test.js` is an opt-in HTTP plus PostgreSQL lifecycle test covering registration, tenancy, alerts, AI fallback, policy execution, independent approval, verification, recovery, and prohibited actions. `frontend` has a strict TypeScript check and production Vite build. Bridge tests cover its authenticated routes.

## Deployment status

The code is prepared for deployment after operator-owned roles/secrets and external endpoints are configured. n8n workflows remain operator-managed; the existing host's activation state is preserved during deployment work.

## Current host deployment gate

Host checks on 2026-09-29 found the existing `opspilot-postgres` and `opspilot-n8n` containers running with their persistent project bind mounts intact. The n8n encryption key is present in its existing settings file, its health endpoint returns HTTP 200, and the live PostgreSQL database still contains 138 `public` tables. The existing n8n database contains two workflows, one active. A metadata-only node-type inventory found no Execute Command, SSH, or local-file nodes; workflow names, definitions, parameters, and credentials were not read. A private, Git-ignored PostgreSQL archive was created at `database/backups/opspilot-live-20260929-013801.dump` and passed `pg_restore` archive validation; the existing n8n settings file was also preserved at `database/backups/n8n-settings-20260929.json`. Both backups have restricted Windows ACLs. No live database schema or records were changed.

The proposed n8n shell/SSH/local-file node exclusions and read-only container restrictions passed a separate no-network startup/health smoke test without mounting the live n8n data. This does not verify the existing active workflow's signed OpsPilot event processing.

The existing containers still publish PostgreSQL on wildcard host port 5432 and n8n on wildcard host port 5678. The hardened Compose source removes PostgreSQL host publication, binds n8n to loopback, blocks n8n shell/SSH/local-file nodes, and applies a read-only container filesystem with dropped Linux capabilities; source configuration does not change already-running containers. The app, Bridge, and Windows Health API were not listening locally; no project `.env` is present. Recreating the existing services is therefore blocked until the operator supplies the existing database/n8n connection configuration in a protected `.env`; substituting example values could disconnect n8n from its database. Restricting Windows host firewall rules is also blocked by the current account's lack of administrator rights. Keep the deployment status **not ready** until actual host bindings are restricted and verified, the operator service roles/secrets and Windows/API trust configuration are installed, and a live application-to-Bridge-to-Windows-to-n8n lifecycle test passes. The current database tables and n8n data must remain intact during that cutover.
