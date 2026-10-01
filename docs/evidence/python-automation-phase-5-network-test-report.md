# Python automation Phase 5 network HTTPS test report

Date: 2026-09-30

## Scope

Phase 5 moves configured network-device discovery to the signed Python automation service. The migration preserves the existing vendor-neutral HTTPS reachability behavior only. The Node network adapter remains the guarded fallback when Python automation is not configured.

The adapter makes one fixed `HEAD /` HTTPS probe. It validates the enrolled host, blocks loopback, metadata, link-local, multicast and local service targets, validates and pins DNS results, uses hostname SNI and default certificate validation, rejects redirects, limits declared response size, and enforces eight-second DNS and connection/request timeouts. It supports only bounded Basic or Bearer credentials. It exposes no network operation actions, SNMP, NETCONF, SSH, ICMP, vendor REST API, inventory, configuration, backup, or command interface.

## Results

| Suite | Result |
| --- | --- |
| Backend, PostgreSQL, security, Bridge, n8n, adapters and workflow regression | **23 passed, 0 failed** |
| Python automation, Linux, Windows and network fake-transport tests | **20 passed, 0 failed** |
| Chromium Playwright customer journey | **3 passed, 0 failed** |
| Compose validation, frontend production build in Docker, and disposable Docker image builds | **Passed** |

The network tests cover target blocking, DNS validation and timeout, DNS-result pinning, hostname SNI, certificate failure, redirect rejection, fixed method and path, request timeout, 401 reachability, 503 unreachability, bounded Basic/Bearer credentials, response guards, disabled network actions, capability disclosure, and secret non-disclosure.

## Boundary

All network behavior used deterministic fake transports, resolvers, sockets and TLS contexts. No production or real network device, credential, Cloudflare service, firewall rule, live PostgreSQL, or live n8n instance was accessed.
