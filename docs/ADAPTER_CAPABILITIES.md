# Adapter capability status

The authenticated API endpoint `/api/capabilities` and the customer **Capabilities** page use the explicit values **Implemented**, **Tested**, **Simulated**, **Planned**, and **Unsupported**. `backend/src/capabilities.js` is the source registry. A protocol/profile name by itself never marks a vendor as supported. The per-device API continues to report adapter support/reason and records the discovered capabilities.

Capabilities are opt-in per adapter and protocol. Vendor names accepted for inventory are not vendor implementations.

| Device family / protocol | Implemented | Simulated/tested | Unsupported |
| --- | --- | --- | --- |
| Windows / HTTPS through OpsPilot Bridge and Windows Health API | Bridge authentication, bounded health/service/disk/event diagnostics, allow-listed operation proposal, human approval, execution verification | Simulator covers end-to-end operations; real Windows Health API needs a configured elevated host service | Direct remote PowerShell/WinRM, arbitrary commands, unsupported endpoints |
| Linux / SSH | SSH connectivity, host-key fingerprint pinning, key authentication, bounded CPU/memory/disk/service/log reads and allow-listed service restart with verification | Simulator lifecycle only; no real SSH target available in this environment | Password SSH, shell passthrough, unpinned host keys |
| Network / HTTPS REST | DNS resolution validation, address filtering and IP pinning, TLS verification, timeout and redirect refusal, reachability only | HTTPS adapter unit tests use controlled DNS/request doubles | SNMP, NETCONF, ICMP, vendor inventory, telemetry and configuration changes |

The specific capabilities are intentionally narrower than broad device claims: Windows CPU/memory fields are **Unsupported** by the present Health API; Linux safe actions are allow-listed and policy/approval controlled; Network HTTPS is only generic reachability. Simulator data is labeled **Simulated**.

## Vendor extension points

The registry sequence for future implementations is device type → vendor → protocol → capability → adapter. Cisco, Juniper, MikroTik, Fortinet, Palo Alto, Aruba/HPE, Arista, Ubiquiti, Huawei, Dell, Extreme, Check Point, and SonicWall are not claimed as supported: a generic reachability profile does not implement any vendor API. Each needs an independently tested protocol adapter, vendor capability map, credential handling, and postcondition verification before it can be enabled.

The current generic network adapter advertises HTTPS reachability and explicitly marks vendor inventory, SNMP, NETCONF, SSH commands, and appliance actions unsupported.
