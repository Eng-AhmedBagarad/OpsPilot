# Device onboarding flow

```mermaid
flowchart TD
  A[1 · Choose device family] --> B[2 · Enter endpoint and credentials]
  B --> C[3 · Test connection and discover capabilities]
  C --> D{Connection and discovery pass?}
  D -- No --> E[Show safe failure and warnings; allow correction]
  E --> B
  D -- Yes --> F[4 · Select notifications]
  F --> G[5 · Choose monitoring / policy preference]
  G --> H[6 · Review exact configuration]
  H --> I[Save through authenticated OpsPilot API]
  I --> J[Server retests, stores encrypted credential, discovers, monitors, audits]
```

The browser never calls Bridge, n8n, or PostgreSQL. The API validates target addresses and adapter protocol, tests the endpoint server-side, and only stores the device after review. Customer notification preferences reference provider integrations already configured by an organization administrator. Automation preference is advisory and cannot override organization policy or approval requirements.

`Custom` is visibly unavailable while no adapter exists. URL/API maps to the generic HTTPS reachability adapter, not vendor management. A simulator option is explicitly marked isolated/test-only and is accepted only in test mode.
