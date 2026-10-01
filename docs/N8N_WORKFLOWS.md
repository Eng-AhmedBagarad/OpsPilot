# Internal n8n event and example workflows

The production event contract is **OpsPilot outbox → signed n8n webhook → OpsPilot signature/timestamp/expiry/idempotency validator → application result → audit**. The application validator is the trust boundary; n8n is an internal trigger/orchestrator and receives no permission to authorize or execute operations. The live n8n instance is not modified by these files.

`n8n/workflows/opspilot-event-consumer.json` is imported only by the disposable E2E Compose override. It forwards the event and signed headers to `/api/internal/n8n/consume`, waits for the response, and returns the result to the originating delivery. The backend enforces a five-minute request replay window, signed one-day event expiry, constant-time HMAC comparison, a strict event type allow-list, organization UUID validation, verified event-ID uniqueness, payload-hash conflict rejection, attempt history, and audit records. Delivery retries remain in the outbox with bounded backoff; accepted execution results are idempotent.

## Safe example workflows

The JSON files in `n8n/workflows/examples/` are inactive, simulation-only templates. They contain no provider credentials and make no network calls. Email/Telegram outputs go to clearly named test sinks (`example.invalid` and `TEST-ONLY`). The approval example demonstrates an immutable request snapshot and handoff to OpsPilot; its output explicitly denies n8n execution. Real provider delivery remains the application notification provider’s responsibility and requires customer configuration in the product.

## Flow sketches

```mermaid
sequenceDiagram
  participant App as OpsPilot outbox
  participant N8N as Internal n8n webhook
  participant Gate as OpsPilot event verifier
  participant DB as PostgreSQL event history
  App->>N8N: event + timestamp + HMAC + expiry
  N8N->>Gate: forward payload and signed headers
  Gate->>Gate: validate signature, age, expiry, type
  Gate->>DB: deduplicate event ID and persist result
  Gate-->>N8N: verified/idempotent result or rejection
  N8N-->>App: result response (retry on failure)
  Gate->>DB: audit verification and attempts
```

```mermaid
flowchart LR
  A[Alert] --> E[Email test sink]
  A --> T[Telegram test sink]
  E --> U[Audit preview]
  T --> U
  H[High-risk proposal] --> P[OpsPilot exact approval]
  P --> X[OpsPilot execution request]
  X --> V[Fresh verification]
  R[Recovery evidence] --> N[Notification preview]
  R --> I[Incident update preview]
```

The three example workflow files are **Simulated**, not active provider integrations. Only the signed event consumer is activated in the isolated test n8n service.
