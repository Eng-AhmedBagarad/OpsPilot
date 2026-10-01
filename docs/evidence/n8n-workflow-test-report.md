# n8n workflow test report

Run date: 2026-09-29  
Environment: disposable `opspilot-e2e` n8n service importing [the signed consumer](../../n8n/workflows/opspilot-event-consumer.json).

Result: **passed**.

The real isolated webhook forwarded the signed event to OpsPilot. A valid HMAC/timestamp/expiry envelope returned `verified: true`; the same event returned an idempotent duplicate response; changing the payload while retaining the original signature was rejected. Backend checks also cover invalid signature, replay-window failure, expired event, event-ID payload conflict, allow-listed event types, event history and audit persistence.

The workflow has no command, filesystem, or SSH node. It cannot approve or execute an operation; it returns application verification results only. Example Email/Telegram, approval and recovery workflows remain inactive simulation templates with no credentials.
