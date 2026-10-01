# Browser test report

Run date: 2026-09-30  
Environment: disposable `opspilot-e2e` Docker project, Chromium in the isolated Playwright runner.

Result: **3 passed, 0 failed**.

The primary journey exercised registration, wrong-password handling, login, dashboard, device onboarding, discovery, device details, alerts, incidents, operations, approvals, audit, capabilities, organization settings, invalid device rejection, tenant isolation, independent approval rejection, expired session, and logout. Email and Telegram checkboxes were verified unchecked, persisted to the saved device, and produced a `suppressed` SMTP delivery after a simulated alert. No external provider was contacted.

Artifacts: [machine-readable results](playwright-results.json), [HTML report](playwright-report/index.html), [dashboard screenshot](browser-dashboard.png), and [device details screenshot](browser-device-details.png).
