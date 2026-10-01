CREATE SCHEMA IF NOT EXISTS opspilot_bridge;

CREATE TABLE IF NOT EXISTS opspilot_bridge.audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  actor text NOT NULL,
  event_type text NOT NULL,
  request_id text,
  target text,
  outcome text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS audit_events_time_idx ON opspilot_bridge.audit_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_type_idx ON opspilot_bridge.audit_events (event_type, occurred_at DESC);

CREATE TABLE IF NOT EXISTS opspilot_bridge.alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source text NOT NULL,
  fingerprint text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('info','warning','critical')),
  title text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE(source, fingerprint)
);

CREATE TABLE IF NOT EXISTS opspilot_bridge.remediation_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  requested_by text NOT NULL,
  action_type text NOT NULL,
  target text NOT NULL,
  rationale text NOT NULL,
  parameters jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('pending_approval','approved','rejected','executing','succeeded','failed','expired')),
  approved_by text,
  approved_at timestamptz,
  execution_started_at timestamptz,
  execution_finished_at timestamptz,
  verification jsonb,
  CHECK (approved_by IS NULL OR approved_by <> requested_by)
);
CREATE INDEX IF NOT EXISTS remediation_status_idx ON opspilot_bridge.remediation_requests (status, created_at DESC);
