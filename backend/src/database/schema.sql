CREATE SCHEMA IF NOT EXISTS opspilot_app;
CREATE TABLE IF NOT EXISTS opspilot_app.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (length(name) BETWEEN 2 AND 160),
  slug text NOT NULL UNIQUE,
  plan text NOT NULL DEFAULT 'community',
  settings jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS opspilot_app.users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE,
  display_name text NOT NULL,
  password_hash text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  email_verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz
);
ALTER TABLE opspilot_app.users ADD COLUMN IF NOT EXISTS email_verified_at timestamptz;
CREATE TABLE IF NOT EXISTS opspilot_app.organization_members (
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES opspilot_app.users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner','admin','operator','viewer')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(org_id,user_id)
);
CREATE TABLE IF NOT EXISTS opspilot_app.sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES opspilot_app.users(id) ON DELETE CASCADE,
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  csrf_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  FOREIGN KEY(org_id,user_id) REFERENCES opspilot_app.organization_members(org_id,user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON opspilot_app.sessions(expires_at) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS opspilot_app.account_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  purpose text NOT NULL CHECK (purpose IN ('email_verification','password_reset','invitation')),
  token_hash text NOT NULL UNIQUE,
  user_id uuid REFERENCES opspilot_app.users(id) ON DELETE CASCADE,
  org_id uuid REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  email text,
  role text CHECK (role IN ('admin','operator','viewer')),
  created_by uuid REFERENCES opspilot_app.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  CHECK ((purpose='invitation' AND user_id IS NULL AND org_id IS NOT NULL AND email IS NOT NULL AND role IS NOT NULL) OR
         (purpose IN ('email_verification','password_reset') AND user_id IS NOT NULL AND org_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS account_tokens_lookup_idx ON opspilot_app.account_tokens(token_hash,purpose) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS opspilot_app.credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  kind text NOT NULL CHECK (kind IN ('ssh_key','windows_api','snmp_v3','https_api','smtp','telegram','ai_provider')),
  encrypted_payload text NOT NULL,
  created_by uuid NOT NULL REFERENCES opspilot_app.users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(org_id,id),
  UNIQUE(org_id,name)
);

CREATE TABLE IF NOT EXISTS opspilot_app.devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
  hostname text,
  host_address text,
  port integer,
  protocol text NOT NULL,
  device_type text NOT NULL CHECK (device_type IN ('windows','linux','network','simulator')),
  vendor text,
  model text,
  platform text,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','online','degraded','offline','disabled')),
  credential_id uuid,
  adapter_id text NOT NULL,
  capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  last_seen_at timestamptz,
  last_check_at timestamptz,
  created_by uuid NOT NULL REFERENCES opspilot_app.users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(org_id,id),
  FOREIGN KEY(org_id,credential_id) REFERENCES opspilot_app.credentials(org_id,id) ON DELETE SET NULL (credential_id)
);
CREATE INDEX IF NOT EXISTS devices_org_status_idx ON opspilot_app.devices(org_id,status,updated_at DESC);

CREATE TABLE IF NOT EXISTS opspilot_app.telemetry (
  id bigserial PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  device_id uuid NOT NULL,
  collected_at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL,
  data jsonb NOT NULL,
  FOREIGN KEY(org_id,device_id) REFERENCES opspilot_app.devices(org_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS telemetry_device_time_idx ON opspilot_app.telemetry(org_id,device_id,collected_at DESC);

CREATE TABLE IF NOT EXISTS opspilot_app.alert_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  metric text NOT NULL,
  operator text NOT NULL CHECK (operator IN ('lt','lte','gt','gte','eq','ne')),
  threshold numeric NOT NULL,
  severity text NOT NULL CHECK (severity IN ('info','warning','critical')),
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(org_id,id),
  UNIQUE(org_id,name)
);
CREATE TABLE IF NOT EXISTS opspilot_app.incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  device_id uuid,
  alert_id uuid,
  title text NOT NULL,
  description text NOT NULL DEFAULT '',
  severity text NOT NULL CHECK (severity IN ('info','warning','critical')),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','pending_approval','remediating','monitoring','resolved','closed')),
  ai_analysis jsonb,
  opened_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(org_id,device_id) REFERENCES opspilot_app.devices(org_id,id) ON DELETE SET NULL (device_id),
  UNIQUE(org_id,id)
);
CREATE TABLE IF NOT EXISTS opspilot_app.alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  device_id uuid,
  incident_id uuid,
  rule_id uuid,
  fingerprint text NOT NULL,
  source text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('info','warning','critical')),
  title text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  occurrence_count integer NOT NULL DEFAULT 1,
  acknowledged_by uuid REFERENCES opspilot_app.users(id),
  resolved_at timestamptz,
  FOREIGN KEY(org_id,device_id) REFERENCES opspilot_app.devices(org_id,id) ON DELETE SET NULL (device_id),
  FOREIGN KEY(org_id,incident_id) REFERENCES opspilot_app.incidents(org_id,id) ON DELETE SET NULL (incident_id),
  FOREIGN KEY(org_id,rule_id) REFERENCES opspilot_app.alert_rules(org_id,id) ON DELETE SET NULL (rule_id),
  UNIQUE(org_id,id),
  UNIQUE(org_id,fingerprint)
);
CREATE INDEX IF NOT EXISTS alerts_org_status_idx ON opspilot_app.alerts(org_id,status,last_seen DESC);
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='incidents_org_alert_fk' AND conrelid='opspilot_app.incidents'::regclass) THEN
    ALTER TABLE opspilot_app.incidents ADD CONSTRAINT incidents_org_alert_fk FOREIGN KEY(org_id,alert_id) REFERENCES opspilot_app.alerts(org_id,id) ON DELETE SET NULL (alert_id);
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS opspilot_app.incident_timeline (
  id bigserial PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  incident_id uuid NOT NULL,
  event_type text NOT NULL,
  actor_id uuid REFERENCES opspilot_app.users(id) ON DELETE SET NULL,
  message text NOT NULL,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(org_id,incident_id) REFERENCES opspilot_app.incidents(org_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS incident_timeline_idx ON opspilot_app.incident_timeline(org_id,incident_id,created_at);

CREATE TABLE IF NOT EXISTS opspilot_app.policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  name text NOT NULL,
  risk_level text NOT NULL CHECK (risk_level IN ('low','medium','high','destructive')),
  mode text NOT NULL CHECK (mode IN ('automatic','policy_controlled','approval_required','never_automatic')),
  conditions jsonb NOT NULL DEFAULT '{}'::jsonb,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(org_id,risk_level)
);

CREATE TABLE IF NOT EXISTS opspilot_app.operations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  device_id uuid NOT NULL,
  incident_id uuid,
  action_id text NOT NULL,
  action_name text NOT NULL,
  description text NOT NULL,
  risk_level text NOT NULL CHECK (risk_level IN ('low','medium','high','destructive')),
  parameters jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL CHECK (status IN ('proposed','policy_check','approval_required','approved','auto_approved','executing','verifying','verified','failed','unknown','rejected','expired')),
  requested_by uuid NOT NULL REFERENCES opspilot_app.users(id),
  approved_by uuid REFERENCES opspilot_app.users(id),
  expires_at timestamptz NOT NULL,
  started_at timestamptz,
  finished_at timestamptz,
  result jsonb,
  verification jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(org_id,device_id) REFERENCES opspilot_app.devices(org_id,id) ON DELETE CASCADE,
  FOREIGN KEY(org_id,incident_id) REFERENCES opspilot_app.incidents(org_id,id) ON DELETE SET NULL (incident_id),
  UNIQUE(org_id,id)
);
CREATE INDEX IF NOT EXISTS operations_org_status_idx ON opspilot_app.operations(org_id,status,created_at DESC);
CREATE TABLE IF NOT EXISTS opspilot_app.approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  operation_id uuid NOT NULL,
  requested_by uuid NOT NULL REFERENCES opspilot_app.users(id),
  decided_by uuid REFERENCES opspilot_app.users(id),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired')),
  action_snapshot jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  decision_reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  FOREIGN KEY(org_id,operation_id) REFERENCES opspilot_app.operations(org_id,id) ON DELETE CASCADE,
  UNIQUE(org_id,operation_id)
);

CREATE TABLE IF NOT EXISTS opspilot_app.notification_integrations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  provider text NOT NULL CHECK (provider IN ('smtp','telegram')),
  name text NOT NULL,
  encrypted_config text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(org_id,provider,name)
);
CREATE TABLE IF NOT EXISTS opspilot_app.notification_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  incident_id uuid,
  alert_id uuid,
  provider text NOT NULL,
  event_type text NOT NULL,
  status text NOT NULL CHECK (status IN ('queued','sent','failed','suppressed')),
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(org_id,incident_id) REFERENCES opspilot_app.incidents(org_id,id) ON DELETE SET NULL (incident_id),
  FOREIGN KEY(org_id,alert_id) REFERENCES opspilot_app.alerts(org_id,id) ON DELETE SET NULL (alert_id)
);
ALTER TABLE opspilot_app.notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_status_check;
ALTER TABLE opspilot_app.notification_deliveries ADD CONSTRAINT notification_deliveries_status_check CHECK (status IN ('queued','sent','failed','suppressed'));
CREATE TABLE IF NOT EXISTS opspilot_app.audit_logs (
  id bigserial PRIMARY KEY,
  org_id uuid REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  actor_id uuid REFERENCES opspilot_app.users(id) ON DELETE SET NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text,
  outcome text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  request_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_org_time_idx ON opspilot_app.audit_logs(org_id,created_at DESC);
CREATE TABLE IF NOT EXISTS opspilot_app.workflow_outbox (
  id bigserial PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','failed')),
  attempts integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
ALTER TABLE opspilot_app.workflow_outbox ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS workflow_outbox_due_idx ON opspilot_app.workflow_outbox(status,next_attempt_at,id) WHERE status='queued';
CREATE TABLE IF NOT EXISTS opspilot_app.n8n_event_history (
  id bigserial PRIMARY KEY,
  event_id text NOT NULL,
  organization_id uuid REFERENCES opspilot_app.organizations(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  payload_hash text NOT NULL,
  verification text NOT NULL CHECK (verification IN ('verified','rejected')),
  status text NOT NULL CHECK (status IN ('received','completed','rejected','failed')),
  result jsonb,
  failure_reason text,
  attempts integer NOT NULL DEFAULT 1,
  received_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz
);
CREATE INDEX IF NOT EXISTS n8n_event_org_time_idx ON opspilot_app.n8n_event_history(organization_id,received_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS n8n_event_verified_id_idx ON opspilot_app.n8n_event_history(event_id) WHERE verification='verified';
