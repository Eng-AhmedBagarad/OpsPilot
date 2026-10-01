const express = require('express');
const helmet = require('helmet');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
const API_KEY = process.env.OPSPILOT_API_KEY;
const APPROVER_KEY = process.env.OPSPILOT_APPROVER_KEY;
const HEALTH_API = process.env.HEALTH_API_URL;
if (!API_KEY || API_KEY.length < 32) throw new Error('OPSPILOT_API_KEY must be at least 32 characters.');
if (API_KEY.includes('REPLACE_')) throw new Error('OPSPILOT_API_KEY must be replaced before deployment.');
if (APPROVER_KEY && (APPROVER_KEY.length < 32 || APPROVER_KEY.includes('REPLACE_') || safeEqual(APPROVER_KEY, API_KEY))) throw new Error('OPSPILOT_APPROVER_KEY must be a distinct secret of at least 32 characters.');
if (!process.env.PGHOST || !process.env.PGUSER || !process.env.PGPASSWORD || !process.env.PGDATABASE) throw new Error('PostgreSQL connection environment is incomplete.');
let healthApiUrl;
try { healthApiUrl = new URL(HEALTH_API); } catch { throw new Error('HEALTH_API_URL must be a valid URL.'); }
if (!['https:', 'http:'].includes(healthApiUrl.protocol) || (healthApiUrl.protocol === 'http:' && process.env.HEALTH_API_ALLOW_HTTP !== 'true') || healthApiUrl.username || healthApiUrl.password) throw new Error('HEALTH_API_URL must use HTTPS and must not include embedded credentials.');
const pool = new Pool({ max: 10, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000, ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: true } : undefined });
app.disable('x-powered-by');
if (process.env.TRUST_PROXY === 'true') app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json({ limit: '64kb', strict: true }));
app.use((req, res, next) => {
  req.requestId = crypto.randomUUID();
  res.setHeader('X-Request-Id', req.requestId);
  res.setHeader('Cache-Control', 'no-store');
  next();
});
const rateBuckets = new Map();
app.use((req, res, next) => {
  const now = Date.now();
  const key = req.ip;
  const bucket = rateBuckets.get(key);
  if (!bucket || now >= bucket.reset) rateBuckets.set(key, { count: 1, reset: now + 60000 });
  else if (++bucket.count > 120) return res.status(429).json({ error: 'Rate limit exceeded', requestId: req.requestId });
  if (rateBuckets.size > 10000) for (const [ip, value] of rateBuckets) if (now >= value.reset) rateBuckets.delete(ip);
  next();
});
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && 'body' in err) return res.status(400).json({ error: 'Invalid JSON', requestId: req.requestId });
  return next(err);
});

function authenticate(req, res, next) {
  const key = req.get('x-opspilot-key');
  if (!safeEqual(key, API_KEY)) return res.status(401).json({ error: 'Unauthorized', requestId: req.requestId });
  req.actor = 'api-client';
  next();
}
function requireApprover(req, res, next) {
  if (!APPROVER_KEY || !safeEqual(req.get('x-opspilot-approver-key'), APPROVER_KEY)) return res.status(403).json({ error: 'Approver credentials are not configured or are invalid', requestId: req.requestId });
  req.approver = 'authorized-approver';
  req.actor = req.approver;
  next();
}
async function audit(req, eventType, target, outcome, details = {}) {
  await pool.query('INSERT INTO opspilot_bridge.audit_events(actor,event_type,request_id,target,outcome,details) VALUES($1,$2,$3,$4,$5,$6)', [req.actor || req.approver || 'system', eventType, req.requestId, target || null, outcome, details]);
}
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.get('/health', asyncRoute(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ service: 'OpsPilot Bridge', status: 'healthy', database: 'ready', time: new Date().toISOString() });
}));
app.get('/api/status', authenticate, asyncRoute(async (req, res) => {
  const response = await fetch(healthApiUrl, { headers: { 'X-OpsPilot-Key': API_KEY }, signal: AbortSignal.timeout(8000), redirect: 'error' });
  if (!response.ok) return res.status(502).json({ error: 'Windows Health API unavailable', upstreamStatus: response.status, requestId: req.requestId });
  const data = await response.json();
  await audit(req, 'diagnostic.host_health', null, 'succeeded');
  res.json({ source: 'Windows Health API', retrievedAt: new Date().toISOString(), data });
}));

const diagnosticRoutes = [
  ['/api/service/:name', p => `/service/${encodeURIComponent(p.name)}`, 'diagnostic.service'],
  ['/api/disk/:drive', p => `/disk/${encodeURIComponent(p.drive)}`, 'diagnostic.disk'],
  ['/api/events/:log', p => `/events/${encodeURIComponent(p.log)}`, 'diagnostic.events'],
];
for (const [route, pathFor, event] of diagnosticRoutes) app.get(route, authenticate, asyncRoute(async (req, res) => {
  if (route.includes(':name') && !/^[a-zA-Z0-9_.-]{1,128}$/.test(req.params.name)) return res.status(400).json({ error: 'Invalid service name' });
  if (route.includes(':drive') && !/^[a-zA-Z]$/.test(req.params.drive)) return res.status(400).json({ error: 'Invalid drive' });
  if (route.includes(':log') && !['System', 'Application'].includes(req.params.log)) return res.status(400).json({ error: 'Invalid event log' });
  const target = new URL(pathFor(req.params), healthApiUrl);
  if (event.endsWith('events')) target.searchParams.set('limit', String(Math.min(25, Math.max(1, Number.parseInt(req.query.limit, 10) || 10))));
  const upstream = await fetch(target, { headers: { 'X-OpsPilot-Key': API_KEY }, signal: AbortSignal.timeout(15000), redirect: 'error' });
  const data = await upstream.json().catch(() => ({}));
  await audit(req, event, req.params.name || req.params.drive || req.params.log, upstream.ok ? 'succeeded' : 'failed');
  res.status(upstream.status).json(data);
}));

app.post('/api/alerts', authenticate, asyncRoute(async (req, res) => {
  const { source, fingerprint, severity, title, details = {} } = req.body || {};
  if (typeof source !== 'string' || source.length < 1 || source.length > 128 || typeof fingerprint !== 'string' || fingerprint.length < 1 || fingerprint.length > 256 || !['info', 'warning', 'critical'].includes(severity) || typeof title !== 'string' || title.length < 1 || title.length > 500 || !details || typeof details !== 'object' || Array.isArray(details)) return res.status(400).json({ error: 'Invalid alert payload' });
  const { rows } = await pool.query(`INSERT INTO opspilot_bridge.alerts(source,fingerprint,severity,title,details) VALUES($1,$2,$3,$4,$5)
    ON CONFLICT(source,fingerprint) DO UPDATE SET severity=EXCLUDED.severity,title=EXCLUDED.title,details=EXCLUDED.details,last_seen=now(),status='open' RETURNING *`, [source, fingerprint, severity, title, details]);
  await audit(req, 'alert.upsert', rows[0].id, 'succeeded', { severity });
  res.status(201).json({ alert: rows[0] });
}));
app.get('/api/alerts', authenticate, asyncRoute(async (req, res) => {
  const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
  const { rows } = await pool.query('SELECT * FROM opspilot_bridge.alerts ORDER BY last_seen DESC LIMIT $1', [limit]);
  res.json({ alerts: rows });
}));
app.patch('/api/alerts/:id', authenticate, asyncRoute(async (req, res) => {
  if (!['acknowledged', 'resolved'].includes(req.body?.status) || !/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(400).json({ error: 'Invalid alert update' });
  const { rows } = await pool.query('UPDATE opspilot_bridge.alerts SET status=$1 WHERE id=$2 RETURNING *', [req.body.status, req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Alert not found' });
  await audit(req, `alert.${req.body.status}`, req.params.id, 'succeeded');
  res.json({ alert: rows[0] });
}));
app.get('/api/history', authenticate, asyncRoute(async (req, res) => {
  const limit = Math.min(200, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
  const { rows } = await pool.query('SELECT id,occurred_at,actor,event_type,target,outcome,details FROM opspilot_bridge.audit_events ORDER BY occurred_at DESC LIMIT $1', [limit]);
  res.json({ events: rows });
}));

// Remediation is proposal + dual control only. No route in this service executes an action.
app.post('/api/remediations', authenticate, asyncRoute(async (req, res) => {
  const { actionType, target, rationale, parameters = {} } = req.body || {};
  if (typeof actionType !== 'string' || !/^[a-z][a-z0-9_.-]{0,63}$/.test(actionType) || typeof target !== 'string' || target.length < 1 || target.length > 256 || typeof rationale !== 'string' || rationale.length < 10 || rationale.length > 2000 || !parameters || typeof parameters !== 'object' || Array.isArray(parameters)) return res.status(400).json({ error: 'Invalid remediation request' });
  const { rows } = await pool.query('INSERT INTO opspilot_bridge.remediation_requests(requested_by,action_type,target,rationale,parameters) VALUES($1,$2,$3,$4,$5) RETURNING *', [req.actor, actionType, target, rationale, parameters]);
  await audit(req, 'remediation.requested', rows[0].id, 'pending_approval', { actionType });
  res.status(201).json({ remediation: rows[0] });
}));
app.post('/api/remediations/:id/decision', authenticate, requireApprover, asyncRoute(async (req, res) => {
  const { decision } = req.body || {};
  if (!['approved', 'rejected'].includes(decision) || !/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(400).json({ error: 'Invalid approval decision' });
  const { rows } = await pool.query(`UPDATE opspilot_bridge.remediation_requests SET status=$1,approved_by=$2,approved_at=now()
    WHERE id=$3 AND status='pending_approval' AND requested_by <> $2 RETURNING *`, [decision, req.approver, req.params.id]);
  if (!rows.length) return res.status(409).json({ error: 'Request is not pending, does not exist, or cannot be approved by its requester' });
  await audit(req, `remediation.${decision}`, req.params.id, decision);
  res.json({ remediation: rows[0], execution: 'disabled' });
}));
app.get('/api/remediations', authenticate, asyncRoute(async (req, res) => {
  const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
  const { rows } = await pool.query('SELECT * FROM opspilot_bridge.remediation_requests ORDER BY created_at DESC LIMIT $1', [limit]);
  res.json({ remediations: rows });
}));

app.use((err, req, res, next) => {
  console.error(JSON.stringify({ requestId: req.requestId, errorType: err.name, code: err.code || 'UNAVAILABLE' }));
  if (res.headersSent) return next(err);
  res.status(503).json({ error: 'Service temporarily unavailable', requestId: req.requestId });
});

if (require.main === module) {
  const server = (async () => {
    try {
      const schemaPath = process.env.SCHEMA_PATH || '/schema/001-opspilot.sql';
      await pool.query(fs.readFileSync(schemaPath, 'utf8'));
      return app.listen(PORT, HOST, () => console.log(`OpsPilot Bridge listening on ${HOST}:${PORT}`));
    } catch (error) {
      console.error(JSON.stringify({ errorType: error.name, code: error.code || 'SCHEMA_INITIALIZATION_FAILED' }));
      process.exit(1);
    }
  })();
  let httpServer;
  server.then(value => { httpServer = value; });
  async function shutdown() { if (httpServer) httpServer.close(); await pool.end(); process.exit(0); }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
module.exports = app;
