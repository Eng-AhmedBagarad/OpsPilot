const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const pg = require('pg');

const calls = [];
pg.Pool = class FakePool {
  async query(sql, values = []) {
    calls.push({ sql, values });
    if (sql.includes('INSERT INTO opspilot_bridge.alerts')) return { rows: [{ id: '00000000-0000-4000-8000-000000000001', source: values[0], fingerprint: values[1], severity: values[2], status: 'open' }] };
    if (sql.includes('INSERT INTO opspilot_bridge.audit_events')) return { rows: [] };
    if (sql.includes('INSERT INTO opspilot_bridge.remediation_requests')) return { rows: [{ id: '00000000-0000-4000-8000-000000000002', status: 'pending_approval' }] };
    if (sql.includes("UPDATE opspilot_bridge.remediation_requests SET status")) return { rows: [{ id: values[2], status: values[0] }] };
    if (sql === 'SELECT 1') return { rows: [{ '?column?': 1 }] };
    if (sql.includes('SELECT id,occurred_at')) return { rows: [] };
    return { rows: [] };
  }
  async end() {}
};
process.env.OPSPILOT_API_KEY = 'test-api-key-that-is-long-enough-for-tests';
process.env.OPSPILOT_APPROVER_KEY = 'test-approver-key-that-is-also-long-enough';
process.env.PGHOST = 'localhost';
process.env.PGUSER = 'test';
process.env.PGPASSWORD = 'test';
process.env.PGDATABASE = 'test';
process.env.HEALTH_API_URL = 'https://127.0.0.1:1/health';
const app = require('../server');
let server;
let base;
before(async () => {
  server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => new Promise(resolve => server.close(resolve)));

test('startup rejects an HTTP Windows API URL unless explicitly opted in', () => {
  const child = spawnSync(process.execPath, ['-e', "require('./server')"], {
    cwd: path.resolve(__dirname, '..'),
    env: { ...process.env, OPSPILOT_API_KEY: 'validation-only-bridge-key-long-enough', PGHOST: 'localhost', PGUSER: 'test', PGPASSWORD: 'test', PGDATABASE: 'test', HEALTH_API_URL: 'http://host.invalid/health', HEALTH_API_ALLOW_HTTP: 'false' },
    encoding: 'utf8',
  });
  assert.notEqual(child.status, 0);
  assert.match(child.stderr, /must use HTTPS/);
});

test('public liveness reports a ready database', async () => {
  const response = await fetch(`${base}/health`);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).database, 'ready');
});
test('diagnostic endpoints reject missing credentials', async () => {
  const response = await fetch(`${base}/api/status`);
  assert.equal(response.status, 401);
});
test('host health proxies only to the configured API and writes an audit event', async () => {
  const originalFetch = global.fetch;
  global.fetch = async (url, options) => {
    assert.equal(url.hostname, '127.0.0.1');
    assert.equal(options.headers['X-OpsPilot-Key'], process.env.OPSPILOT_API_KEY);
    return Response.json({ host: 'test-host' });
  };
  try {
    const response = await originalFetch(`${base}/api/status`, { headers: { 'x-opspilot-key': process.env.OPSPILOT_API_KEY } });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).data.host, 'test-host');
    assert.equal(calls.some(call => call.sql.includes('INSERT INTO opspilot_bridge.audit_events') && call.values.includes('diagnostic.host_health')), true);
  } finally {
    global.fetch = originalFetch;
  }
});
test('alert ingestion validates input, persists, and audits', async () => {
  const response = await fetch(`${base}/api/alerts`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-opspilot-key': process.env.OPSPILOT_API_KEY },
    body: JSON.stringify({ source: 'test', fingerprint: 'host:disk:C', severity: 'warning', title: 'Disk space low', details: { freePercent: 8 } }),
  });
  assert.equal(response.status, 201);
  assert.equal((await response.json()).alert.status, 'open');
  assert.equal(calls.some(call => call.sql.includes('INSERT INTO opspilot_bridge.audit_events')), true);
});
test('invalid alert is rejected without database writes', async () => {
  const beforeCount = calls.length;
  const response = await fetch(`${base}/api/alerts`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-opspilot-key': process.env.OPSPILOT_API_KEY },
    body: JSON.stringify({ source: 'test', fingerprint: 'x', severity: 'urgent', title: 'x' }),
  });
  assert.equal(response.status, 400);
  assert.equal(calls.length, beforeCount);
});
test('remediation requires approval credentials and records approval without executing', async () => {
  const create = await fetch(`${base}/api/remediations`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-opspilot-key': process.env.OPSPILOT_API_KEY },
    body: JSON.stringify({ actionType: 'service.restart', target: 'sample-service', rationale: 'Proposed after repeated service failure.', parameters: {} }),
  });
  assert.equal(create.status, 201);
  const decisionUrl = `${base}/api/remediations/00000000-0000-4000-8000-000000000002/decision`;
  const denied = await fetch(decisionUrl, { method: 'POST', headers: { 'content-type': 'application/json', 'x-opspilot-key': process.env.OPSPILOT_API_KEY }, body: JSON.stringify({ decision: 'approved' }) });
  assert.equal(denied.status, 403);
  const approved = await fetch(decisionUrl, { method: 'POST', headers: { 'content-type': 'application/json', 'x-opspilot-key': process.env.OPSPILOT_API_KEY, 'x-opspilot-approver-key': process.env.OPSPILOT_APPROVER_KEY }, body: JSON.stringify({ decision: 'approved' }) });
  assert.equal(approved.status, 200);
  assert.equal((await approved.json()).execution, 'disabled');
});
