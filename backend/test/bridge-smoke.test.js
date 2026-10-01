'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');

test('isolated Bridge enforces device authentication, approval, replay, and idempotent alerts',{skip:!process.env.OPSPILOT_E2E_BRIDGE_URL},async()=>{
  const base=process.env.OPSPILOT_E2E_BRIDGE_URL;const apiKey=process.env.OPSPILOT_API_KEY;const approverKey=process.env.OPSPILOT_APPROVER_KEY;
  assert.ok(apiKey&&approverKey&&apiKey!==approverKey);
  const get=async(path,key)=>fetch(base+path,{headers:key?{'x-opspilot-key':key}:{}});
  assert.equal((await get('/api/alerts')).status,401);
  assert.equal((await get('/api/alerts','invalid-test-key')).status,401);
  assert.equal((await get('/api/alerts',apiKey)).status,200);
  const payload={source:'e2e',fingerprint:'duplicate-event',severity:'warning',title:'Duplicate delivery test',details:{test:true}};
  const postAlert=()=>fetch(base+'/api/alerts',{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey},body:JSON.stringify(payload)});
  const first=await postAlert();const firstData=await first.json();assert.equal(first.status,201);
  const duplicate=await postAlert();const duplicateData=await duplicate.json();assert.equal(duplicate.status,201);assert.equal(duplicateData.alert.id,firstData.alert.id);
  const alerts=await (await get('/api/alerts?limit=100',apiKey)).json();assert.equal(alerts.alerts.filter(a=>a.source==='e2e'&&a.fingerprint==='duplicate-event').length,1);
  const proposal=await fetch(base+'/api/remediations',{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey},body:JSON.stringify({actionType:'collect_health',target:'test-device',rationale:'Exercise approval boundary safely.',parameters:{}})});assert.equal(proposal.status,201);const remediation=(await proposal.json()).remediation;
  const decision=base+`/api/remediations/${remediation.id}/decision`;
  assert.equal((await fetch(decision,{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey},body:JSON.stringify({decision:'approved'})})).status,403);
  assert.equal((await fetch(decision,{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey,'x-opspilot-approver-key':'invalid'},body:JSON.stringify({decision:'approved'})})).status,403);
  const approved=await fetch(decision,{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey,'x-opspilot-approver-key':approverKey},body:JSON.stringify({decision:'approved'})});assert.equal(approved.status,200);const result=await approved.json();assert.equal(result.execution,'disabled');
  assert.equal((await fetch(decision,{method:'POST',headers:{'content-type':'application/json','x-opspilot-key':apiKey,'x-opspilot-approver-key':approverKey},body:JSON.stringify({decision:'approved'})})).status,409);
  assert.equal((await fetch(base+'/api/execute',{method:'POST',headers:{'x-opspilot-key':apiKey,'content-type':'application/json'},body:'{}'})).status,404);
});
