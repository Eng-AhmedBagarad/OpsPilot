'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');

test('isolated application image serves its built UI and protects the real API',{skip:!process.env.OPSPILOT_E2E_APP_URL},async()=>{
  const origin=process.env.OPSPILOT_E2E_APP_URL;
  const health=await fetch(origin+'/health');assert.equal(health.status,200);assert.equal((await health.json()).database,'ready');
  const page=await fetch(origin+'/');assert.equal(page.status,200);const html=await page.text();assert.match(html,/OpsPilot · Operations/);
  const asset=html.match(/src="([^"]+\.js)"/)?.[1];assert.ok(asset,'built frontend JavaScript asset is linked');
  const javascript=await fetch(new URL(asset,origin));assert.equal(javascript.status,200);const bundle=await javascript.text();
  for(const label of ['Dashboard','Devices','Alerts','Incidents','Operations','Approvals','Audit','Policies','Settings'])assert.ok(bundle.includes(label),`built application contains the ${label} view`);
  assert.equal((await fetch(origin+'/api/devices')).status,401);
});
