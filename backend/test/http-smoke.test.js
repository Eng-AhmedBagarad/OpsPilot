'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {createApp}=require('../src/app');

test('HTTP app serves built console and enforces security headers and API authentication',async t=>{
  const pool={query:async sql=>{assert.equal(sql,'SELECT 1');return{rows:[{ready:1}],rowCount:1}}};
  const config={nodeEnv:'test',production:false,port:0,host:'127.0.0.1',sessionSecret:crypto.randomBytes(32).toString('base64url'),credentialKey:crypto.randomBytes(32),secureCookies:false,trustProxy:false,approvalTtlSeconds:900,bridgeUrl:'',bridgeApiKey:'',windowsTargetHost:'',n8nWebhookUrl:'',n8nWebhookSecret:''};
  const app=createApp({pool,config});const server=app.listen(0,'127.0.0.1');await new Promise(resolve=>server.once('listening',resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));const base=`http://127.0.0.1:${server.address().port}`;
  let response=await fetch(base+'/health');assert.equal(response.status,200);assert.equal((await response.json()).database,'ready');assert.ok(response.headers.get('content-security-policy'));assert.doesNotMatch(response.headers.get('content-security-policy')||'',/upgrade-insecure-requests/);assert.equal(response.headers.get('strict-transport-security'),null);assert.equal(response.headers.get('x-powered-by'),null);
  response=await fetch(base+'/');assert.equal(response.status,200);const html=await response.text();assert.match(html,/OpsPilot · Operations/);const asset=html.match(/src="([^"]+\.js)"/)?.[1];assert.ok(asset);response=await fetch(new URL(asset,base));assert.equal(response.status,200);assert.match(response.headers.get('content-type')||'',/javascript/);
  response=await fetch(base+'/api/devices');assert.equal(response.status,401);response=await fetch(base+'/api/auth/session');assert.equal(response.status,200);assert.equal((await response.json()).authenticated,false);
});
