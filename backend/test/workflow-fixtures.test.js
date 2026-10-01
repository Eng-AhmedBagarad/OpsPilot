'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const local=path.join(__dirname,'workflows');const base=fs.existsSync(local)?local:path.join(__dirname,'../../n8n/workflows');
const load=file=>JSON.parse(fs.readFileSync(path.join(base,file),'utf8'));
test('isolated n8n event consumer contains no command, filesystem, or SSH execution node',()=>{const wf=load('opspilot-event-consumer.json');assert.equal(wf.active,true);assert.ok(wf.nodes.some(n=>n.type==='n8n-nodes-base.webhook'));assert.ok(wf.nodes.some(n=>n.name.includes('authorization and event verification')));assert.ok(wf.nodes.some(n=>n.type==='n8n-nodes-base.respondToWebhook'));assert.ok(wf.nodes.every(n=>!['n8n-nodes-base.executeCommand','n8n-nodes-base.readWriteFile','n8n-nodes-base.ssh'].includes(n.type)));});
test('example email, Telegram, approval, and recovery workflows stay inactive and simulation-only',()=>{const files=['examples/alert-email-telegram-audit.json','examples/approval-gated-operation.json','examples/recovery-notification-incident-update.json'];for(const file of files){const wf=load(file);assert.equal(wf.active,false,file);assert.ok(wf.nodes.every(n=>!n.credentials),`${file} contains no credentials`);assert.ok(wf.nodes.every(n=>!['n8n-nodes-base.executeCommand','n8n-nodes-base.readWriteFile','n8n-nodes-base.ssh'].includes(n.type)),`${file} has no unsafe execution nodes`);const text=JSON.stringify(wf);assert.match(text,/simulation:true/);assert.doesNotMatch(text,/https?:\/\/(?!example\.invalid)/);}});
