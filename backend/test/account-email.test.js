'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {AccountEmailService,accountLink}=require('../src/account-email');
const {loadConfig}=require('../src/config');
const token='A'.repeat(43);
const smtp={enabled:true,publicUrl:'https://portal.example.test/',host:'smtp.example.test',port:465,user:'account-mailer',password:'not-a-real-secret',from:'accounts@example.test'};
test('transactional account email uses strict TLS and confines the token to a URL fragment',async()=>{
  let options,message;const service=new AccountEmailService({config:smtp,transportFactory:value=>{options=value;return{sendMail:async value=>{message=value;}};}});
  await service.deliver({purpose:'password_reset',email:'person@example.test',token,expiresAt:'2030-01-01T00:00:00.000Z'});
  assert.equal(options.secure,true);assert.equal(options.requireTLS,true);assert.equal(options.tls.rejectUnauthorized,true);assert.equal(options.tls.minVersion,'TLSv1.2');assert.equal(message.to,'person@example.test');assert.equal(message.subject,'Reset your OpsPilot password');
  const link=message.text.match(/https:\/\/[^\s]+/)[0];const url=new URL(link);assert.equal(url.search,'');assert.match(url.hash,/^#\/account\/reset\?token=/);assert.equal(url.hash.includes(token),true);
});
test('transactional email rejects invalid inputs and hides SMTP failures',async()=>{
  const service=new AccountEmailService({config:smtp,transportFactory:()=>({sendMail:async()=>{throw new Error('smtp password rejected');}})});
  await assert.rejects(()=>service.deliver({purpose:'invitation',email:'person@example.test',token,expiresAt:'2030-01-01T00:00:00.000Z'}),error=>error.code==='ACCOUNT_EMAIL_DELIVERY_FAILED'&&!/password/i.test(error.message));
  assert.throws(()=>accountLink('https://portal.example.test/','password_reset','invalid'),/account_email_request_invalid/);
});
test('production configuration requires account lifecycle SMTP over TLS while test configuration remains opt-in',()=>{
  const base={NODE_ENV:'production',OPSPILOT_SESSION_SECRET:'s'.repeat(32),OPSPILOT_CREDENTIAL_KEY:'a'.repeat(64),PGHOST:'postgres',PGUSER:'app',PGPASSWORD:'password',PGDATABASE:'opspilot'};
  assert.throws(()=>loadConfig(base),/OPSPILOT_PUBLIC_APP_URL/);
  const config=loadConfig({...base,OPSPILOT_PUBLIC_APP_URL:'https://portal.example.test',OPSPILOT_ACCOUNT_SMTP_HOST:'smtp.example.test',OPSPILOT_ACCOUNT_SMTP_PORT:'465',OPSPILOT_ACCOUNT_SMTP_USER:'mailer',OPSPILOT_ACCOUNT_SMTP_PASSWORD:'password',OPSPILOT_ACCOUNT_SMTP_FROM:'accounts@example.test',OPSPILOT_ACCOUNT_SMTP_SECURE:'true'});assert.equal(config.accountEmail.enabled,true);assert.equal(config.accountEmail.password,'password');
  assert.throws(()=>loadConfig({...base,OPSPILOT_PUBLIC_APP_URL:'http://portal.example.test',OPSPILOT_ACCOUNT_SMTP_HOST:'smtp.example.test',OPSPILOT_ACCOUNT_SMTP_PORT:'465',OPSPILOT_ACCOUNT_SMTP_USER:'mailer',OPSPILOT_ACCOUNT_SMTP_PASSWORD:'password',OPSPILOT_ACCOUNT_SMTP_FROM:'accounts@example.test',OPSPILOT_ACCOUNT_SMTP_SECURE:'true'}),/HTTPS/);
  const testConfig=loadConfig({...base,NODE_ENV:'test'});assert.equal(testConfig.accountEmail.enabled,false);
});
