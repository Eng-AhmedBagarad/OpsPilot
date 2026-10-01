'use strict';
const path=require('node:path');
const {loadCredentialKey}=require('./security');
function loadConfig(env=process.env) {
  const production=env.NODE_ENV==='production';
  const sessionSecret=env.OPSPILOT_SESSION_SECRET;
  if(!sessionSecret||sessionSecret.length<32)throw new Error('OPSPILOT_SESSION_SECRET must contain at least 32 characters.');
  const credentialKey=loadCredentialKey(env.OPSPILOT_CREDENTIAL_KEY);
  for(const key of ['PGHOST','PGUSER','PGPASSWORD','PGDATABASE'])if(env[key]===undefined||env[key]==='')throw new Error(`${key} must be configured.`);
  const port=Number(env.PORT||3000);if(!Number.isInteger(port)||port<1||port>65535)throw new Error('PORT is invalid.');
  return Object.freeze({
    nodeEnv:env.NODE_ENV||'development',production,port,host:env.HOST||'0.0.0.0',
    sessionSecret,credentialKey,secureCookies:env.COOKIE_SECURE?env.COOKIE_SECURE==='true':production,
    pool:{host:env.PGHOST,port:Number(env.PGPORT||5432),database:env.PGDATABASE,user:env.PGUSER,password:env.PGPASSWORD,max:12,connectionTimeoutMillis:5000,idleTimeoutMillis:30000,ssl:env.PGSSL==='true'?{rejectUnauthorized:true}:undefined},
    bridgeUrl:env.BRIDGE_BASE_URL||'',bridgeApiKey:env.OPSPILOT_API_KEY||'',windowsTargetHost:env.OPSPILOT_WINDOWS_HOST||'',
    aiEndpoint:env.OPSPILOT_AI_ENDPOINT||'',aiModel:env.OPSPILOT_AI_MODEL||'',
    n8nWebhookUrl:env.OPSPILOT_N8N_WEBHOOK_URL||'',n8nWebhookSecret:env.OPSPILOT_N8N_WEBHOOK_SECRET||'',
    automationUrl:env.OPSPILOT_AUTOMATION_URL||'',automationSecret:env.OPSPILOT_AUTOMATION_SHARED_SECRET||'',
    trustProxy:env.TRUST_PROXY==='true',approvalTtlSeconds:Math.max(60,Math.min(86400,Number(env.OPSPILOT_APPROVAL_TTL_SECONDS)||900)),
    schemaPath:env.OPSPILOT_SCHEMA_PATH||path.join(__dirname,'database','schema.sql'),
    monitorIntervalMs:Math.max(30000,Math.min(3600000,Number(env.OPSPILOT_MONITOR_INTERVAL_MS)||60000)),
  });
}
module.exports={loadConfig};
