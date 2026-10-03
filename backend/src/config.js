'use strict';
const path=require('node:path');
const {loadCredentialKey}=require('./security');
function bool(value,fallback=false){if(value===undefined||value==='')return fallback;if(value==='true')return true;if(value==='false')return false;throw new Error('Boolean configuration values must be true or false.');}
function accountEmailConfig(env,production){
  const enabled=bool(env.OPSPILOT_ACCOUNT_EMAIL_ENABLED,production);if(!enabled)return Object.freeze({enabled:false});
  const required=['OPSPILOT_PUBLIC_APP_URL','OPSPILOT_ACCOUNT_SMTP_HOST','OPSPILOT_ACCOUNT_SMTP_PORT','OPSPILOT_ACCOUNT_SMTP_USER','OPSPILOT_ACCOUNT_SMTP_PASSWORD','OPSPILOT_ACCOUNT_SMTP_FROM'];
  for(const key of required)if(!env[key]||/REPLACE_|CHANGE_ME|^example$/i.test(env[key]))throw new Error(`${key} must be configured when account lifecycle email is enabled.`);
  if(env.OPSPILOT_ACCOUNT_SMTP_SECURE!=='true')throw new Error('OPSPILOT_ACCOUNT_SMTP_SECURE must be true when account lifecycle email is enabled.');
  let publicUrl;try{publicUrl=new URL(env.OPSPILOT_PUBLIC_APP_URL);}catch{throw new Error('OPSPILOT_PUBLIC_APP_URL must be a valid HTTPS URL.');}
  if(publicUrl.protocol!=='https:'||publicUrl.username||publicUrl.password)throw new Error('OPSPILOT_PUBLIC_APP_URL must be a valid HTTPS URL without embedded credentials.');
  const port=Number(env.OPSPILOT_ACCOUNT_SMTP_PORT);if(!Number.isInteger(port)||port<1||port>65535)throw new Error('OPSPILOT_ACCOUNT_SMTP_PORT is invalid.');
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(env.OPSPILOT_ACCOUNT_SMTP_FROM)||env.OPSPILOT_ACCOUNT_SMTP_HOST.length>253)throw new Error('Account lifecycle SMTP host or sender is invalid.');
  return Object.freeze({enabled:true,publicUrl:publicUrl.toString(),host:env.OPSPILOT_ACCOUNT_SMTP_HOST,port,user:env.OPSPILOT_ACCOUNT_SMTP_USER,password:env.OPSPILOT_ACCOUNT_SMTP_PASSWORD,from:env.OPSPILOT_ACCOUNT_SMTP_FROM});
}
function loadConfig(env=process.env) {
  const production=env.NODE_ENV==='production';
  const sessionSecret=env.OPSPILOT_SESSION_SECRET;
  if(!sessionSecret||sessionSecret.length<32)throw new Error('OPSPILOT_SESSION_SECRET must contain at least 32 characters.');
  const credentialKey=loadCredentialKey(env.OPSPILOT_CREDENTIAL_KEY);
  for(const key of ['PGHOST','PGUSER','PGPASSWORD','PGDATABASE'])if(env[key]===undefined||env[key]==='')throw new Error(`${key} must be configured.`);
  const port=Number(env.PORT||3000);if(!Number.isInteger(port)||port<1||port>65535)throw new Error('PORT is invalid.');
  const accountEmail=accountEmailConfig(env,production);
  return Object.freeze({
    nodeEnv:env.NODE_ENV||'development',production,port,host:env.HOST||'0.0.0.0',
    sessionSecret,credentialKey,secureCookies:env.COOKIE_SECURE?env.COOKIE_SECURE==='true':production,
    pool:{host:env.PGHOST,port:Number(env.PGPORT||5432),database:env.PGDATABASE,user:env.PGUSER,password:env.PGPASSWORD,max:12,connectionTimeoutMillis:5000,idleTimeoutMillis:30000,ssl:env.PGSSL==='true'?{rejectUnauthorized:true}:undefined},
    bridgeUrl:env.BRIDGE_BASE_URL||'',bridgeApiKey:env.OPSPILOT_API_KEY||'',windowsTargetHost:env.OPSPILOT_WINDOWS_HOST||'',
    aiEndpoint:env.OPSPILOT_AI_ENDPOINT||'',aiModel:env.OPSPILOT_AI_MODEL||'',
    n8nWebhookUrl:env.OPSPILOT_N8N_WEBHOOK_URL||'',n8nWebhookSecret:env.OPSPILOT_N8N_WEBHOOK_SECRET||'',
    automationUrl:env.OPSPILOT_AUTOMATION_URL||'',automationSecret:env.OPSPILOT_AUTOMATION_SHARED_SECRET||'',
    accountEmail,
    trustProxy:env.TRUST_PROXY==='true',approvalTtlSeconds:Math.max(60,Math.min(86400,Number(env.OPSPILOT_APPROVAL_TTL_SECONDS)||900)),
    schemaPath:env.OPSPILOT_SCHEMA_PATH||path.join(__dirname,'database','schema.sql'),
    monitorIntervalMs:Math.max(30000,Math.min(3600000,Number(env.OPSPILOT_MONITOR_INTERVAL_MS)||60000)),
  });
}
module.exports={loadConfig};
