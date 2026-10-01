'use strict';
const nodemailer=require('nodemailer');
const {encryptJson,decryptJson}=require('./security');
const PROVIDERS={
  smtp:{required:['host','port','from','to'],optional:['secure','user','password']},
  telegram:{required:['botToken','chatId'],optional:[]},
};
function validateProvider(provider,config){
  const schema=PROVIDERS[provider];if(!schema)throw new Error('Unsupported notification provider.');
  for(const field of schema.required)if(config[field]===undefined||config[field]===null||config[field]==='')throw new Error(`Missing ${field}.`);
  const allowed=new Set([...schema.required,...schema.optional]);for(const key of Object.keys(config))if(!allowed.has(key))throw new Error(`Unexpected notification setting: ${key}.`);
  if(provider==='smtp'&&(!Number.isInteger(Number(config.port))||Number(config.port)<1||Number(config.port)>65535||typeof config.host!=='string'||config.host.length>253||typeof config.from!=='string'||typeof config.to!=='string'))throw new Error('Invalid SMTP settings.');
  if(provider==='telegram'&&(!/^\d{5,12}:[A-Za-z0-9_-]{20,128}$/.test(config.botToken)||String(config.chatId).length>128))throw new Error('Invalid Telegram settings.');
}
class NotificationService {
  constructor({pool,credentialKey,audit,transportFactory=nodemailer.createTransport,fetchImpl=fetch}){this.pool=pool;this.key=credentialKey;this.audit=audit;this.transportFactory=transportFactory;this.fetch=fetchImpl;}
  async save(orgId,userId,provider,name,settings,enabled=true){
    validateProvider(provider,settings);
    const payload=encryptJson(settings,this.key);
    const result=await this.pool.query(`INSERT INTO opspilot_app.notification_integrations(org_id,provider,name,encrypted_config,enabled)
      VALUES($1,$2,$3,$4,$5) ON CONFLICT(org_id,provider,name) DO UPDATE SET encrypted_config=EXCLUDED.encrypted_config,enabled=EXCLUDED.enabled,updated_at=now() RETURNING id,provider,name,enabled,created_at,updated_at`,[orgId,provider,name,payload,enabled]);
    await this.audit({orgId,actorId:userId,action:'notification.integration_saved',resourceType:'notification_integration',resourceId:result.rows[0].id,outcome:'success',details:{provider,name}});return result.rows[0];
  }
  async list(orgId){const result=await this.pool.query('SELECT id,provider,name,enabled,created_at,updated_at FROM opspilot_app.notification_integrations WHERE org_id=$1 ORDER BY created_at',[orgId]);return result.rows;}
  async get(orgId,id){const result=await this.pool.query('SELECT * FROM opspilot_app.notification_integrations WHERE org_id=$1 AND id=$2',[orgId,id]);if(!result.rowCount)throw Object.assign(new Error('Notification integration not found.'),{status:404});return result.rows[0];}
  async verify(provider,settings){
    validateProvider(provider,settings);
    if(provider==='smtp'){const tx=this.transportFactory({host:settings.host,port:Number(settings.port),secure:settings.secure===true,requireTLS:settings.secure!==true,auth:settings.user?{user:settings.user,pass:settings.password}:undefined,connectionTimeout:6000,greetingTimeout:6000,socketTimeout:8000});await tx.verify();return{ok:true,provider};}
    const response=await this.fetch('https://api.telegram.org/bot'+settings.botToken+'/getMe',{signal:AbortSignal.timeout(8000),redirect:'error'});if(!response.ok)throw new Error(`Provider returned status ${response.status}.`);const body=await response.json();if(!body.ok)throw new Error('Telegram rejected the bot token.');return{ok:true,provider,botName:body.result?.username||null};
  }
  async deliver(orgId,eventType,message,refs={}){
    const integrations=await this.pool.query('SELECT * FROM opspilot_app.notification_integrations WHERE org_id=$1 AND enabled=true',[orgId]);
    let preferences=null;if(refs.deviceId){const device=await this.pool.query('SELECT metadata->\'onboarding\'->\'notificationPreferences\' AS prefs FROM opspilot_app.devices WHERE org_id=$1 AND id=$2',[orgId,refs.deviceId]);preferences=device.rows[0]?.prefs||null;}
    const targets=integrations.rows.length?integrations.rows:[{provider:'none',id:null,name:'No configured provider'}];
    const outcomes=[];
    for(const integration of targets){let status='sent';let errorCode=null;const channel=integration.provider==='smtp'?'email':integration.provider==='telegram'?'telegram':null;const suppressed=channel&&preferences&&preferences[channel]===false;
      try{
        if(suppressed)status='suppressed';
        else if(integration.provider==='none')throw Object.assign(new Error('No provider is configured.'),{code:'NOT_CONFIGURED'});
        else {
        const settings=decryptJson(integration.encrypted_config,this.key);
        if(integration.provider==='smtp'){const tx=this.transportFactory({host:settings.host,port:Number(settings.port),secure:settings.secure===true,requireTLS:settings.secure!==true,auth:settings.user?{user:settings.user,pass:settings.password}:undefined,connectionTimeout:6000,greetingTimeout:6000,socketTimeout:8000});await tx.sendMail({from:settings.from,to:settings.to,subject:`OpsPilot ${eventType.replace(/[_.]/g,' ')}`,text:message});}
        else if(integration.provider==='telegram'){const response=await this.fetch('https://api.telegram.org/bot'+settings.botToken+'/sendMessage',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({chat_id:settings.chatId,text:message.slice(0,4000)}),signal:AbortSignal.timeout(8000),redirect:'error'});if(!response.ok)throw Object.assign(new Error('Notification provider rejected delivery.'),{code:`HTTP_${response.status}`});const result=await response.json();if(!result.ok)throw Object.assign(new Error('Notification provider rejected delivery.'),{code:'PROVIDER_REJECTED'});}
        else throw Object.assign(new Error('Unsupported provider.'),{code:'UNSUPPORTED_PROVIDER'});
        }
      }catch(error){status='failed';errorCode=String(error.code||error.name||'DELIVERY_FAILED').slice(0,80);}
      const saved=await this.pool.query(`INSERT INTO opspilot_app.notification_deliveries(org_id,incident_id,alert_id,provider,event_type,status,error_code)
        VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,status,error_code`,[orgId,refs.incidentId||null,refs.alertId||null,integration.provider,eventType,status,errorCode]);
      await this.audit({orgId,actorId:null,action:'notification.delivery',resourceType:'notification_delivery',resourceId:saved.rows[0].id,outcome:status,details:{provider:integration.provider,eventType,errorCode}});
      outcomes.push(saved.rows[0]);
    }
    return outcomes;
  }
}
module.exports={NotificationService,validateProvider,PROVIDERS};
