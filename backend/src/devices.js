'use strict';
const net=require('node:net');
const crypto=require('node:crypto');
const {encryptJson,decryptJson}=require('./security');
const {adapterFor}=require('./adapters');
const {writeAudit,enqueueWorkflow}=require('./audit');

const TYPES=new Set(['windows','linux','network','simulator']);
const VENDORS=new Set(['cisco','juniper','arista','mikrotik','aruba','hpe','fortinet','palo_alto','sophos','ubiquiti','huawei','dell','extreme','checkpoint','sonicwall']);
function safeHost(input) {
  if(typeof input!=='string'||!input||input.length>253||/[\s/@?#%]/.test(input))throw Object.assign(new Error('Enter a hostname or IP address, without a URL scheme.'),{status:400});
  const host=input.replace(/^\[|\]$/g,'').toLowerCase();
  if(host==='localhost'||host.endsWith('.localhost')||host==='metadata.google.internal'||host.startsWith('169.254.'))throw Object.assign(new Error('Loopback and link-local metadata targets are not allowed.'),{status:400});
  const ipType=net.isIP(host);if(ipType===4&&(host.startsWith('127.')||host==='0.0.0.0'||host.startsWith('169.254.')))throw Object.assign(new Error('Loopback and link-local targets are not allowed.'),{status:400});if(ipType===6&&(host==='::1'||host==='::'||host.startsWith('fe80:')))throw Object.assign(new Error('Loopback and link-local targets are not allowed.'),{status:400});
  if(net.isIP(host)===0&&!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(host))throw Object.assign(new Error('Invalid hostname.'),{status:400});
  return host;
}
function validateDevice(body) {
  const b=body||{};if(typeof b.name!=='string'||b.name.trim().length<2||b.name.trim().length>160)throw Object.assign(new Error('Device name must contain 2–160 characters.'),{status:400});
  if(!TYPES.has(b.deviceType))throw Object.assign(new Error('Unsupported device type.'),{status:400});
  const notificationPreferences=b.notificationPreferences&&typeof b.notificationPreferences==='object'?Object.fromEntries(['email','telegram','webhook'].map(k=>[k,b.notificationPreferences[k]===true])):{};const automationMode=['monitor_only','safe_actions','approval_required'].includes(b.automationMode)?b.automationMode:'monitor_only';
  if(b.deviceType==='simulator')return{name:b.name.trim(),hostname:'simulator',hostAddress:'simulator',port:0,protocol:'simulator',deviceType:'simulator',vendor:'OpsPilot',credential:null,notificationPreferences,automationMode};
  const host=safeHost(b.hostname||b.hostAddress);const type=b.deviceType;let protocol=String(b.protocol||'').toLowerCase();let port=Number(b.port||({windows:443,linux:22,network:443}[type]));
  if(!Number.isInteger(port)||port<1||port>65535)throw Object.assign(new Error('Port must be 1–65535.'),{status:400});
  const allowed={windows:['https'],linux:['ssh'],network:['https_rest']};if(!allowed[type].includes(protocol))throw Object.assign(new Error('Protocol is not implemented for this device type.'),{status:400});
  let credential=b.credential||null;
  if(type==='linux'){
    if(!credential||typeof credential.username!=='string'||!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(credential.username)||typeof credential.privateKey!=='string'||credential.privateKey.length<100||credential.privateKey.length>16000||typeof credential.hostFingerprint!=='string'||!/^SHA256:[A-Za-z0-9+/]{32,50}=?$/.test(credential.hostFingerprint))throw Object.assign(new Error('Linux SSH requires a username, private key, and pinned SHA-256 host fingerprint.'),{status:400});
  } else if(type==='network'&&credential!==null&&(!credential||typeof credential!=='object'||Array.isArray(credential)||JSON.stringify(credential).length>8192))throw Object.assign(new Error('Invalid network credentials.'),{status:400});
  const vendor=type==='network'?String(b.vendor||'unknown').toLowerCase():type==='windows'?'microsoft':type==='linux'?'linux':'opspilot';
  if(type==='network'&&vendor!=='unknown'&&!VENDORS.has(vendor))throw Object.assign(new Error('Unsupported network vendor profile.'),{status:400});
  return{name:b.name.trim(),hostname:host,hostAddress:host,port,protocol,deviceType:type,vendor,credential,notificationPreferences,automationMode};
}
class DeviceService {
  constructor({pool,adapters,credentialKey,audit=writeAudit,notify=async()=>{},analyzer=null,testMode=false,automation=null,windowsBridge=null}){this.pool=pool;this.adapters=adapters;this.key=credentialKey;this.audit=audit;this.notify=notify;this.analyzer=analyzer;this.testMode=testMode;this.automation=automation;this.windowsBridge=windowsBridge;}
  async pythonManagedDiscovery(orgId,userId,device,credentials,requestId){if(!(this.automation?.enabled&&['linux','windows','network'].includes(device.device_type)))return null;const adapterCredentials=device.device_type==='windows'?this.windowsBridge:credentials;return this.automation.discover({correlationId:requestId,idempotencyKey:`discovery:${device.id}:${requestId}`,deviceType:device.device_type,device:{id:device.id,hostname:device.hostname,hostAddress:device.host_address,port:device.port,vendor:device.vendor},credentials:adapterCredentials,authorization:{organizationId:orgId,userId,permissions:['devices:read']}});}
  async get(orgId,id,client=this.pool){const r=await client.query(`SELECT d.*,c.encrypted_payload AS credential_payload,c.kind AS credential_kind
    FROM opspilot_app.devices d LEFT JOIN opspilot_app.credentials c ON c.org_id=d.org_id AND c.id=d.credential_id
    WHERE d.org_id=$1 AND d.id=$2`,[orgId,id]);if(!r.rowCount)throw Object.assign(new Error('Device not found.'),{status:404});return r.rows[0];}
  credential(device){return device.credential_payload?decryptJson(device.credential_payload,this.key):null;}
  async create(orgId,userId,body,requestId) {
    const input=validateDevice(body);const adapter=adapterFor(this.adapters,input.deviceType);let device;
    const client=await this.pool.connect();
    try{
      await client.query('BEGIN');let credentialId=null;
      if(input.credential){credentialId=crypto.randomUUID();const kind=input.deviceType==='linux'?'ssh_key':input.deviceType==='network'?input.protocol==='snmp'?'snmp_v3':'https_api':'windows_api';await client.query('INSERT INTO opspilot_app.credentials(id,org_id,name,kind,encrypted_payload,created_by) VALUES($1,$2,$3,$4,$5,$6)',[credentialId,orgId,`${input.name} credentials`,kind,encryptJson(input.credential,this.key),userId]);}
      const result=await client.query(`INSERT INTO opspilot_app.devices(org_id,name,hostname,host_address,port,protocol,device_type,vendor,status,credential_id,adapter_id,capabilities,created_by,metadata)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$11,$12,$13) RETURNING *`,[orgId,input.name,input.hostname,input.hostAddress,input.port,input.protocol,input.deviceType,input.vendor,credentialId,adapter.id,adapter.capabilityReport(),userId,JSON.stringify({onboarding:{notificationPreferences:input.notificationPreferences,automationMode:input.automationMode}})]);device=result.rows[0];
      await this.audit(client,{orgId,actorId:userId,action:'device.onboarding_started',resourceType:'device',resourceId:device.id,outcome:'success',requestId,details:{deviceType:input.deviceType,protocol:input.protocol}});
      await enqueueWorkflow(client,orgId,'device.onboarding_started',{deviceId:device.id,deviceType:input.deviceType});
      await client.query('COMMIT');
    }catch(error){await client.query('ROLLBACK').catch(()=>{});throw error;}finally{client.release();}
    let connection;let discovery;
    try{const current=await this.get(orgId,device.id);const credentials=this.credential(current);const python=await this.pythonManagedDiscovery(orgId,userId,current,credentials,requestId);if(python){discovery=python.discovery;connection={connected:true,checkedAt:discovery.observedAt,evidence:`python-${current.device_type}`};}else{connection=await adapter.testConnection(current,credentials);discovery=await adapter.discover(current,credentials);}const updated=await this.pool.query(`UPDATE opspilot_app.devices SET status='online',platform=$3,model=$4,capabilities=$5,metadata=jsonb_set(metadata,'{onboarding}',COALESCE(metadata->'onboarding','{}'::jsonb)||$6::jsonb,true),last_seen_at=now(),last_check_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2 RETURNING *`,[orgId,device.id,discovery.platform||null,discovery.model||null,discovery.capabilities||adapter.capabilityReport(),JSON.stringify({connected:true,checkedAt:connection.checkedAt})]);device=updated.rows[0];
      await this.audit(this.pool,{orgId,actorId:userId,action:'device.onboarding_completed',resourceType:'device',resourceId:device.id,outcome:'success',requestId,details:{adapter:adapter.id}});
    }catch(error){connection={connected:false,error:error.message||'Connection failed.'};const updated=await this.pool.query(`UPDATE opspilot_app.devices SET status='offline',capabilities=$3,metadata=jsonb_set(metadata,'{onboarding}',COALESCE(metadata->'onboarding','{}'::jsonb)||$4::jsonb,true),last_check_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2 RETURNING *`,[orgId,device.id,adapter.capabilityReport(),JSON.stringify({connected:false,code:error.code||'CONNECTION_FAILED'})]);device=updated.rows[0];await this.audit(this.pool,{orgId,actorId:userId,action:'device.onboarding_failed',resourceType:'device',resourceId:device.id,outcome:'failed',requestId,details:{code:error.code||'CONNECTION_FAILED'}});}
    return{device:this.publicDevice(device),connection,discovery:discovery||null};
  }
  publicDevice(device){const {credential_payload,credential_kind,...safe}=device;return safe;}
  async list(orgId){const r=await this.pool.query('SELECT * FROM opspilot_app.devices WHERE org_id=$1 ORDER BY created_at DESC',[orgId]);return r.rows.map(d=>this.publicDevice(d));}
  async testConnection(orgId,userId,id,requestId){const d=await this.get(orgId,id);const a=adapterFor(this.adapters,d.device_type);const python=await this.pythonManagedDiscovery(orgId,userId,d,this.credential(d),requestId);const result=python?{connected:true,checkedAt:python.discovery.observedAt,evidence:`python-${d.device_type}`}:await a.testConnection(d,this.credential(d));await this.pool.query("UPDATE opspilot_app.devices SET status='online',last_seen_at=now(),last_check_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2",[orgId,id]);await this.audit(this.pool,{orgId,actorId:userId,action:'device.connection_test',resourceType:'device',resourceId:id,outcome:'success',requestId});return result;}
  async discover(orgId,userId,id,requestId){const d=await this.get(orgId,id);const a=adapterFor(this.adapters,d.device_type);const python=await this.pythonManagedDiscovery(orgId,userId,d,this.credential(d),requestId);const evidence=python?python.discovery:await a.discover(d,this.credential(d));const r=await this.pool.query(`UPDATE opspilot_app.devices SET platform=$3,model=$4,capabilities=$5,metadata=metadata||$6::jsonb,updated_at=now() WHERE org_id=$1 AND id=$2 RETURNING *`,[orgId,id,evidence.platform||null,evidence.model||null,evidence.capabilities||a.capabilityReport(),JSON.stringify({discovery:{completedAt:new Date().toISOString(),vendor:evidence.vendor||null}})]);await this.audit(this.pool,{orgId,actorId:userId,action:'device.discovered',resourceType:'device',resourceId:id,outcome:'success',requestId,details:{adapter:python?`python-${d.device_type}`:a.id}});return{device:this.publicDevice(r.rows[0]),discovery:evidence};}
  async collect(orgId,userId,id,{requestId,trigger='manual'}={}) {
    const device=await this.get(orgId,id);const adapter=adapterFor(this.adapters,device.device_type);if(adapter.capabilities?.health?.supported===false)throw Object.assign(new Error('Health monitoring is unsupported for this adapter.'),{status:501,code:'CAPABILITY_UNSUPPORTED'});const client=await this.pool.connect();let health;let error=null;
    try{health=await adapter.getHealth(device,this.credential(device));}catch(e){error=e;health={status:'offline',observedAt:new Date().toISOString(),metrics:{},evidence:{code:e.code||'DEVICE_UNREACHABLE'}};}
    const normalized={status:health.status||'unknown',metrics:health.metrics||{},data:health,evidence:health.evidence||{}};const createdAlerts=[];const recovered=[];
    try{
      await client.query('BEGIN');
      await client.query('INSERT INTO opspilot_app.telemetry(org_id,device_id,status,data) VALUES($1,$2,$3,$4)',[orgId,id,normalized.status,JSON.stringify(normalized)]);
      await client.query("UPDATE opspilot_app.devices SET status=$3,last_check_at=now(),last_seen_at=CASE WHEN $3<>'offline' THEN now() ELSE last_seen_at END,updated_at=now() WHERE org_id=$1 AND id=$2",[orgId,id,normalized.status]);
      const rules=await client.query('SELECT * FROM opspilot_app.alert_rules WHERE org_id=$1 AND enabled=true',[orgId]);const breaches=[];
      for(const rule of rules.rows){const value=rule.metric==='device_status'?normalized.status:normalized.metrics[rule.metric];if(value===undefined||value===null)continue;const match=({lt:+value<+rule.threshold,lte:+value<=+rule.threshold,gt:+value>+rule.threshold,gte:+value>=+rule.threshold,eq:String(value)===String(rule.threshold),ne:String(value)!==String(rule.threshold)})[rule.operator];if(match)breaches.push({rule,value});}
      if(normalized.status==='offline')breaches.push({rule:{id:null,name:'Device offline',metric:'device_status',severity:'critical'},value:'offline'});
      const fingerprints=new Set(breaches.map(({rule})=>`${id}:${rule.id||'device_offline'}`));
      for(const {rule,value} of breaches){const fingerprint=`${id}:${rule.id||'device_offline'}`;const prior=await client.query('SELECT * FROM opspilot_app.alerts WHERE org_id=$1 AND fingerprint=$2',[orgId,fingerprint]);let incidentId=prior.rows[0]?.incident_id||null;
        if(!incidentId||prior.rows[0]?.status==='resolved'){const incident=await client.query(`INSERT INTO opspilot_app.incidents(org_id,device_id,title,description,severity,status) VALUES($1,$2,$3,$4,$5,'open') RETURNING id`,[orgId,id,`${rule.name}: ${device.name}`,`Monitoring observed ${rule.metric}=${value}.` ,rule.severity]);incidentId=incident.rows[0].id;await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,message,data) VALUES($1,$2,$3,$4,$5)',[orgId,incidentId,'alert_detected',`Alert detected: ${rule.name}.`,JSON.stringify({metric:rule.metric,value})]);}
        let alert;if(prior.rowCount){const update=await client.query(`UPDATE opspilot_app.alerts SET incident_id=$3,status='open',severity=$4,details=$5,last_seen=now(),occurrence_count=occurrence_count+1,resolved_at=NULL WHERE org_id=$1 AND id=$2 RETURNING *`,[orgId,prior.rows[0].id,incidentId,rule.severity,JSON.stringify({metric:rule.metric,value,trigger})]);alert=update.rows[0];}
        else{const insert=await client.query(`INSERT INTO opspilot_app.alerts(org_id,device_id,incident_id,rule_id,fingerprint,source,severity,title,details) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,[orgId,id,incidentId,rule.id,fingerprint,'monitoring',rule.severity,`${rule.name}: ${device.name}`,JSON.stringify({metric:rule.metric,value,trigger})]);alert=insert.rows[0];await client.query('UPDATE opspilot_app.incidents SET alert_id=$3 WHERE org_id=$1 AND id=$2',[orgId,incidentId,alert.id]);}
        if(!prior.rowCount||prior.rows[0]?.status==='resolved'){createdAlerts.push(alert);await enqueueWorkflow(client,orgId,'alert.created',{alertId:alert.id,incidentId,deviceId:id,severity:alert.severity});}
      }
      const active=await client.query("SELECT * FROM opspilot_app.alerts WHERE org_id=$1 AND device_id=$2 AND status IN ('open','acknowledged')",[orgId,id]);
      for(const alert of active.rows){if(fingerprints.has(alert.fingerprint))continue;await client.query("UPDATE opspilot_app.alerts SET status='resolved',resolved_at=now(),last_seen=now() WHERE org_id=$1 AND id=$2",[orgId,alert.id]);recovered.push(alert);if(alert.incident_id){await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,message,data) VALUES($1,$2,$3,$4,$5)',[orgId,alert.incident_id,'alert_recovered',`Alert recovered: ${alert.title}.`,JSON.stringify({freshEvidence:normalized.data})]);const open=await client.query("SELECT 1 FROM opspilot_app.alerts WHERE org_id=$1 AND incident_id=$2 AND status IN ('open','acknowledged') AND id<>$3",[orgId,alert.incident_id,alert.id]);if(!open.rowCount){await client.query("UPDATE opspilot_app.incidents SET status='resolved',resolved_at=now(),updated_at=now() WHERE org_id=$1 AND id=$2",[orgId,alert.incident_id]);await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,message,data) VALUES($1,$2,$3,$4,$5)',[orgId,alert.incident_id,'incident_resolved','All associated alerts recovered.',JSON.stringify({collectedAt:normalized.data.observedAt})]);}}}
      await this.audit(client,{orgId,actorId:userId||null,action:'device.health_collected',resourceType:'device',resourceId:id,outcome:error?'failed':'success',requestId,details:{trigger,status:normalized.status,alertCount:createdAlerts.length}});
      await enqueueWorkflow(client,orgId,'device.health_collected',{deviceId:id,status:normalized.status,metrics:normalized.metrics,alertIds:createdAlerts.map(x=>x.id)});
      await client.query('COMMIT');
    }catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;}finally{client.release();}
    for(const alert of createdAlerts){
      await this.notify(orgId,'alert.created',`${alert.severity.toUpperCase()} · ${alert.title}`,{alertId:alert.id,incidentId:alert.incident_id,deviceId:id});
      if(this.analyzer&&alert.incident_id){
        const incident=(await this.pool.query('SELECT * FROM opspilot_app.incidents WHERE org_id=$1 AND id=$2',[orgId,alert.incident_id])).rows[0];
        const evidence=await this.listTelemetry(orgId,id,20);const analysis=await this.analyzer.analyze(orgId,incident,evidence);
        await this.pool.query('UPDATE opspilot_app.incidents SET ai_analysis=$3,updated_at=now() WHERE org_id=$1 AND id=$2',[orgId,alert.incident_id,JSON.stringify(analysis)]);
        await this.pool.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,message,data) VALUES($1,$2,$3,$4,$5)',[orgId,alert.incident_id,'ai_analysis',`${analysis.engine} analysis recorded; findings remain hypotheses.`,JSON.stringify(analysis)]);
        await this.audit(this.pool,{orgId,actorId:userId||null,action:'incident.ai_analysis',resourceType:'incident',resourceId:alert.incident_id,outcome:'success',requestId,details:{engine:analysis.engine,causeCount:analysis.possibleCauses?.length||0}});
        await enqueueWorkflow(this.pool,orgId,'incident.ai_analysis_completed',{incidentId:alert.incident_id,alertId:alert.id,engine:analysis.engine});
      }
    }
    for(const alert of recovered){await this.notify(orgId,'alert.recovered',`RECOVERED · ${alert.title}`,{alertId:alert.id,incidentId:alert.incident_id,deviceId:id});}
    if(error)await this.audit(this.pool,{orgId,actorId:userId||null,action:'device.health_collection_error',resourceType:'device',resourceId:id,outcome:'failed',requestId,details:{code:error.code||'DEVICE_UNREACHABLE'}});
    return{deviceId:id,status:normalized.status,health:normalized.data,alerts:createdAlerts,recovered,connectionError:error?(error.code||'DEVICE_UNREACHABLE'):null};
  }
  async listTelemetry(orgId,id,limit=50){const d=await this.get(orgId,id);const r=await this.pool.query('SELECT id,collected_at,status,data FROM opspilot_app.telemetry WHERE org_id=$1 AND device_id=$2 ORDER BY collected_at DESC LIMIT $3',[orgId,id,Math.min(200,Math.max(1,limit))]);return r.rows;}
  async simulateFault(orgId,id,fault,mode){if(!this.testMode)throw Object.assign(new Error('Simulator controls are available only in test mode.'),{status:404});const d=await this.get(orgId,id);if(d.device_type!=='simulator')throw Object.assign(new Error('Only simulator devices accept injected faults.'),{status:400});const adapter=adapterFor(this.adapters,'simulator');if(fault!==undefined)adapter.setFault(d,fault==='clear'?null:fault);if(mode!==undefined)adapter.setFailureMode(d,mode==='clear'?null:mode);return{ok:true,fault:fault||null,failureMode:mode||null};}
}
module.exports={DeviceService,validateDevice,safeHost,TYPES,VENDORS};
