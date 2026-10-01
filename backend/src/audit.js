'use strict';
const {hmac,canonicalJSON}=require('./security');
function sanitize(value,key='') {
  if(/password|secret|token|authorization|private.?key|credential|cipher/i.test(key))return'[REDACTED]';
  if(value===null||value===undefined)return value;
  if(Array.isArray(value))return value.slice(0,100).map(v=>sanitize(v));
  if(typeof value==='object'){const out={};for(const [k,v] of Object.entries(value).slice(0,100))out[k]=sanitize(v,k);return out;}
  if(typeof value==='string')return value.slice(0,4000);
  return value;
}
async function writeAudit(client,event) {
  if(!event.orgId)return client.query(`INSERT INTO opspilot_app.audit_logs(actor_id,action,resource_type,resource_id,outcome,details,request_id)
    VALUES($1,$2,$3,$4,$5,$6,$7)`,[event.actorId||null,event.action,event.resourceType,event.resourceId||null,event.outcome,JSON.stringify(sanitize(event.details||{})),event.requestId||null]);
  return client.query(`INSERT INTO opspilot_app.audit_logs(org_id,actor_id,action,resource_type,resource_id,outcome,details,request_id)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,[event.orgId,event.actorId||null,event.action,event.resourceType,event.resourceId||null,event.outcome,JSON.stringify(sanitize(event.details||{})),event.requestId||null]);
}
async function enqueueWorkflow(client,orgId,eventType,payload) {
  return client.query('INSERT INTO opspilot_app.workflow_outbox(org_id,event_type,payload) VALUES($1,$2,$3) RETURNING id',[orgId,eventType,JSON.stringify(sanitize(payload))]);
}
class WorkflowOutbox {
  constructor({pool,url,secret,fetchImpl=fetch,production=false}){this.pool=pool;this.url=url;this.secret=secret;this.fetch=fetchImpl;this.production=production;this.busy=false;}
  async pump() {
    if(this.busy||!this.url||!this.secret)return;
    let target;try{target=new URL(this.url);}catch{return;}
    const internalHttp=target.protocol==='http:'&&(target.hostname==='n8n'||(!this.production&&['localhost','127.0.0.1','[::1]'].includes(target.hostname)));
    if((target.protocol!=='https:'&&!internalHttp)||target.username||target.password)return;
    this.busy=true;
    try{
      const {rows}=await this.pool.query("SELECT id,org_id,event_type,payload,attempts,created_at FROM opspilot_app.workflow_outbox WHERE status='queued' AND attempts<8 AND next_attempt_at<=now() ORDER BY id LIMIT 20");
      for(const row of rows){const envelope={eventId:String(row.id),organizationId:row.org_id,type:row.event_type,payload:row.payload,expiresAt:new Date(new Date(row.created_at).getTime()+24*60*60*1000).toISOString()};const body=canonicalJSON(envelope);const timestamp=String(Math.floor(Date.now()/1000));let status='sent';
        try{const response=await this.fetch(target,{method:'POST',headers:{'content-type':'application/json','x-opspilot-timestamp':timestamp,'x-opspilot-signature':hmac(this.secret,`${timestamp}.${body}`)},body,signal:AbortSignal.timeout(8000),redirect:'error'});if(!response.ok)throw new Error(`HTTP_${response.status}`);}
        catch{status='failed';}
        await this.pool.query("UPDATE opspilot_app.workflow_outbox SET status=CASE WHEN $1='sent' THEN 'sent' WHEN attempts+1>=8 THEN 'failed' ELSE 'queued' END,attempts=attempts+1,next_attempt_at=CASE WHEN $1='sent' THEN next_attempt_at ELSE now()+make_interval(secs=>LEAST(900,(5*power(2,attempts))::int)) END,delivered_at=CASE WHEN $1='sent' THEN now() ELSE delivered_at END WHERE id=$2 AND status='queued'",[status,row.id]);
      }
    }finally{this.busy=false;}
  }
  start(intervalMs=10000){const timer=setInterval(()=>this.pump().catch(()=>{}),intervalMs);timer.unref();return()=>clearInterval(timer);}
}
module.exports={sanitize,writeAudit,enqueueWorkflow,WorkflowOutbox};
