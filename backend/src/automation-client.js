'use strict';
const crypto=require('node:crypto');
const {canonicalJSON,hmac,constantEqual}=require('./security');
class AutomationClient {
  constructor({url='',secret='',fetchImpl=fetch}){this.url=url.replace(/\/$/,'');this.secret=secret;this.fetch=fetchImpl;}
  get enabled(){return !!(this.url&&this.secret);}
  async request(path,payload){
    if(!this.enabled)return null;
    const timestamp=String(Math.floor(Date.now()/1000));const body={contractVersion:'v1',idempotencyKey:crypto.randomUUID(),...payload};const response=await this.fetch(`${this.url}${path}`,{method:'POST',headers:{'content-type':'application/json','x-opspilot-timestamp':timestamp,'x-opspilot-signature':hmac(this.secret,`${timestamp}.${canonicalJSON(body)}`)},body:canonicalJSON(body),signal:AbortSignal.timeout(5000),redirect:'error'});
    const result=await response.json().catch(()=>({}));if(!response.ok)throw Object.assign(new Error(result.error||'Python automation decision rejected.'),{status:response.status===401?503:422,code:result.error||'AUTOMATION_UNAVAILABLE'});return result;
  }
  async decide(payload){return this.request('/v1/decisions',payload);}
  async lifecycle(payload){return this.request('/v1/lifecycle',payload);}
  async discover(payload){return this.request('/v1/discovery',payload);}
}
module.exports={AutomationClient};
