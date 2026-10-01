'use strict';
function rulesAnalysis(incident,evidence) {
  const latest=evidence[0]||{};const metrics=latest.data?.metrics||{};const causes=[];const actions=[];
  if(latest.status==='offline'||incident.title.toLowerCase().includes('offline')){causes.push({cause:'The device did not respond to the latest health collection.',confidence:'medium',evidence:'Connection failure recorded by the adapter.'});actions.push({actionId:'collect_health',reason:'Retry a read-only health collection after checking network reachability.'});}
  if(Number(metrics.disk_free_percent)<10){causes.push({cause:'Available disk space is below the configured threshold.',confidence:'high',evidence:`Latest sample reports ${metrics.disk_free_percent}% free.`});actions.push({actionId:'collect_logs',reason:'Collect bounded logs to identify recent disk growth.'});}
  if(Number(metrics.cpu_percent)>90){causes.push({cause:'CPU utilization is above the configured threshold.',confidence:'medium',evidence:`Latest sample reports ${metrics.cpu_percent}% CPU.`});actions.push({actionId:'collect_logs',reason:'Collect a bounded event sample for investigation.'});}
  if(!causes.length){causes.push({cause:'No specific cause is confirmed by the available telemetry.',confidence:'low',evidence:'Current evidence is insufficient to identify a root cause.'});actions.push({actionId:'collect_health',reason:'Collect fresh health evidence.'});}
  return{engine:'rules_fallback',summary:'This triage uses recorded device evidence and does not claim a confirmed root cause.',possibleCauses:causes,recommendedActions:actions,uncertainty:'The findings are hypotheses; verify them against fresh device evidence.',evidenceCollectedAt:latest.collected_at||null};
}
class IncidentAnalyzer {
  constructor({pool,credentialKey,fetchImpl=fetch,providerOverride=null}){this.pool=pool;this.key=credentialKey;this.fetch=fetchImpl;this.providerOverride=providerOverride;}
  async analyze(orgId,incident,evidence) {
    if(this.providerOverride)return this.providerOverride.analyze(incident,evidence);
    const result=await this.pool.query("SELECT encrypted_payload FROM opspilot_app.credentials WHERE org_id=$1 AND kind='ai_provider' ORDER BY updated_at DESC LIMIT 1",[orgId]);
    if(!result.rowCount)return rulesAnalysis(incident,evidence);
    try{
      const {decryptJson}=require('./security');const cfg=decryptJson(result.rows[0].encrypted_payload,this.key);const endpoint=new URL(cfg.endpoint);
      if(endpoint.protocol!=='https:'||endpoint.username||endpoint.password)throw new Error('Invalid AI endpoint.');
      const response=await this.fetch(endpoint,{method:'POST',headers:{'content-type':'application/json',authorization:`Bearer ${cfg.apiKey}`},body:JSON.stringify({model:cfg.model,messages:[{role:'system',content:'Analyze infrastructure evidence conservatively. Do not invent facts, claim certainty, or execute actions. Return JSON with summary, possibleCauses [{cause,confidence,evidence}], recommendedActions [{actionId,reason}], uncertainty.'},{role:'user',content:JSON.stringify({incident,evidence:evidence.slice(0,20)})}],temperature:0.2,response_format:{type:'json_object'}}),signal:AbortSignal.timeout(20000),redirect:'error'});
      if(!response.ok)throw new Error(`AI_HTTP_${response.status}`);const body=await response.json();const text=body.choices?.[0]?.message?.content;if(typeof text!=='string'||text.length>16000)throw new Error('AI response was invalid.');const parsed=JSON.parse(text);
      if(typeof parsed.summary!=='string'||!Array.isArray(parsed.possibleCauses)||!Array.isArray(parsed.recommendedActions))throw new Error('AI response schema was invalid.');
      return{engine:'openai_compatible',summary:parsed.summary.slice(0,4000),possibleCauses:parsed.possibleCauses.slice(0,12),recommendedActions:parsed.recommendedActions.filter(a=>typeof a.actionId==='string').slice(0,12),uncertainty:typeof parsed.uncertainty==='string'?parsed.uncertainty:'Confidence is limited to the collected evidence.',model:cfg.model};
    }catch(error){return{...rulesAnalysis(incident,evidence),providerFailure:String(error.message||'AI provider failed').slice(0,100),engine:'rules_fallback'};}
  }
}
module.exports={IncidentAnalyzer,rulesAnalysis};
