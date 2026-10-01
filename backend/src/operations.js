'use strict';
const crypto=require('node:crypto');
const {ACTIONS,validateAction,runAction}=require('./actions');
const {adapterFor}=require('./adapters');
const {decryptJson}=require('./security');
const {writeAudit,enqueueWorkflow}=require('./audit');
const {requirePermission}=require('./permissions');

function canonical(value){
  if(Array.isArray(value))return value.map(canonical);
  if(value&&typeof value==='object')return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])]));
  return value;
}
function approvalSnapshotMatches(snapshotValue,operation){
  let snapshot=snapshotValue;
  if(typeof snapshot==='string'){try{snapshot=JSON.parse(snapshot);}catch{return false;}}
  if(!snapshot||typeof snapshot!=='object')return false;
  const same=JSON.stringify(canonical(snapshot.parameters))===JSON.stringify(canonical(operation.parameters));
  return same&&snapshot.operationId===operation.id&&snapshot.deviceId===operation.device_id&&
    (snapshot.incidentId||null)===(operation.incident_id||null)&&snapshot.actionId===operation.action_id&&
    snapshot.actionName===operation.action_name&&snapshot.risk===operation.risk_level&&
    Number.isFinite(Date.parse(snapshot.expiresAt))&&new Date(snapshot.expiresAt).getTime()===new Date(operation.expires_at).getTime();
}

class OperationsService {
  constructor({pool,adapters,credentialKey,devices,notify,audit=writeAudit,approvalTtlSeconds=900,automation=null,testMode=false}){this.pool=pool;this.adapters=adapters;this.key=credentialKey;this.devices=devices;this.notify=notify;this.audit=audit;this.approvalTtlSeconds=approvalTtlSeconds;this.automation=automation;this.testMode=testMode;}
  async list(orgId){const r=await this.pool.query(`SELECT op.*,d.name AS device_name,i.title AS incident_title,a.id AS approval_id,a.status AS approval_status,a.expires_at AS approval_expires_at
    FROM opspilot_app.operations op JOIN opspilot_app.devices d ON d.org_id=op.org_id AND d.id=op.device_id
    LEFT JOIN opspilot_app.incidents i ON i.org_id=op.org_id AND i.id=op.incident_id LEFT JOIN opspilot_app.approvals a ON a.org_id=op.org_id AND a.operation_id=op.id
    WHERE op.org_id=$1 ORDER BY op.created_at DESC LIMIT 200`,[orgId]);return r.rows;}
  async create(req,body){
    requirePermission(req,'operations:propose');const orgId=req.auth.orgId;const userId=req.auth.userId;
    const {deviceId,incidentId=null,actionId,parameters={}}=body||{};
    if(typeof deviceId!=='string'||typeof actionId!=='string'||!parameters||typeof parameters!=='object'||Array.isArray(parameters))throw Object.assign(new Error('Invalid operation request.'),{status:400});
    const device=await this.devices.get(orgId,deviceId);const adapter=adapterFor(this.adapters,device.device_type);
    let action;
    if(incidentId){const incident=await this.pool.query('SELECT id,device_id,status FROM opspilot_app.incidents WHERE org_id=$1 AND id=$2',[orgId,incidentId]);if(!incident.rowCount||incident.rows[0].device_id!==deviceId)throw Object.assign(new Error('Incident does not belong to this device and organization.'),{status:404});}
    const policyResult=await this.pool.query('SELECT * FROM opspilot_app.policies WHERE org_id=$1',[orgId]);let pythonDecision=null;if(this.automation?.enabled){pythonDecision=await this.automation.decide({correlationId:req.id,actionId,deviceType:device.device_type,parameters,deviceStatus:device.status,authorization:{organizationId:orgId,userId,permissions:[...require('./permissions').ROLE_PERMISSIONS[req.auth.role]]},policies:policyResult.rows.map(p=>({risk:p.risk_level,enabled:p.enabled,mode:p.mode,conditions:p.conditions||{}}))});action=ACTIONS[actionId];if(!action||pythonDecision.actionId!==actionId||pythonDecision.risk!==action.risk)throw Object.assign(new Error('Python automation contract mismatch.'),{status:503});}else{try{action=validateAction(actionId,device.device_type,parameters,this.adapters);}catch(error){throw Object.assign(error,{status:422});}}
    const policy=policyResult.rows.find(p=>p.risk_level===action.risk&&p.enabled);if(!policy&&!pythonDecision)throw Object.assign(new Error(`No enabled policy exists for ${action.risk} risk.`),{status:403});
    const operationId=crypto.randomUUID();const expiresAt=new Date(Date.now()+(action.risk==='high'?this.approvalTtlSeconds:3600)*1000);let mode='approval_required';let reason=`${action.risk} risk requires approval.`;
    if(pythonDecision){mode=pythonDecision.lifecycleState==='auto_approved'?'automatic':pythonDecision.lifecycleState==='rejected'?'never_automatic':'approval_required';reason=`Python automation decision: ${pythonDecision.lifecycleState}.`;}
    else if(action.risk==='destructive')mode='never_automatic';
    else if(action.risk==='low'&&policy.mode==='automatic'){mode='automatic';reason='Organization policy automatically allows this low-risk action.';}
    else if(action.risk==='medium'&&policy.mode==='policy_controlled'&&Array.isArray(policy.conditions.allowedActions)&&policy.conditions.allowedActions.includes(actionId)&&(!policy.conditions.requireHealthyDevice||device.status==='online')){mode='automatic';reason='Organization policy explicitly allows this medium-risk action.';}
    const client=await this.pool.connect();let operation;let approval;
    try{
      await client.query('BEGIN');
      await client.query('INSERT INTO opspilot_app.operations(id,org_id,device_id,incident_id,action_id,action_name,description,risk_level,parameters,status,requested_by,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,\'policy_check\',$10,$11)',[operationId,orgId,deviceId,incidentId,actionId,action.name,action.description,action.risk,JSON.stringify(parameters),userId,expiresAt]);
      await this.audit(client,{orgId,actorId:userId,action:'operation.proposed',resourceType:'operation',resourceId:operationId,outcome:'success',requestId:req.id,details:{actionId,risk:action.risk,deviceId,parameters}});
      await client.query("UPDATE opspilot_app.operations SET status='policy_check' WHERE org_id=$1 AND id=$2",[orgId,operationId]);
      if(mode==='never_automatic'){
        await client.query("UPDATE opspilot_app.operations SET status='rejected',finished_at=now(),result=$3 WHERE org_id=$1 AND id=$2",[orgId,operationId,JSON.stringify({code:'NEVER_AUTOMATIC',message:'Destructive operations are disabled by policy.'})]);
        await this.audit(client,{orgId,actorId:userId,action:'operation.policy_denied',resourceType:'operation',resourceId:operationId,outcome:'denied',requestId:req.id,details:{risk:action.risk}});
      }else if(mode==='automatic'){
        await client.query("UPDATE opspilot_app.operations SET status='auto_approved' WHERE org_id=$1 AND id=$2",[orgId,operationId]);
        await this.audit(client,{orgId,actorId:userId,action:'operation.policy_auto_approved',resourceType:'operation',resourceId:operationId,outcome:'approved',requestId:req.id,details:{risk:action.risk,reason}});
      }else{
        await client.query("UPDATE opspilot_app.operations SET status='approval_required' WHERE org_id=$1 AND id=$2",[orgId,operationId]);
        const snapshot={operationId,deviceId,incidentId,actionId,actionName:action.name,risk:action.risk,parameters,expiresAt:expiresAt.toISOString()};
        const ar=await client.query(`INSERT INTO opspilot_app.approvals(org_id,operation_id,requested_by,status,action_snapshot,expires_at) VALUES($1,$2,$3,'pending',$4,$5) RETURNING *`,[orgId,operationId,userId,JSON.stringify(snapshot),expiresAt]);approval=ar.rows[0];
        if(incidentId){await client.query("UPDATE opspilot_app.incidents SET status='pending_approval',updated_at=now() WHERE org_id=$1 AND id=$2",[orgId,incidentId]);await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,actor_id,message,data) VALUES($1,$2,$3,$4,$5,$6)',[orgId,incidentId,'approval_requested',userId,'Approval requested for '+action.name,JSON.stringify(snapshot)]);}
        await this.audit(client,{orgId,actorId:userId,action:'approval.requested',resourceType:'approval',resourceId:approval.id,outcome:'pending',requestId:req.id,details:{...snapshot,reason}});
        await enqueueWorkflow(client,orgId,'approval.requested',{approvalId:approval.id,operationId,deviceId,actionId,risk:action.risk,incidentId});
      }
      await client.query('COMMIT');
    }catch(error){await client.query('ROLLBACK').catch(()=>{});throw error;}finally{client.release();}
    if(mode==='automatic')operation=await this.execute(orgId,userId,operationId,req.id,req.auth.role);
    else operation=(await this.pool.query('SELECT * FROM opspilot_app.operations WHERE org_id=$1 AND id=$2',[orgId,operationId])).rows[0];
    if(approval)await this.notify(orgId,'approval.requested',`Approval required: ${action.name} on ${device.name} (${action.risk} risk).`,{incidentId,operationId,deviceId});
    return{operation,approval:approval?{id:approval.id,status:approval.status,expiresAt:approval.expires_at,actionSnapshot:approval.action_snapshot}:null,policy:{mode,reason}};
  }
  async decide(req,approvalId,decision,reason=''){
    requirePermission(req,'approvals:decide');if(!['approved','rejected'].includes(decision))throw Object.assign(new Error('Decision must be approved or rejected.'),{status:400});if(reason.length>1000)throw Object.assign(new Error('Decision reason is too long.'),{status:400});
    const orgId=req.auth.orgId;const userId=req.auth.userId;const client=await this.pool.connect();let approval;let operationId;
    try{
      await client.query('BEGIN');const result=await client.query(`SELECT a.*,op.requested_by AS operation_requester,op.status AS operation_status,op.device_id,op.incident_id,op.action_id,op.action_name,op.parameters,op.risk_level,op.expires_at AS operation_expires_at
        FROM opspilot_app.approvals a JOIN opspilot_app.operations op ON op.org_id=a.org_id AND op.id=a.operation_id WHERE a.org_id=$1 AND a.id=$2 FOR UPDATE OF a,op`,[orgId,approvalId]);
      if(!result.rowCount)throw Object.assign(new Error('Approval not found.'),{status:404});approval=result.rows[0];operationId=approval.operation_id;
      if(approval.status!=='pending'||approval.operation_status!=='approval_required')throw Object.assign(new Error('Approval is no longer pending.'),{status:409});
      if(approval.requested_by===userId||approval.operation_requester===userId)throw Object.assign(new Error('The requester cannot approve their own operation.'),{status:403});
      if(new Date(approval.expires_at).getTime()<=Date.now()){
        await client.query("UPDATE opspilot_app.approvals SET status='expired',decided_at=now(),decision_reason='Approval expired.' WHERE org_id=$1 AND id=$2",[orgId,approvalId]);
        await client.query("UPDATE opspilot_app.operations SET status='expired',finished_at=now() WHERE org_id=$1 AND id=$2",[orgId,operationId]);
        await this.audit(client,{orgId,actorId:userId,action:'approval.expired',resourceType:'approval',resourceId:approvalId,outcome:'expired',requestId:req.id});
        await client.query('COMMIT');throw Object.assign(new Error('Approval expired.'),{status:410});
      }
      const operation={id:approval.operation_id,device_id:approval.device_id,incident_id:approval.incident_id,action_id:approval.action_id,action_name:approval.action_name,risk_level:approval.risk_level,parameters:approval.parameters,expires_at:approval.operation_expires_at};
      if(!approvalSnapshotMatches(approval.action_snapshot,operation)){
        await client.query("UPDATE opspilot_app.approvals SET status='rejected',decided_by=$3,decided_at=now(),decision_reason='Approval integrity check failed.' WHERE org_id=$1 AND id=$2",[orgId,approvalId,userId]);
        await client.query("UPDATE opspilot_app.operations SET status='rejected',approved_by=$3,finished_at=now(),result=$4 WHERE org_id=$1 AND id=$2",[orgId,operationId,userId,JSON.stringify({code:'APPROVAL_INTEGRITY_FAILED'})]);
        await this.audit(client,{orgId,actorId:userId,action:'approval.integrity_rejected',resourceType:'approval',resourceId:approvalId,outcome:'rejected',requestId:req.id,details:{operationId}});
        if(approval.incident_id)await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,actor_id,message,data) VALUES($1,$2,$3,$4,$5,$6)',[orgId,approval.incident_id,'approval_integrity_rejected',userId,'Approval blocked because the approved action no longer matches its request.',JSON.stringify({operationId,approvalId})]);
        approval.integrityRejected=true;
      }else{
        await client.query('UPDATE opspilot_app.approvals SET status=$3,decided_by=$4,decided_at=now(),decision_reason=$5 WHERE org_id=$1 AND id=$2',[orgId,approvalId,decision,userId,reason||null]);
        if(decision==='approved')await client.query("UPDATE opspilot_app.operations SET status='approved',approved_by=$3 WHERE org_id=$1 AND id=$2",[orgId,operationId,userId]);
        else await client.query("UPDATE opspilot_app.operations SET status='rejected',approved_by=$3,finished_at=now(),result=$4 WHERE org_id=$1 AND id=$2",[orgId,operationId,userId,JSON.stringify({decisionReason:reason||'Rejected by approver.'})]);
        if(approval.incident_id)await client.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,actor_id,message,data) VALUES($1,$2,$3,$4,$5,$6)',[orgId,approval.incident_id,`approval_${decision}`,userId,`Operation ${decision} by an authorized administrator.`,JSON.stringify({operationId,approvalId})]);
        await this.audit(client,{orgId,actorId:userId,action:`approval.${decision}`,resourceType:'approval',resourceId:approvalId,outcome:decision,requestId:req.id,details:{operationId,risk:approval.risk_level,decisionReason:reason}});
        await enqueueWorkflow(client,orgId,`approval.${decision}`,{approvalId,operationId,deviceId:approval.device_id});
      }
      await client.query('COMMIT');
    }catch(error){await client.query('ROLLBACK').catch(()=>{});throw error;}finally{client.release();}
    if(approval.integrityRejected)throw Object.assign(new Error('Approval was rejected because its parameters changed after the request.'),{status:409});
    if(decision==='approved')return this.execute(orgId,userId,operationId,req.id,req.auth.role);
    const op=(await this.pool.query('SELECT * FROM opspilot_app.operations WHERE org_id=$1 AND id=$2',[orgId,operationId])).rows[0];return op;
  }
  async execute(orgId,userId,operationId,requestId,role='operator'){
    const client=await this.pool.connect();let op;let device;let credential;let adapter;let action;let started;
    try{
      await client.query('BEGIN');const r=await client.query(`SELECT op.*,d.device_type,d.name AS device_name,d.host_address,d.hostname,d.port,d.protocol,d.adapter_id,d.capabilities,d.credential_id,c.encrypted_payload AS credential_payload,a.action_snapshot AS approval_snapshot,a.status AS approval_status
        FROM opspilot_app.operations op JOIN opspilot_app.devices d ON d.org_id=op.org_id AND d.id=op.device_id LEFT JOIN opspilot_app.credentials c ON c.org_id=d.org_id AND c.id=d.credential_id LEFT JOIN opspilot_app.approvals a ON a.org_id=op.org_id AND a.operation_id=op.id
        WHERE op.org_id=$1 AND op.id=$2 FOR UPDATE OF op`,[orgId,operationId]);
      if(!r.rowCount)throw Object.assign(new Error('Operation not found.'),{status:404});op=r.rows[0];
      if(!['auto_approved','approved'].includes(op.status))throw Object.assign(new Error('Operation is not authorized for execution.'),{status:409});
      if(new Date(op.expires_at).getTime()<=Date.now())throw Object.assign(new Error('Operation expired before execution.'),{status:410});
      if(op.risk_level==='destructive')throw Object.assign(new Error('Destructive actions cannot be executed.'),{status:403});
      if(op.approval_status!==null&&(op.approval_status!=='approved'||!approvalSnapshotMatches(op.approval_snapshot,op)))throw Object.assign(new Error('Approved action does not match the operation request.'),{status:409});
      device={...op,id:op.device_id};adapter=adapterFor(this.adapters,op.device_type);credential=op.credential_payload?decryptJson(op.credential_payload,this.key):null;action=validateAction(op.action_id,op.device_type,op.parameters,this.adapters);
      await client.query("UPDATE opspilot_app.operations SET status='executing',started_at=now() WHERE org_id=$1 AND id=$2",[orgId,operationId]);
      await this.audit(client,{orgId,actorId:userId,action:'operation.execution_started',resourceType:'operation',resourceId:operationId,outcome:'started',requestId,details:{actionId:op.action_id,risk:op.risk_level}});
      if(op.incident_id)await client.query("UPDATE opspilot_app.incidents SET status='remediating',updated_at=now() WHERE org_id=$1 AND id=$2",[orgId,op.incident_id]);
      await client.query('COMMIT');started=new Date();
    }catch(error){await client.query('ROLLBACK').catch(()=>{});client.release();throw error;}finally{if(!client.released)client.release();}
    let result;let verification;let status='failed';let errorCode;
    try{
      if(this.automation?.enabled&&['simulator','linux','windows'].includes(op.device_type)){
        const policies=(await this.pool.query('SELECT risk_level,mode,conditions,enabled FROM opspilot_app.policies WHERE org_id=$1',[orgId])).rows.map(p=>({risk:p.risk_level,mode:p.mode,conditions:p.conditions||{},enabled:p.enabled}));
        const windowsCredentials=op.device_type==='windows'?{bridgeUrl:adapter.bridgeUrl,apiKey:adapter.apiKey,targetHost:adapter.targetHost,allowHttp:this.testMode}:undefined;
        const lifecycle=await this.automation.lifecycle({correlationId:requestId,idempotencyKey:operationId,actionId:op.action_id,deviceType:op.device_type,deviceStatus:op.status,parameters:op.parameters,device:{id:op.device_id,hostname:op.hostname,hostAddress:op.host_address,port:op.port},credentials:op.device_type==='linux'?credential:windowsCredentials,authorization:{organizationId:orgId,userId,permissions:[...require('./permissions').ROLE_PERMISSIONS[role]]},policies,executionAuthorized:true});
        result=lifecycle.execution;verification=lifecycle.verification;status=lifecycle.status;
        if(!['verified','failed','unknown'].includes(status))throw Object.assign(new Error('Python lifecycle returned an invalid terminal state.'),{code:'AUTOMATION_CONTRACT_INVALID'});
      }else{result=await runAction(action,adapter,device,credential,op.parameters);await this.pool.query("UPDATE opspilot_app.operations SET status='verifying',result=$3 WHERE org_id=$1 AND id=$2",[orgId,operationId,JSON.stringify(result)]);const verify=await adapter.verifyAction(device,credential,op.action_id,op.parameters);verification={...verify,collectedAt:verify.collectedAt||new Date().toISOString()};if(!verify.supported)status='unknown';else if(verify.passed&&new Date(verification.collectedAt).getTime()>=started.getTime())status='verified';else status='failed';}
    }catch(error){errorCode=String(error.code||error.name||'EXECUTION_FAILED').replace(/[^A-Za-z0-9_.-]/g,'_').slice(0,80);status='failed';}
    await this.pool.query('UPDATE opspilot_app.operations SET status=$3,finished_at=now(),result=COALESCE(result,$4::jsonb),verification=$5 WHERE org_id=$1 AND id=$2',[orgId,operationId,status,result?JSON.stringify(result):JSON.stringify({errorCode}),verification?JSON.stringify(verification):null]);
    await this.audit(this.pool,{orgId,actorId:userId,action:status==='verified'?'operation.verified':'operation.finished',resourceType:'operation',resourceId:operationId,outcome:status,requestId,details:{actionId:op.action_id,risk:op.risk_level,errorCode,verification:verification?{passed:verification.passed,supported:verification.supported,reason:verification.reason}:null}});
    if(op.incident_id){await this.pool.query('INSERT INTO opspilot_app.incident_timeline(org_id,incident_id,event_type,actor_id,message,data) VALUES($1,$2,$3,$4,$5,$6)',[orgId,op.incident_id,`operation_${status}`,userId,`${op.action_name}: ${status}.`,JSON.stringify({operationId,actionId:op.action_id,verification:verification?{passed:verification.passed,reason:verification.reason}:null,errorCode})]);if(status==='verified'){try{await this.devices.collect(orgId,userId,op.device_id,{requestId,trigger:'post_operation_verification'});}catch{}}}
    await enqueueWorkflow(this.pool,orgId,`operation.${status}`,{operationId,incidentId:op.incident_id,deviceId:op.device_id,actionId:op.action_id,status});
    await this.notify(orgId,`operation.${status}`,`${op.action_name} on ${op.device_name}: ${status}.`,{incidentId:op.incident_id,operationId,deviceId:op.device_id});
    return(await this.pool.query('SELECT * FROM opspilot_app.operations WHERE org_id=$1 AND id=$2',[orgId,operationId])).rows[0];
  }
  async approvals(orgId){const r=await this.pool.query(`SELECT a.*,op.action_name,op.risk_level,op.device_id,d.name AS device_name,i.title AS incident_title
    FROM opspilot_app.approvals a JOIN opspilot_app.operations op ON op.org_id=a.org_id AND op.id=a.operation_id JOIN opspilot_app.devices d ON d.org_id=op.org_id AND d.id=op.device_id LEFT JOIN opspilot_app.incidents i ON i.org_id=op.org_id AND i.id=op.incident_id WHERE a.org_id=$1 ORDER BY a.created_at DESC LIMIT 200`,[orgId]);return r.rows;}
  async policies(orgId){return(await this.pool.query('SELECT id,name,risk_level,mode,conditions,enabled,created_at FROM opspilot_app.policies WHERE org_id=$1 ORDER BY risk_level',[orgId])).rows;}
  async updatePolicy(req,risk,body){const fixed={low:'automatic',medium:'policy_controlled',high:'approval_required',destructive:'never_automatic'};if(!fixed[risk])throw Object.assign(new Error('Invalid risk level.'),{status:400});const conditions=body?.conditions||{};if(!conditions||typeof conditions!=='object'||Array.isArray(conditions)||JSON.stringify(conditions).length>4096)throw Object.assign(new Error('Invalid policy conditions.'),{status:400});
    if(risk==='low'&&Object.keys(conditions).length)throw Object.assign(new Error('Low-risk actions are read-only and require no override.'),{status:400});
    if(risk==='medium'){const allowed=conditions.allowedActions||[];if(!Array.isArray(allowed)||allowed.some(id=>!ACTIONS[id]||ACTIONS[id].risk!=='medium'))throw Object.assign(new Error('Medium-risk automation can only allow registered medium-risk actions.'),{status:400});for(const k of Object.keys(conditions))if(!['allowedActions','requireHealthyDevice'].includes(k))throw Object.assign(new Error('Unsupported policy condition.'),{status:400});}
    if(risk==='high'||risk==='destructive')throw Object.assign(new Error('High-risk actions always require a human approval; destructive actions remain disabled.'),{status:400});
    const r=await this.pool.query('UPDATE opspilot_app.policies SET conditions=$3 WHERE org_id=$1 AND risk_level=$2 RETURNING id,name,risk_level,mode,conditions,enabled',[req.auth.orgId,risk,JSON.stringify(conditions)]);if(!r.rowCount)throw Object.assign(new Error('Policy not found.'),{status:404});await this.audit(this.pool,{orgId:req.auth.orgId,actorId:req.auth.userId,action:'policy.updated',resourceType:'policy',resourceId:r.rows[0].id,outcome:'success',requestId:req.id,details:{risk}});return r.rows[0];}
}
module.exports={OperationsService,approvalSnapshotMatches};
