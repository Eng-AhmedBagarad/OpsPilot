'use strict';
const {checkServiceName}=require('./adapters/linux');
const ACTIONS=Object.freeze({
  collect_health:{id:'collect_health',name:'Collect health',description:'Collect a fresh health snapshot from the device.',risk:'low',permissions:['devices:read'],types:['simulator','linux','windows'],parameters:{},validate:p=>exact(p,[]),verify:'fresh_health'},
  get_service:{id:'get_service',name:'Get service status',description:'Read the current state of one named service.',risk:'low',permissions:['devices:read'],types:['simulator','linux','windows'],parameters:{serviceName:'string'},validate:p=>{exact(p,['serviceName']);checkServiceName(p.serviceName);}},
  get_disk:{id:'get_disk',name:'Get disk usage',description:'Read free space for one filesystem or drive.',risk:'low',permissions:['devices:read'],types:['simulator','linux','windows'],parameters:{drive:'string'},validate:p=>{exact(p,['drive']);if(typeof p.drive!=='string'||p.drive.length>8||!/^[A-Za-z]:?$|^\/$/.test(p.drive))throw new Error('Invalid drive or filesystem.');}},
  get_events:{id:'get_events',name:'Get recent system events',description:'Read a bounded set of system events.',risk:'low',permissions:['devices:read'],types:['simulator','linux','windows'],parameters:{log:'string',limit:'integer'},validate:p=>{exact(p,['log','limit'],['limit']);if(!['System','Application','journal'].includes(p.log))throw new Error('Unsupported event source.');if(p.limit!==undefined&&(!Number.isInteger(p.limit)||p.limit<1||p.limit>100))throw new Error('Event limit must be 1–100.');}},
  test_port:{id:'test_port',name:'Test device port',description:'Test TCP reachability against the enrolled device only.',risk:'low',permissions:['devices:read'],types:['simulator'],parameters:{port:'integer'},validate:p=>{exact(p,['port']);if(!Number.isInteger(p.port)||p.port<1||p.port>65535)throw new Error('Port must be 1–65535.');}},
  collect_logs:{id:'collect_logs',name:'Collect recent logs',description:'Collect a bounded set of recent logs for investigation.',risk:'medium',permissions:['operations:propose'],types:['simulator','linux'],parameters:{limit:'integer'},validate:p=>{exact(p,['limit'],['limit']);if(p.limit!==undefined&&(!Number.isInteger(p.limit)||p.limit<1||p.limit>100))throw new Error('Log limit must be 1–100.');}},
  restart_service:{id:'restart_service',name:'Restart service',description:'Restart one explicitly named service and verify it returns to the active state.',risk:'high',permissions:['operations:propose','approvals:decide'],types:['simulator','linux'],parameters:{serviceName:'string'},validate:p=>{exact(p,['serviceName']);checkServiceName(p.serviceName);},verify:'service_active'},
  backup_configuration:{id:'backup_configuration',name:'Back up configuration',description:'Configuration backup adapters are not implemented yet.',risk:'destructive',permissions:['operations:propose'],types:[],parameters:{},validate:p=>exact(p,[]),enabled:false,unsupportedReason:'No configuration backup executor is implemented.'},
});
function exact(value,required,optional=[]) {
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Parameters must be a JSON object.');
  const allowed=new Set([...required,...optional]);for(const key of Object.keys(value))if(!allowed.has(key))throw new Error(`Unexpected parameter: ${key}.`);
  for(const key of required)if(!(key in value))throw new Error(`Missing parameter: ${key}.`);
  if(JSON.stringify(value).length>4096)throw new Error('Parameters exceed the size limit.');
}
function listActions(adapters) {
  return Object.values(ACTIONS).map(action=>({...action,parameters:action.parameters,supportedDeviceTypes:action.types,adapters:Object.fromEntries(Object.entries(adapters).map(([type,adapter])=>[type,action.types.includes(type)&&adapter.supports(action.id)]))}));
}
function validateAction(actionId,deviceType,parameters,adapters) {
  const action=ACTIONS[actionId];if(!action)throw new Error('Action is not in the allow-list.');
  if(action.enabled===false)throw new Error(action.unsupportedReason);
  action.validate(parameters||{});
  const adapter=adapters[deviceType];if(!adapter||!action.types.includes(deviceType)||!adapter.supports(actionId))throw new Error(`Action ${actionId} is unsupported for ${deviceType}.`);
  return action;
}
async function runAction(action,adapter,device,credential,parameters){
  if(action.id==='get_events')return adapter.getEvents(device,credential,parameters);
  if(action.id==='get_disk')return adapter.getDisk(device,credential,parameters);
  if(action.id==='get_service')return adapter.getService(device,credential,parameters);
  if(action.id==='collect_logs')return adapter.getLogs(device,credential,parameters);
  if(action.id==='collect_health')return adapter.getHealth(device,credential,parameters);
  return adapter.executeAction(device,credential,action.id,parameters);
}
module.exports={ACTIONS,listActions,validateAction,runAction,exact};
