'use strict';
const {DeviceAdapter,available,unsupported}=require('./base');
class SimulatorAdapter extends DeviceAdapter {
  constructor() {
    super('simulator',{
      connect:available(true),discover:available(true),health:available(true),metrics:available(true),logs:available(true),events:available(true),interfaces:available(true),services:available(true),disks:available(true),
      actions:{get_service:true,get_disk:true,get_events:true,test_port:true,collect_health:true,collect_logs:true,restart_service:true},
      protocols:{simulator:available(true,'Isolated local simulator; not a physical device.')},
    });
    this.state=new Map();
  }
  stateFor(device) {
    if(!this.state.has(device.id)) this.state.set(device.id,{fault:null,diskFreePercent:44,cpuPercent:11,memoryPercent:38,serviceStatus:'Running',failExecution:false,failVerification:false});
    return this.state.get(device.id);
  }
  setFault(device, fault) { const state=this.stateFor(device); state.fault=fault; if(fault==='disk_low') state.diskFreePercent=3; else if(fault==='cpu_high') state.cpuPercent=98; else if(fault==='offline') state.fault='offline'; else {state.fault=null;state.diskFreePercent=44;state.cpuPercent=11;} }
  setFailureMode(device, mode) {const s=this.stateFor(device);s.failExecution=mode==='execution';s.failVerification=mode==='verification';if(s.failVerification)s.serviceStatus='Stopped';else if(!mode)s.serviceStatus='Running';}
  async testConnection(device) { const s=this.stateFor(device); if(s.fault==='offline') throw new Error('Simulated device is offline.'); return {connected:true,rttMs:4,checkedAt:new Date().toISOString()}; }
  async discover(device) { const s=this.stateFor(device);return {platform:'OpsPilot Simulator',vendor:'OpsPilot',model:'Virtual Operations Target',capabilities:this.capabilityReport(),metrics:{cpuPercent:s.cpuPercent,memoryPercent:s.memoryPercent,diskFreePercent:s.diskFreePercent}}; }
  async getHealth(device,credential,parameters) { const s=this.stateFor(device);return {status:s.fault==='offline'?'offline':s.fault?'degraded':'online',platform:'OpsPilot Simulator',observedAt:new Date().toISOString(),metrics:{cpu_percent:s.cpuPercent,memory_percent:s.memoryPercent,disk_free_percent:s.diskFreePercent},services:[{name:'OpsPilotTest',status:s.serviceStatus}],interfaces:[{name:'sim0',state:'up'}],evidence:{source:'isolated-simulator',fault:s.fault}}; }
  async getMetrics(device,credential,parameters) {return (await this.getHealth(device)).metrics;}
  async getLogs(device,credential,parameters) {const s=this.stateFor(device);return {items:[{time:new Date().toISOString(),level:s.fault?'warning':'info',message:s.fault?`Simulator fault: ${s.fault}`:'Simulator operating normally'}]};}
  async getEvents(device,credential,parameters={}) {return {items:(await this.getLogs(device)).items,source:'simulator',windowMinutes:parameters.windowMinutes||60};}
  async getInterfaces(device,credential,parameters) {return [{name:'sim0',state:'up',address:'192.0.2.10'}];}
  async getServices(device,credential,parameters) {return [{name:'OpsPilotTest',status:this.stateFor(device).serviceStatus}];}
  async getService(device,credential,parameters) {if(!/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/.test(parameters.serviceName))throw new Error('Invalid service name.');return {name:parameters.serviceName,status:this.stateFor(device).serviceStatus,startType:'Automatic'};}
  async getDisk(device,credential,parameters) {if(!/^[A-Za-z]:?$/.test(parameters.drive))throw new Error('Invalid drive.');const s=this.stateFor(device);return {drive:parameters.drive.toUpperCase().replace(/:?$/,'')||'C',sizeBytes:100000000000,freeBytes:Math.round(1000000000*s.diskFreePercent),freePercent:s.diskFreePercent};}
  async executeAction(device,credential,actionId,parameters) {
    const s=this.stateFor(device);if(s.failExecution)throw new Error('Simulated action executor failure.');
    if(actionId==='restart_service') {if(!/^[A-Za-z0-9_.@-]{1,128}$/.test(parameters.serviceName))throw new Error('Invalid service name.');if(!s.failVerification)s.serviceStatus='Running';return {accepted:true,actionId,serviceName:parameters.serviceName};}
    if(actionId==='collect_health')return this.getHealth(device);
    if(actionId==='get_service')return this.getService(device,null,parameters);
    if(actionId==='get_disk')return this.getDisk(device,null,parameters);
    if(actionId==='get_events')return this.getEvents(device,parameters);
    if(actionId==='test_port')return {host:'simulator',port:parameters.port,reachable:true};
    if(actionId==='collect_logs')return this.getLogs(device);
    throw new Error('Unsupported simulator action.');
  }
  async verifyAction(device,credential,actionId,parameters) {
    let evidence;let passed=false;
    if(actionId==='restart_service'||actionId==='get_service'){evidence=await this.getService(device,null,parameters);passed=actionId==='get_service'||evidence.status==='Running';}
    else if(actionId==='get_disk') {evidence=await this.getDisk(device,null,parameters);passed=Number.isFinite(evidence.freePercent);}
    else if(actionId==='get_events'||actionId==='collect_logs'){evidence=await this.getEvents(device,null,parameters);passed=Array.isArray(evidence.items);}
    else if(actionId==='test_port'){evidence={reachable:true,port:parameters.port,collectedAt:new Date().toISOString()};passed=true;}
    else {evidence=await this.getHealth(device);passed=Boolean(evidence.observedAt)&&['online','degraded','offline'].includes(evidence.status);}
    return {supported:true,passed,evidence,collectedAt:new Date().toISOString(),reason:passed?'Fresh evidence satisfies the action verification.':'Fresh evidence did not satisfy the action postcondition.'};
  }
}
module.exports={SimulatorAdapter};
