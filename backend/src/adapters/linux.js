'use strict';
const {Client}=require('ssh2');
const {DeviceAdapter,available,unsupported}=require('./base');
const ACTIONS={get_service:true,get_disk:true,get_events:true,test_port:false,collect_health:true,collect_logs:true,restart_service:true};
const HEALTH_COMMAND="printf 'hostname='; hostname; printf '\nplatform='; . /etc/os-release 2>/dev/null; printf '%s' \"$PRETTY_NAME\"; printf '\nkernel='; uname -r; printf '\nload='; cat /proc/loadavg; printf '\nmemory='; awk '/MemTotal|MemAvailable/ {printf \"%s=%s \", $1, $2}' /proc/meminfo; printf '\ndisk='; df -Pk / | tail -n 1";
function checkServiceName(value){if(typeof value!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$/.test(value))throw new Error('Invalid service name.');return value;}
class SshExecutor {
  constructor(clientFactory=()=>new Client()){this.clientFactory=clientFactory;}
  exec(device,credentials,command) {
    return new Promise((resolve,reject)=>{
      const client=this.clientFactory();let settled=false;let stdout='';let stderr='';
      let timeout;const done=(err,value)=>{if(settled)return;settled=true;clearTimeout(timeout);client.end();err?reject(err):resolve(value);};
      const expected=String(credentials.hostFingerprint||'').replace(/^SHA256:/,'');
      if(!credentials.username||!credentials.privateKey||!expected)return reject(new Error('SSH requires a username, private key, and pinned SHA-256 host fingerprint.'));
      client.on('ready',()=>client.exec(command,{env:{}},(error,stream)=>{
        if(error)return done(error);
        stream.on('data',data=>{stdout+=data.toString();if(stdout.length>1024*1024)stream.close();});
        stream.stderr.on('data',data=>{stderr+=data.toString();if(stderr.length>65536)stream.close();});
        stream.on('close',(code)=>done(code===0?null:new Error(`Remote diagnostic exited with status ${code}: ${stderr.slice(0,256)}`),stdout));
      })).on('error',error=>done(new Error(`SSH connection failed: ${error.code||'CONNECTION_ERROR'}`)));
      client.connect({host:device.host_address||device.hostname,port:device.port||22,username:credentials.username,privateKey:credentials.privateKey,hostHash:'sha256',hostVerifier:keyHash=>String(keyHash).replace(/^SHA256:/,'')===expected,readyTimeout:8000,keepaliveInterval:10000,keepaliveCountMax:2,algorithms:{compress:['none']}});
      timeout=setTimeout(()=>done(new Error('SSH operation timed out.')),15000);timeout.unref();
    });
  }
}
function parseHealth(raw){const values=Object.fromEntries(raw.split(/\r?\n/).map(line=>{const i=line.indexOf('=');return i<0?['','']:[line.slice(0,i),line.slice(i+1)];}).filter(([k])=>k));const memory=Object.fromEntries((values.memory||'').trim().split(/\s+/).map(x=>x.split('=')));const disk=(values.disk||'').trim().split(/\s+/);return {host:values.hostname||null,platform:values.platform||'Linux',kernel:values.kernel||null,loadAverage:(values.load||'').trim().split(/\s+/).slice(0,3).map(Number),memoryTotalKb:Number(memory.MemTotal)||null,memoryAvailableKb:Number(memory.MemAvailable)||null,rootFilesystem:{sizeKb:Number(disk[1])||null,usedKb:Number(disk[2])||null,availableKb:Number(disk[3])||null,usedPercent:Number(String(disk[4]||'').replace('%',''))||null}};}
class LinuxSshAdapter extends DeviceAdapter {
  constructor({executor=new SshExecutor()}={}){super('linux-ssh',{connect:available(true),discover:available(true),health:available(true),metrics:available(true),logs:available(true),events:available(true),interfaces:available(true),services:available(true),disks:available(true),processes:available(true),actions:ACTIONS,protocols:{ssh:available(true,'OpenSSH with pinned SHA-256 host key.')}});this.executor=executor;}
  async run(device,credential,command){return this.executor.exec(device,credential,command);}
  async testConnection(device,credential){const raw=await this.run(device,credential,'printf "ssh_connected="; hostname; uname -s');return {connected:true,evidence:raw.trim(),checkedAt:new Date().toISOString()};}
  async discover(device,credential){const [health,release]=await Promise.all([this.run(device,credential,HEALTH_COMMAND),this.run(device,credential,'cat /etc/os-release 2>/dev/null | head -n 12')]);return {platform:'Linux',vendor:'Unknown',model:'Unknown',os:parseHealth(health),release:release.slice(0,2048),capabilities:this.capabilityReport()};}
  async getHealth(device,credential){const value=parseHealth(await this.run(device,credential,HEALTH_COMMAND));const total=value.memoryTotalKb||0,availableKb=value.memoryAvailableKb||0;const usedPercent=total?Math.max(0,Math.min(100,(1-availableKb/total)*100)):null;const diskUsed=value.rootFilesystem?.usedPercent;return {status:'online',platform:'Linux',observedAt:new Date().toISOString(),...value,metrics:{memory_percent:usedPercent,disk_free_percent:Number.isFinite(diskUsed)?Math.max(0,100-diskUsed):null},evidence:{source:'ssh',fresh:true}};}
  async getMetrics(device,credential){const h=await this.getHealth(device,credential);return {loadAverage:h.loadAverage,memoryTotalKb:h.memoryTotalKb,memoryAvailableKb:h.memoryAvailableKb,rootFilesystem:h.rootFilesystem};}
  async getDisk(device,credential){const raw=await this.run(device,credential,'df -Pk');return {filesystems:raw.trim().split(/\r?\n/).slice(1,100).map(line=>{const p=line.trim().split(/\s+/);return {filesystem:p[0],sizeKb:Number(p[1]),usedKb:Number(p[2]),availableKb:Number(p[3]),usedPercent:Number(String(p[4]).replace('%','')),mount:p.slice(5).join(' ')};})};}
  async getServices(device,credential){const raw=await this.run(device,credential,'systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | head -n 100');return {services:raw.trim().split(/\r?\n/).filter(Boolean).map(line=>{const p=line.trim().split(/\s+/);return{name:p[0],load:p[1],active:p[2],sub:p[3],description:p.slice(4).join(' ')};})};}
  async getService(device,credential,parameters){const name=checkServiceName(parameters.serviceName);const raw=await this.run(device,credential,`systemctl show --no-pager --property=Id,ActiveState,SubState,UnitFileState -- ${name}`);return Object.fromEntries(raw.trim().split(/\r?\n/).map(l=>l.split('=')));}
  async getProcesses(device,credential){const raw=await this.run(device,credential,'ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -n 26');return raw.trim().split(/\r?\n/).slice(1).map(line=>{const p=line.trim().split(/\s+/);return{pid:Number(p[0]),name:p[1],cpuPercent:Number(p[2]),memoryPercent:Number(p[3])};});}
  async getInterfaces(device,credential){const raw=await this.run(device,credential,'ip -j address 2>/dev/null || ip address');try{return JSON.parse(raw);}catch{return {text:raw.slice(0,32768)};}}
  async getEvents(device,credential,parameters={}){const limit=Math.min(100,Math.max(1,Number(parameters.limit)||25));const raw=await this.run(device,credential,`journalctl --no-pager -n ${limit} -o short-iso 2>/dev/null`);return{items:raw.trim().split(/\r?\n/).filter(Boolean).map(message=>({message})),source:'journalctl'};}
  async getLogs(device,credential,parameters={}){return this.getEvents(device,credential,parameters);}
  async executeAction(device,credential,actionId,parameters){if(actionId==='restart_service'){const name=checkServiceName(parameters.serviceName);return{accepted:true,stdout:await this.run(device,credential,`systemctl restart -- ${name}`)};}if(actionId==='collect_health')return this.getHealth(device,credential);if(actionId==='get_service')return this.getService(device,credential,parameters);if(actionId==='get_disk')return this.getDisk(device,credential);if(actionId==='get_events'||actionId==='collect_logs')return this.getEvents(device,credential,parameters);throw new Error(`Action ${actionId} is not supported on Linux SSH.`);}
  async verifyAction(device,credential,actionId,parameters){const collectedAt=new Date().toISOString();let evidence;let passed=false;if(actionId==='restart_service'||actionId==='get_service'){evidence=await this.getService(device,credential,parameters);passed=actionId==='get_service'||evidence.ActiveState==='active';}else if(actionId==='get_disk') {evidence=await this.getDisk(device,credential);passed=Array.isArray(evidence.filesystems)&&evidence.filesystems.length>0;}else if(actionId==='get_events'||actionId==='collect_logs'){evidence=await this.getEvents(device,credential,parameters);passed=Array.isArray(evidence.items);}else{evidence=await this.getHealth(device,credential);passed=evidence.status==='online';}return{supported:true,passed,evidence,collectedAt,reason:passed?'Fresh post-action evidence satisfies the verification.':'Fresh post-action evidence did not satisfy the verification.'};}
}
module.exports={LinuxSshAdapter,SshExecutor,parseHealth,checkServiceName,HEALTH_COMMAND};
