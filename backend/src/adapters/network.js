'use strict';
const net=require('node:net');
const https=require('node:https');
const dns=require('node:dns').promises;
const {DeviceAdapter,available,unsupported}=require('./base');
const VENDORS=Object.freeze(['cisco','juniper','arista','mikrotik','aruba','hpe','fortinet','palo_alto','sophos','ubiquiti','huawei','dell','extreme','checkpoint','sonicwall']);
const INTERNAL_HOSTS=new Set(['localhost','metadata','metadata.google.internal','instance-data','host.docker.internal','postgres','n8n','bridge','opspilot-postgres','opspilot-n8n','opspilot-bridge']);
function isForbiddenAddress(address){
  const family=net.isIP(address);
  if(family===4){
    const [a,b,c,d]=address.split('.').map(Number);
    return a===0||a===127||(a===169&&b===254)||a>=224||(a===100&&b===100&&c===100&&d===200)||(a===168&&b===63&&c===129&&d===16)||(a===192&&b===0&&c===0&&d===192);
  }
  if(family===6){
    let value;
    try{value=new URL(`http://[${address}]/`).hostname.slice(1,-1).toLowerCase();}catch{return true;}
    const first=Number.parseInt(value.split(':')[0]||'0',16);
    return value==='::'||value==='::1'||value.startsWith('::ffff:')||(first&0xffc0)===0xfe80||value.startsWith('ff')||value==='fd00:ec2::254';
  }
  return false;
}
function validateTarget(device){
  const host=String(device.host_address||device.hostname||'').replace(/^\[|\]$/g,'').toLowerCase();
  if(!host||host.length>253||/[\s/@?#%]/.test(host))throw new Error('Invalid device host.');
  if(INTERNAL_HOSTS.has(host)||host.endsWith('.localhost')||isForbiddenAddress(host))throw new Error('Loopback, metadata, and local service targets are blocked.');
  return host;
}
async function resolveTarget(host,resolver=dns.lookup){
  const addresses=net.isIP(host)?[{address:host,family:net.isIP(host)}]:await resolver(host,{all:true,verbatim:true});
  if(!Array.isArray(addresses)||addresses.length===0||addresses.some(item=>!item||net.isIP(item.address)!==item.family||isForbiddenAddress(item.address)))throw new Error('Target resolves to a prohibited network address.');
  return addresses;
}
function httpsProbe(device,credential,{lookup=dns.lookup,request=https.request}={}){
  return new Promise((resolve,reject)=>{
    let timer;let settled=false;let req;
    const finish=(error,value)=>{if(settled)return;settled=true;if(timer)clearTimeout(timer);error?reject(error):resolve(value);};
    (async()=>{
      try{
        const host=validateTarget(device);let dnsTimer;const dnsTimeout=new Promise((_,reject)=>{dnsTimer=setTimeout(()=>reject(Object.assign(new Error('DNS resolution timed out.'),{code:'ETIMEDOUT'})),8000);});let addresses;try{addresses=await Promise.race([resolveTarget(host,lookup),dnsTimeout]);}finally{if(dnsTimer)clearTimeout(dnsTimer);}if(settled)return;const headers={};
        if(credential?.username&&credential?.password)headers.Authorization=`Basic ${Buffer.from(`${credential.username}:${credential.password}`).toString('base64')}`;
        if(credential?.token)headers.Authorization=`Bearer ${credential.token}`;
        const pinnedLookup=(_hostname,options,callback)=>options?.all?callback(null,addresses):callback(null,addresses[0].address,addresses[0].family);
        req=request({hostname:host,port:device.port||443,path:'/',method:'HEAD',headers,servername:net.isIP(host)?undefined:host,lookup:pinnedLookup},response=>{
          response.resume();response.on('end',()=>finish(null,{reachable:response.statusCode<500,statusCode:response.statusCode,service:response.headers.server}));
        });
        req.on('error',error=>finish(error));
        req.setTimeout?.(8000,()=>req.destroy(Object.assign(new Error('HTTPS connection timed out.'),{code:'ETIMEDOUT'})));
        timer=setTimeout(()=>req.destroy(Object.assign(new Error('HTTPS connection timed out.'),{code:'ETIMEDOUT'})),8000);timer.unref?.();
        req.end();
      }catch(error){finish(error);}
    })();
  });
}
class NetworkDeviceAdapter extends DeviceAdapter {
  constructor({httpsProbe:probe=async(device,credential)=>httpsProbe(device,credential)}={}) {
    super('network-vendor-neutral',{connect:available(true),discover:unsupported('Vendor-specific inventory is not yet implemented.'),health:unsupported('Vendor-specific telemetry is not yet implemented.'),metrics:unsupported('Vendor-specific metrics are not yet implemented.'),logs:unsupported('Vendor-specific log collection is not yet implemented.'),events:unsupported('Vendor-specific event collection is not yet implemented.'),interfaces:unsupported('SNMP/NETCONF interface collection is not yet implemented.'),services:unsupported('Network appliances do not expose the host services API.'),actions:{test_port:false,collect_health:false,backup_configuration:false},protocols:{https_rest:available(true,'Generic HTTPS reachability only; vendor API inventory is not implemented.'),ssh:unsupported('Network SSH command adapters are not implemented.'),snmp:unsupported('SNMP protocol module is an extension point only.'),netconf:unsupported('NETCONF protocol module is an extension point only.'),icmp:unsupported('ICMP is not implemented.')},vendors:Object.fromEntries(VENDORS.map(v=>[v,unsupported('Vendor profile is registered; protocol operations are not implemented.')]))});this.httpsProbe=probe;
  }
  async testConnection(device,credential){const result=await this.httpsProbe(device,credential);return{connected:result===true||result?.reachable===true,checkedAt:new Date().toISOString(),statusCode:result?.statusCode};}
  async discover(device){return{vendor:VENDORS.includes(String(device.vendor||'').toLowerCase())?device.vendor:'unknown',model:null,capabilities:this.capabilityReport(),note:'Only HTTPS reachability is implemented for network devices.'};}
}
module.exports={NetworkDeviceAdapter,VENDORS,validateTarget,isForbiddenAddress,resolveTarget,httpsProbe};
