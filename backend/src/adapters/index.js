'use strict';
const {SimulatorAdapter}=require('./simulator');
const {LinuxSshAdapter}=require('./linux');
const {WindowsBridgeAdapter}=require('./windows');
const {NetworkDeviceAdapter}=require('./network');
function createAdapters(options={}) {
  const adapters={
    simulator:options.simulator||new SimulatorAdapter(),
    linux:options.linux||new LinuxSshAdapter({executor:options.sshExecutor}),
    windows:options.windows||new WindowsBridgeAdapter({bridgeUrl:options.bridgeUrl,apiKey:options.bridgeApiKey,targetHost:options.windowsTargetHost,fetchImpl:options.fetchImpl}),
    network:options.network||new NetworkDeviceAdapter({httpsProbe:options.httpsProbe}),
  };
  return adapters;
}
function adapterFor(adapters,deviceType){const adapter=adapters[deviceType];if(!adapter)throw new Error(`Unsupported device type: ${deviceType}`);return adapter;}
module.exports={createAdapters,adapterFor};
