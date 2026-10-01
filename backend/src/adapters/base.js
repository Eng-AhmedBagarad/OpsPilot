'use strict';
class DeviceAdapter {
  constructor(id, capabilities) { this.id=id; this.capabilities=capabilities; }
  capabilityReport() { return structuredClone(this.capabilities); }
  supports(actionId) { return this.capabilities.actions?.[actionId] === true; }
  async testConnection() { throw new Error(`${this.id} connection test is unsupported.`); }
  async discover() { throw new Error(`${this.id} discovery is unsupported.`); }
  async getHealth() { throw new Error(`${this.id} health collection is unsupported.`); }
  async getMetrics() { throw new Error(`${this.id} metrics are unsupported.`); }
  async getLogs() { throw new Error(`${this.id} log collection is unsupported.`); }
  async getEvents() { throw new Error(`${this.id} event collection is unsupported.`); }
  async getInterfaces() { throw new Error(`${this.id} interface discovery is unsupported.`); }
  async getServices() { throw new Error(`${this.id} service discovery is unsupported.`); }
  async getService() { throw new Error(`${this.id} service query is unsupported.`); }
  async getDisk() { throw new Error(`${this.id} disk query is unsupported.`); }
  async executeAction() { throw new Error(`${this.id} action execution is unsupported.`); }
  async verifyAction() { return { supported:false, passed:false, reason:'Verification is not supported by this adapter.' }; }
}
function available(supported, reason='') { return {supported,reason:supported?'':reason}; }
function unsupported(reason='Not implemented for this adapter.') { return {supported:false,reason}; }
module.exports={DeviceAdapter,available,unsupported};
