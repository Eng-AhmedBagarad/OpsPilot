from datetime import datetime, timezone

class SimulatorAdapter:
    """Deterministic, shell-free adapter used only for lifecycle verification."""
    id="simulator"
    capabilities={"discovery":True,"safeActions":["collect_health","get_service","get_disk","get_events","collect_logs","restart_service"],"shellExecution":False}
    def discover(self, device):
        return {"adapter":self.id,"platform":"OpsPilot Simulator","model":"Virtual Operations Target","capabilities":self.capabilities,"observedAt":now()}
    def execute(self, action_id, parameters, mode="success"):
        if mode=="execution_failed": raise RuntimeError("simulated_execution_failed")
        result={"accepted":True,"actionId":action_id,"parameters":parameters,"evidence":{"source":"python-simulator","shellExecution":False}}
        if action_id=="collect_health": result["health"]={"status":"online","cpuPercent":11,"memoryPercent":38,"diskFreePercent":44}
        if action_id=="restart_service": result["service"]={"name":parameters["serviceName"],"status":"Running"}
        return result
    def verify(self, action_id, parameters, mode="success"):
        if mode=="verify_unknown": return {"supported":False,"passed":False,"state":"unknown","reason":"simulated_verification_unavailable","collectedAt":now(),"evidence":{"source":"python-simulator"}}
        if mode=="verify_failed": return {"supported":True,"passed":False,"state":"failed","reason":"simulated_postcondition_failed","collectedAt":now(),"evidence":{"source":"python-simulator"}}
        return {"supported":True,"passed":True,"state":"verified","reason":"simulated_fresh_evidence","collectedAt":now(),"evidence":{"source":"python-simulator","actionId":action_id}}
def now(): return datetime.now(timezone.utc).isoformat()
