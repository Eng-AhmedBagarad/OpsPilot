import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .actions.validation import validate
from .authorization import authorize, authorize_discovery
from .policy import evaluate
from .lifecycle import next_state
from .adapters import select, adapter
from .verification import requirement
from .contracts import verify
from .lifecycle.orchestrator import run as run_lifecycle

SECRET=os.environ.get("OPSPILOT_AUTOMATION_SHARED_SECRET","")
if len(SECRET)<32: raise RuntimeError("OPSPILOT_AUTOMATION_SHARED_SECRET must contain at least 32 characters")
SEEN={}
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def send(self,status,body):
  raw=json.dumps(body,separators=(",",":")).encode();self.send_response(status);self.send_header("content-type","application/json");self.send_header("content-length",str(len(raw)));self.end_headers();self.wfile.write(raw)
 def do_GET(self):
  if self.path=="/health": return self.send(200,{"status":"healthy","service":"OpsPilot Python Automation","contractVersion":"v1"})
  return self.send(404,{"error":"not_found"})
 def do_POST(self):
  if self.path not in {"/v1/decisions","/v1/lifecycle","/v1/discovery"}: return self.send(404,{"error":"not_found"})
  try:
   size=int(self.headers.get("content-length","0"));
   if size<1 or size>65536: raise ValueError("request_invalid")
   payload=json.loads(self.rfile.read(size)); timestamp=self.headers.get("x-opspilot-timestamp",""); signature=self.headers.get("x-opspilot-signature","")
   if not verify(SECRET,timestamp,signature,payload): return self.send(401,{"error":"signature_invalid"})
   if payload.get("contractVersion")!="v1" or not isinstance(payload.get("idempotencyKey"),str) or not isinstance(payload.get("correlationId"),str): raise ValueError("contract_invalid")
   key=f"{self.path}:{payload['idempotencyKey']}"; now=time.time(); SEEN.update({k:v for k,v in SEEN.items() if now-v[0]<600})
   if key in SEEN: return self.send(200,{**SEEN[key][1],"idempotent":True})
   if self.path=="/v1/discovery":
    authorize_discovery(payload.get("authorization"))
    if payload.get("deviceType") not in {"linux","windows","network"}: raise ValueError("adapter_execution_not_migrated")
    target=adapter(payload["deviceType"]); discovery=target.discover(payload.get("device") or {},payload.get("credentials") or {})
    result={"contractVersion":"v1","discovery":discovery,"audit":{"action":"automation.discovery","outcome":"success","correlationId":payload["correlationId"],"organizationId":payload["authorization"]["organizationId"]}}
    SEEN[key]=(now,result);return self.send(200,result)
   if self.path=="/v1/lifecycle":
    result=run_lifecycle(payload);SEEN[key]=(now,result);return self.send(200,result)
   action=validate(payload.get("actionId"),payload.get("deviceType"),payload.get("parameters"));authorize(payload.get("authorization"),action)
   mode=evaluate(action,payload.get("policies",payload.get("policy")),payload.get("deviceStatus")); result={"contractVersion":"v1","decision":"accepted","actionId":action.id,"risk":action.risk.value,"lifecycleState":next_state(mode),"approvalRequired":mode=="approval_required","adapter":select(payload["deviceType"]),"verificationRequirement":requirement(action.id),"audit":{"action":"automation.decision","outcome":mode,"correlationId":payload["correlationId"],"organizationId":payload["authorization"]["organizationId"]}}
   SEEN[key]=(now,result);return self.send(200,result)
  except PermissionError as error: return self.send(403,{"error":str(error)})
  except ValueError as error: return self.send(422,{"error":str(error)})
  except Exception: return self.send(503,{"error":"automation_unavailable"})
if __name__=="__main__": ThreadingHTTPServer(("0.0.0.0",8081),Handler).serve_forever()
