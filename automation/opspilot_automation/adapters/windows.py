"""Read-only Windows Health API adapter; never executes PowerShell or shell commands."""
import json
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from ..actions.validation import validate

CAPABILITIES={
    "discovery":True,"shellExecution":False,
    "safeActions":["collect_health","get_service","get_disk","get_events"],
    "protocols":{"https":{"supported":True,"detail":"Pinned server-side Bridge target; authenticated Health API."}},
}
class WindowsTransportError(RuntimeError): pass
class WindowsTimeout(WindowsTransportError): pass

def now(): return datetime.now(timezone.utc).isoformat()
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl): return None
class UrllibTransport:
    def request(self,url,headers,timeout):
        try:
            request=Request(url,headers=headers,method="GET")
            opener=build_opener(HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
            with opener.open(request,timeout=timeout) as response:
                raw=response.read(65537)
                if len(raw)>65536: raise WindowsTransportError("windows_health_response_too_large")
                return response.status,json.loads(raw.decode("utf-8"))
        except HTTPError as error: return error.code,{}
        except TimeoutError as error: raise WindowsTimeout("windows_https_timeout") from error
        except URLError as error: raise WindowsTransportError("windows_https_unreachable") from error

class WindowsHealthAdapter:
    id="windows_https"
    def __init__(self,transport=None): self.transport=transport or UrllibTransport()
    def capabilities(self): return {**CAPABILITIES}
    def _config(self,device,credentials):
        base=str(credentials.get("bridgeUrl") or "").rstrip("/"); key=credentials.get("apiKey"); expected=str(credentials.get("targetHost") or "").lower()
        host=str(device.get("hostAddress") or device.get("host_address") or device.get("hostname") or "").lower()
        parsed=urlparse(base)
        if parsed.scheme not in {"https","http"} or not parsed.netloc or (parsed.scheme!="https" and credentials.get("allowHttp") is not True): raise ValueError("windows_bridge_url_invalid")
        if not isinstance(key,str) or len(key)<32 or not expected or host!=expected: raise ValueError("windows_target_or_credentials_invalid")
        return base,key
    def _request(self,device,credentials,path):
        base,key=self._config(device,credentials); status,body=self.transport.request(urljoin(base+"/",path.lstrip("/")),{"X-OpsPilot-Key":key,"Accept":"application/json"},12)
        if status==401: raise PermissionError("windows_bridge_authentication_failed")
        if status<200 or status>=300: raise WindowsTransportError("windows_health_api_failed")
        if not isinstance(body,dict): raise ValueError("windows_health_response_invalid")
        return body
    def validate_action(self,action,discovered=None):
        if action.id not in self.capabilities()["safeActions"]: raise ValueError("action_unsupported_by_windows")
        if discovered and action.id not in discovered.get("capabilities",{}).get("safeActions",[]): raise ValueError("action_unsupported_by_discovery")
        return True
    def discover(self,device,credentials):
        response=self._request(device,credentials,"/api/status"); data=response.get("data")
        if not isinstance(data,dict): raise ValueError("windows_health_response_invalid")
        return {"platform":"Windows","vendor":"Microsoft","model":"Unknown","host":data.get("host") or device.get("hostname"),"capabilities":self.capabilities(),"observedAt":response.get("retrievedAt") or now()}
    def health(self,device,credentials):
        response=self._request(device,credentials,"/api/status"); data=response.get("data")
        if not isinstance(data,dict): raise ValueError("windows_health_response_invalid")
        free=[float(d["freePercent"]) for d in data.get("disks",[]) if isinstance(d,dict) and isinstance(d.get("freePercent"),(int,float))]
        return {"status":"online","platform":"Windows","observedAt":response.get("retrievedAt") or now(),"evidence":data,"metrics":{"disks":data.get("disks",[]),"disk_free_percent":min(free) if free else None}}
    def service(self,device,credentials,parameters): return self._request(device,credentials,"/api/service/"+quote(parameters["serviceName"],safe=""))
    def disk(self,device,credentials,parameters):
        drive=str(parameters["drive"]).rstrip(":")
        if len(drive)!=1 or not drive.isalpha(): raise ValueError("windows_drive_unsupported")
        return self._request(device,credentials,"/api/disk/"+quote(drive,safe=""))
    def events(self,device,credentials,parameters):
        log=parameters["log"]
        if log not in {"System","Application"}: raise ValueError("windows_event_log_unsupported")
        limit=min(25,max(1,int(parameters.get("limit",10))))
        return self._request(device,credentials,"/api/events/"+quote(log,safe="")+"?limit="+str(limit))
    def execute(self,action_id,parameters,device,credentials):
        action=validate(action_id,"windows",parameters); self.validate_action(action)
        if action_id=="collect_health": return self.health(device,credentials)
        if action_id=="get_service": return self.service(device,credentials,parameters)
        if action_id=="get_disk": return self.disk(device,credentials,parameters)
        if action_id=="get_events": return self.events(device,credentials,parameters)
        raise ValueError("action_unsupported_by_windows")
    def verify(self,action_id,parameters,device,credentials):
        try:
            if action_id=="get_service": evidence=self.service(device,credentials,parameters); passed=bool(evidence.get("service") or evidence.get("name"))
            elif action_id=="get_disk": evidence=self.disk(device,credentials,parameters); passed=isinstance(evidence.get("freePercent"),(int,float))
            elif action_id=="get_events": evidence=self.events(device,credentials,parameters); passed=isinstance(evidence.get("events"),list)
            else: evidence=self.health(device,credentials); passed=evidence["status"]=="online"
            return {"supported":True,"passed":passed,"state":"verified" if passed else "failed","reason":"fresh_windows_evidence" if passed else "windows_postcondition_failed","evidence":evidence,"collectedAt":now()}
        except WindowsTimeout: return {"supported":False,"passed":False,"state":"unknown","reason":"windows_https_timeout","evidence":{"source":"python-windows-https"},"collectedAt":now()}
