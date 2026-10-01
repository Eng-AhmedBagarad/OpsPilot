import json, os, sys, threading, time, unittest
from http.client import HTTPConnection
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
os.environ.setdefault("OPSPILOT_AUTOMATION_SHARED_SECRET","test-shared-secret-with-at-least-thirty-two-characters")
from opspilot_automation.server import Handler
from opspilot_automation.contracts import sign
from opspilot_automation.adapters.linux import LinuxSshAdapter, ParamikoTransport, SshSecurityError, SshTimeout, fingerprint
from opspilot_automation.adapters.windows import NoRedirect, WindowsHealthAdapter, WindowsTimeout, WindowsTransportError
from opspilot_automation.adapters.network import NetworkHttpsAdapter, NetworkTimeout, NetworkTransportError, PinnedHttpsTransport, authorization_headers, resolve_target, validate_target
from opspilot_automation.lifecycle.orchestrator import run as run_lifecycle
from http.server import ThreadingHTTPServer

SECRET=os.environ["OPSPILOT_AUTOMATION_SHARED_SECRET"]
class EngineTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.server=ThreadingHTTPServer(("127.0.0.1",0),Handler);threading.Thread(target=cls.server.serve_forever,daemon=True).start();cls.port=cls.server.server_address[1]
 @classmethod
 def tearDownClass(cls): cls.server.shutdown()
 def payload(self,**changes):
  value={"contractVersion":"v1","idempotencyKey":"key-"+str(time.time_ns()),"correlationId":"corr-1","actionId":"collect_health","deviceType":"simulator","parameters":{},"deviceStatus":"online","authorization":{"organizationId":"org-a","userId":"user-a","permissions":["devices:read"]},"policy":{"risk":"low","enabled":True,"mode":"automatic","conditions":{}}};value.update(changes);return value
 def call(self,payload,signature=True,path="/v1/decisions"):
  ts=str(int(time.time()));headers={"content-type":"application/json","x-opspilot-timestamp":ts,"x-opspilot-signature":sign(SECRET,ts,payload) if signature else "forged"};c=HTTPConnection("127.0.0.1",self.port);c.request("POST",path,json.dumps(payload),headers);r=c.getresponse();return r.status,json.loads(r.read())
 def test_safe_action_lifecycle_and_contract(self):
  status,body=self.call(self.payload());self.assertEqual(status,200);self.assertEqual(body["lifecycleState"],"auto_approved");self.assertEqual(body["adapter"],"simulator")
  windows=self.payload(deviceType="windows",idempotencyKey="windows-contract-"+str(time.time_ns()));status,body=self.call(windows);self.assertEqual(status,200);self.assertEqual(body["adapter"],"windows_https");self.assertTrue(self.call(windows)[1]["idempotent"])
 def test_unknown_and_bad_parameter_rejected(self):
  self.assertEqual(self.call(self.payload(actionId="shell",parameters={"command":"rm"}))[0],422);self.assertEqual(self.call(self.payload(actionId="restart_service",parameters={"serviceName":"x;bad"},authorization={"organizationId":"org-a","userId":"user-a","permissions":["operations:propose","approvals:decide"]},policy={"risk":"high","enabled":True}))[0],422)
 def test_policy_authorization_tenant_signature_and_idempotency(self):
  self.assertEqual(self.call(self.payload(policy={"risk":"low","enabled":False}))[0],403);self.assertEqual(self.call(self.payload(authorization={"organizationId":"org-a","userId":"user-a","permissions":[]}))[0],403);self.assertEqual(self.call(self.payload(authorization={"userId":"user-a","permissions":["devices:read"]}))[0],422);self.assertEqual(self.call(self.payload(),False)[0],401)
  value=self.payload();self.assertFalse(self.call(value)[1].get("idempotent",False));self.assertTrue(self.call(value)[1]["idempotent"])
 def test_high_risk_requires_approval_and_adapter_selection(self):
  value=self.payload(actionId="restart_service",deviceType="linux",parameters={"serviceName":"sshd"},authorization={"organizationId":"org-a","userId":"user-a","permissions":["operations:propose","approvals:decide"]},policy={"risk":"high","enabled":True,"mode":"automatic"});status,body=self.call(value);self.assertEqual(status,200);self.assertTrue(body["approvalRequired"]);self.assertEqual(body["adapter"],"linux_ssh")
 def lifecycle(self,**changes): return self.call(self.payload(**changes),path="/v1/lifecycle")
 def test_simulator_discovery_safe_execution_and_audit(self):
  status,body=self.lifecycle();self.assertEqual(status,200);self.assertEqual(body["status"],"verified");self.assertIn("DISCOVER",body["lifecycle"]);self.assertTrue(body["discovery"]["capabilities"]["discovery"]);self.assertFalse(body["discovery"]["capabilities"]["shellExecution"]);self.assertEqual(body["audit"]["organizationId"],"org-a");self.assertEqual(body["execution"]["evidence"]["shellExecution"],False)
 def test_lifecycle_approval_failure_unknown_and_idempotency(self):
  high={"actionId":"restart_service","parameters":{"serviceName":"OpsPilotTest"},"authorization":{"organizationId":"org-a","userId":"user-a","permissions":["operations:propose","approvals:decide"]},"policy":{"risk":"high","enabled":True,"mode":"approval_required"}}
  status,body=self.lifecycle(**high);self.assertEqual(status,200);self.assertEqual(body["status"],"approval_required")
  value=self.payload(simulator={"mode":"verify_failed"});self.assertEqual(self.call(value,path="/v1/lifecycle")[1]["status"],"failed")
  value=self.payload(simulator={"mode":"verify_unknown"});self.assertEqual(self.call(value,path="/v1/lifecycle")[1]["status"],"unknown")
  value=self.payload();self.assertFalse(self.call(value,path="/v1/lifecycle")[1].get("idempotent",False));self.assertTrue(self.call(value,path="/v1/lifecycle")[1]["idempotent"])

class FakeSsh:
 def __init__(self,fail=None): self.fail=fail;self.commands=[]
 def execute(self,device,credentials,command,timeout=8):
  self.commands.append(command)
  if self.fail=="timeout": raise SshTimeout("ssh_timeout")
  if self.fail=="connection": raise SshSecurityError("ssh_host_key_mismatch")
  if self.fail=="execution" and command.startswith("systemctl restart"): raise RuntimeError("ssh_command_failed")
  if command.startswith("printf 'hostname='"): return "hostname=linux-test\nplatform=Test Linux\nkernel=6.1\nload=0.10 0.20 0.30\nmemory=MemTotal=1000 MemAvailable=600 \ndisk=/dev/sda 100 40 60 40% /\n"
  if command.startswith("cat /etc/os-release"): return "PRETTY_NAME=Test Linux\n"
  if command.startswith("df -Pk"): return "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda 100 40 60 40% /\n"
  if command.startswith("systemctl show"): return "Id=sshd\nActiveState=" + ("inactive" if self.fail=="verify" else "active") + "\nSubState=running\n"
  if command.startswith("journalctl"): return "2026-01-01 test event\n"
  if command.startswith("systemctl restart"): return ""
  raise AssertionError("unallowlisted command")

class LinuxAdapterTests(unittest.TestCase):
 def setUp(self):
  self.fake=FakeSsh();self.adapter=LinuxSshAdapter(self.fake)
  self.device={"id":"linux-a","hostAddress":"linux.example.test","port":22}
  self.credentials={"username":"ops","privateKey":"PRIVATE-KEY-DO-NOT-LOG","hostFingerprint":"SHA256:"+"A"*43}
 def payload(self,**changes):
  value={"contractVersion":"v1","idempotencyKey":"linux-"+str(time.time_ns()),"correlationId":"linux-correlation","actionId":"collect_health","deviceType":"linux","parameters":{},"deviceStatus":"online","authorization":{"organizationId":"org-linux-a","userId":"user-a","permissions":["devices:read"]},"policy":{"risk":"low","enabled":True,"mode":"automatic"},"device":self.device,"credentials":self.credentials};value.update(changes);return value
 def test_discovery_capabilities_and_allowlisted_execution(self):
  discovery=self.adapter.discover(self.device,self.credentials);self.assertEqual(discovery["platform"],"Linux");self.assertIn("restart_service",discovery["capabilities"]["safeActions"]);self.assertFalse(discovery["capabilities"]["shellExecution"])
  result=self.adapter.execute("collect_health",{},self.device,self.credentials);self.assertEqual(result["status"],"online");self.assertTrue(all("PRIVATE-KEY" not in command for command in self.fake.commands))
  with self.assertRaises(ValueError): self.adapter.execute("backup_configuration",{},self.device,self.credentials)
 def test_action_parameters_discovery_and_failure_boundaries(self):
  with self.assertRaises(ValueError): self.adapter.execute("restart_service",{"serviceName":"x; rm -rf /"},self.device,self.credentials)
  action=__import__("opspilot_automation.actions",fromlist=["ACTIONS"]).ACTIONS["restart_service"]
  with self.assertRaises(ValueError): self.adapter.validate_action(action,{"capabilities":{"safeActions":["collect_health"]}})
  self.fake.fail="execution"
  with self.assertRaises(RuntimeError): self.adapter.execute("restart_service",{"serviceName":"sshd"},self.device,self.credentials)
 def test_verification_failure_unknown_and_timeout(self):
  self.fake.fail="verify";failed=self.adapter.verify("restart_service",{"serviceName":"sshd"},self.device,self.credentials);self.assertFalse(failed["passed"])
  self.fake.fail="timeout";unknown=self.adapter.verify("collect_health",{},self.device,self.credentials);self.assertEqual(unknown["state"],"unknown")
  with self.assertRaises(SshTimeout): self.adapter.discover(self.device,self.credentials)
 def test_linux_lifecycle_policy_approval_tenant_audit_and_contract(self):
  result=run_lifecycle(self.payload(),self.adapter);self.assertEqual(result["status"],"verified");self.assertEqual(result["audit"]["organizationId"],"org-linux-a");self.assertEqual(result["audit"]["correlationId"],"linux-correlation")
  high=self.payload(actionId="restart_service",parameters={"serviceName":"sshd"},authorization={"organizationId":"org-linux-a","userId":"user-a","permissions":["operations:propose","approvals:decide"]},policy={"risk":"high","enabled":True,"mode":"approval_required"})
  self.assertEqual(run_lifecycle(high,self.adapter)["status"],"approval_required");high["executionAuthorized"]=True;self.assertEqual(run_lifecycle(high,self.adapter)["status"],"verified")
  denied=self.payload(policy={"risk":"low","enabled":False})
  with self.assertRaises(PermissionError): run_lifecycle(denied,self.adapter)
  foreign=self.payload(authorization={"organizationId":"","userId":"user-a","permissions":["devices:read"]})
  with self.assertRaises(ValueError): run_lifecycle(foreign,self.adapter)
 def test_fingerprint_and_secret_redaction(self):
  self.assertTrue(fingerprint(b"host-key").startswith("SHA256:"));self.assertNotIn("PRIVATE-KEY",str(self.adapter.capabilities()))
 def test_pinned_host_key_is_checked_before_authentication(self):
  class Key: 
   def asbytes(self): return b"unexpected-host-key"
  class Transport:
   def __init__(self,sock): self.authenticated=False
   def start_client(self,timeout): pass
   def get_remote_server_key(self): return Key()
   def auth_publickey(self,*args): self.authenticated=True
   def close(self): pass
  Paramiko=type("Paramiko",(),{"Transport":Transport})
  created=[]
  def socket_factory(address,timeout): created.append(address);return type("Socket",(),{"close":lambda self:None})()
  transport=ParamikoTransport(Paramiko,socket_factory)
  with self.assertRaisesRegex(SshSecurityError,"ssh_host_key_mismatch"):
   transport.execute(self.device,self.credentials,"ignored")
  self.assertEqual(created,[("linux.example.test",22)])

class FakeWindowsTransport:
 def __init__(self,mode=None): self.mode=mode;self.calls=[]
 def request(self,url,headers,timeout):
  self.calls.append({"url":url,"headers":headers,"timeout":timeout})
  if self.mode=="timeout": raise WindowsTimeout("windows_https_timeout")
  if self.mode=="unreachable": raise WindowsTransportError("windows_https_unreachable")
  if self.mode=="authentication": return 401,{}
  if self.mode=="malformed": return 200,[]
  if self.mode=="failure": return 503,{}
  if "/api/status" in url: return 200,{"retrievedAt":"2026-09-30T00:00:00+00:00","data":{"host":"windows.example.test","disks":[{"drive":"C:","freePercent":42}],"services":[]}}
  if "/api/service/" in url: return 200,({"service":"Spooler","state":"running"} if self.mode!="verify_failed" else {"state":"unknown"})
  if "/api/disk/" in url: return 200,({"drive":"C","freePercent":42} if self.mode!="verify_failed" else {"drive":"C"})
  if "/api/events/" in url: return 200,({"events":[]} if self.mode!="verify_failed" else {"message":"no events"})
  raise AssertionError("unexpected Windows Health API route")

class WindowsAdapterTests(unittest.TestCase):
 def setUp(self):
  self.fake=FakeWindowsTransport();self.adapter=WindowsHealthAdapter(self.fake)
  self.device={"id":"windows-a","hostname":"windows.example.test","hostAddress":"windows.example.test","port":443}
  self.credentials={"bridgeUrl":"https://bridge.example.test","apiKey":"K"*32,"targetHost":"windows.example.test"}
 def payload(self,**changes):
  value={"contractVersion":"v1","idempotencyKey":"windows-"+str(time.time_ns()),"correlationId":"windows-correlation","actionId":"collect_health","deviceType":"windows","parameters":{},"deviceStatus":"online","authorization":{"organizationId":"org-windows-a","userId":"user-a","permissions":["devices:read"]},"policy":{"risk":"low","enabled":True,"mode":"automatic"},"device":self.device,"credentials":self.credentials};value.update(changes);return value
 def test_discovery_capabilities_and_fixed_routes(self):
  discovery=self.adapter.discover(self.device,self.credentials);self.assertEqual(discovery["platform"],"Windows");self.assertFalse(discovery["capabilities"]["shellExecution"]);self.assertEqual(discovery["capabilities"]["safeActions"],["collect_health","get_service","get_disk","get_events"])
  health=self.adapter.execute("collect_health",{},self.device,self.credentials);self.assertEqual(health["metrics"]["disk_free_percent"],42)
  service=self.adapter.execute("get_service",{"serviceName":"Spooler"},self.device,self.credentials);self.assertEqual(service["service"],"Spooler")
  self.adapter.execute("get_events",{"log":"System","limit":100},self.device,self.credentials);self.assertTrue(self.fake.calls[-1]["url"].endswith("/api/events/System?limit=25"));self.assertTrue(all(c["headers"]["X-OpsPilot-Key"]=="K"*32 and c["timeout"]==12 for c in self.fake.calls));self.assertNotIn("K"*32,str(discovery))
 def test_action_and_parameter_boundaries(self):
  with self.assertRaises(ValueError): self.adapter.execute("restart_service",{"serviceName":"Spooler"},self.device,self.credentials)
  with self.assertRaises(ValueError): self.adapter.execute("get_events",{"log":"journal"},self.device,self.credentials)
  with self.assertRaises(ValueError): self.adapter.execute("get_disk",{"drive":"/"},self.device,self.credentials)
  with self.assertRaises(ValueError): self.adapter.execute("get_service",{"serviceName":"x;cmd"},self.device,self.credentials)
  action=__import__("opspilot_automation.actions",fromlist=["ACTIONS"]).ACTIONS["get_disk"]
  with self.assertRaises(ValueError): self.adapter.validate_action(action,{"capabilities":{"safeActions":["collect_health"]}})
  with self.assertRaises(ValueError): self.adapter.discover({**self.device,"hostAddress":"other.example.test"},self.credentials)
  with self.assertRaises(ValueError): self.adapter.discover(self.device,{**self.credentials,"bridgeUrl":"http://bridge.example.test"})
  self.assertIsNone(NoRedirect().redirect_request(None,None,302,"Found",{},"https://other.example.test"))
 def test_malformed_auth_unreachable_timeout_and_verification(self):
  for mode,exception in [("malformed",ValueError),("authentication",PermissionError),("unreachable",WindowsTransportError),("failure",WindowsTransportError)]:
   with self.subTest(mode=mode):
    with self.assertRaises(exception): WindowsHealthAdapter(FakeWindowsTransport(mode)).discover(self.device,self.credentials)
  unknown=WindowsHealthAdapter(FakeWindowsTransport("timeout")).verify("collect_health",{},self.device,self.credentials);self.assertEqual(unknown["state"],"unknown")
  failed=WindowsHealthAdapter(FakeWindowsTransport("verify_failed")).verify("get_disk",{"drive":"C:"},self.device,self.credentials);self.assertEqual(failed["state"],"failed")
 def test_lifecycle_policy_tenant_audit_and_idempotency_contract(self):
  result=run_lifecycle(self.payload(),self.adapter);self.assertEqual(result["status"],"verified");self.assertEqual(result["plan"]["adapter"],"windows_https");self.assertEqual(result["audit"]["organizationId"],"org-windows-a");self.assertEqual(result["audit"]["correlationId"],"windows-correlation")
  approval=self.payload(policy={"risk":"low","enabled":True,"mode":"approval_required"});self.assertEqual(run_lifecycle(approval,self.adapter)["status"],"approval_required");approval["executionAuthorized"]=True;self.assertEqual(run_lifecycle(approval,self.adapter)["status"],"verified")
  with self.assertRaises(PermissionError): run_lifecycle(self.payload(policy={"risk":"low","enabled":False}),self.adapter)
  with self.assertRaises(ValueError): run_lifecycle(self.payload(authorization={"organizationId":"","userId":"user-a","permissions":["devices:read"]}),self.adapter)

class FakeNetworkTransport:
 def __init__(self,status=401,error=None): self.status=status;self.error=error;self.calls=[]
 def request(self,host,port,addresses,headers,timeout):
  self.calls.append({"host":host,"port":port,"addresses":addresses,"headers":headers,"timeout":timeout})
  if self.error: raise self.error
  return {"statusCode":self.status,"service":"fake-network"}

class NetworkAdapterTests(unittest.TestCase):
 def setUp(self):
  self.fake=FakeNetworkTransport();self.adapter=NetworkHttpsAdapter(self.fake,lambda host:[{"address":"10.20.30.40","family":2}]);self.device={"id":"network-a","hostname":"switch.example.test","hostAddress":"switch.example.test","port":443,"vendor":"cisco"}
 def test_target_and_dns_boundaries(self):
  for target in ["localhost","metadata","metadata.google.internal","host.docker.internal","127.0.0.1","169.254.169.254","224.0.0.1","::1","fe80::1","ff02::1","device.localhost"]:
   with self.subTest(target=target):
    with self.assertRaises(ValueError): validate_target({"hostAddress":target})
  with self.assertRaises(NetworkTransportError): resolve_target("switch.example.test",lambda host:[{"address":"169.254.169.254","family":2}])
  with self.assertRaises(NetworkTransportError): resolve_target("switch.example.test",lambda host:[{"address":"not-an-ip","family":2}])
  with self.assertRaises(NetworkTimeout): resolve_target("switch.example.test",lambda host:(time.sleep(.03) or []),.001)
 def test_discovery_pinned_dns_headers_and_capabilities(self):
  discovery=self.adapter.discover(self.device,{"token":"T"*16});call=self.fake.calls[0]
  self.assertEqual(discovery["vendor"],"cisco");self.assertEqual(discovery["connection"]["statusCode"],401);self.assertTrue(discovery["connection"]["reachable"]);self.assertEqual(call["addresses"],[{"address":"10.20.30.40","family":2}]);self.assertEqual(call["timeout"],8);self.assertEqual(call["headers"],{"Authorization":"Bearer "+"T"*16});self.assertFalse(discovery["capabilities"]["protocols"]["snmp"]["supported"]);self.assertEqual(discovery["capabilities"]["safeActions"],[]);self.assertNotIn("T"*16,str(discovery))
  self.assertEqual(authorization_headers({"username":"ops","password":"secret"})["Authorization"].split()[0],"Basic")
  for credential in [{"token":"x"*2049},{"token":"x","username":"ops"},{"username":"x"*257,"password":"p"},{"username":"ops"}]:
   with self.assertRaises(ValueError): authorization_headers(credential)
 def test_status_errors_and_no_network_actions(self):
  unavailable=NetworkHttpsAdapter(FakeNetworkTransport(503),self.adapter.resolver).discover(self.device,{})["connection"];self.assertFalse(unavailable["reachable"])
  with self.assertRaises(NetworkTransportError): NetworkHttpsAdapter(FakeNetworkTransport(error=NetworkTransportError("network_https_unreachable")),self.adapter.resolver).discover(self.device,{})
  unknown=NetworkHttpsAdapter(FakeNetworkTransport(error=NetworkTimeout("network_https_timeout")),self.adapter.resolver).verify("anything",{},self.device,{});self.assertEqual(unknown["state"],"unknown")
  with self.assertRaises(ValueError): self.adapter.execute("collect_health",{},self.device,{})
 def test_pinned_tls_head_redirect_timeout_and_response_guards(self):
  seen={}
  class Context:
   def wrap_socket(self,raw,server_hostname): seen["sni"]=server_hostname;return raw
  class Response:
   def __init__(self,status=401,size="0"): self.status=status;self.size=size
   def getheader(self,name): return self.size if name.lower()=="content-length" else "fake-network"
   def read(self,n): seen["read"]=n;return b""
  class Connection:
   def __init__(self,*args,**kwargs): seen["connection"]=args;seen["context"]=kwargs["context"]
   def request(self,method,path,headers): seen.update(method=method,path=path,headers=headers);self.connect()
   def getresponse(self): return Response(seen.get("status",401),seen.get("size","0"))
   def close(self): seen["closed"]=True
  def socket_factory(address,timeout): seen["address"]=address;seen["socketTimeout"]=timeout;return object()
  transport=PinnedHttpsTransport(Connection,lambda:Context(),socket_factory);result=transport.request("switch.example.test",443,[{"address":"10.20.30.40","family":2}],{},8)
  self.assertEqual(result["statusCode"],401);self.assertEqual(seen["method"],"HEAD");self.assertEqual(seen["path"],"/");self.assertEqual(seen["address"],("10.20.30.40",443));self.assertEqual(seen["sni"],"switch.example.test");self.assertEqual(seen["read"],0)
  for key,value,error in [("status",302,NetworkTransportError),("size","65537",NetworkTransportError)]:
   seen.clear();seen[key]=value
   with self.subTest(key=key):
    with self.assertRaises(error): transport.request("switch.example.test",443,[{"address":"10.20.30.40","family":2}],{},8)
  class BadContext(Context):
   def wrap_socket(self,raw,server_hostname): raise __import__("ssl").SSLError("certificate_verify_failed")
  with self.assertRaises(NetworkTransportError): PinnedHttpsTransport(Connection,lambda:BadContext(),socket_factory).request("switch.example.test",443,[{"address":"10.20.30.40","family":2}],{},8)
  def timeout_socket(address,timeout): raise __import__("socket").timeout()
  with self.assertRaises(NetworkTimeout): PinnedHttpsTransport(Connection,lambda:Context(),timeout_socket).request("switch.example.test",443,[{"address":"10.20.30.40","family":2}],{},8)
if __name__=="__main__": unittest.main()
