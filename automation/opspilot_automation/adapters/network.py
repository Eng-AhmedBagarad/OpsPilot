"""Bounded vendor-neutral HTTPS reachability adapter; no vendor APIs or command execution."""
import http.client
import ipaddress
import socket
import ssl
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone

INTERNAL_HOSTS={"localhost","metadata","metadata.google.internal","instance-data","host.docker.internal","postgres","n8n","bridge","opspilot-postgres","opspilot-n8n","opspilot-bridge"}
VENDORS=("cisco","juniper","arista","mikrotik","aruba","hpe","fortinet","palo_alto","sophos","ubiquiti","huawei","dell","extreme","checkpoint","sonicwall")
CAPABILITIES={"discovery":True,"shellExecution":False,"safeActions":[],"protocols":{"https_rest":{"supported":True,"detail":"Generic HTTPS reachability only; vendor API inventory is not implemented."},"ssh":{"supported":False,"detail":"Network SSH command adapters are not implemented."},"snmp":{"supported":False,"detail":"SNMP protocol module is not implemented."},"netconf":{"supported":False,"detail":"NETCONF protocol module is not implemented."},"icmp":{"supported":False,"detail":"ICMP is not implemented."}},"vendors":{vendor:{"supported":False,"detail":"Vendor profile is registered; protocol operations are not implemented."} for vendor in VENDORS}}

class NetworkTransportError(RuntimeError): pass
class NetworkTimeout(NetworkTransportError): pass

def now(): return datetime.now(timezone.utc).isoformat()
def is_forbidden_address(address):
    try: value=ipaddress.ip_address(address)
    except ValueError: return True
    if isinstance(value,ipaddress.IPv4Address):
        a,b,c,d=map(int,str(value).split("."))
        return a==0 or a==127 or (a==169 and b==254) or a>=224 or (a,b,c,d)==(100,100,100,200) or (a,b,c,d)==(192,0,0,192)
    return value in {ipaddress.IPv6Address("::"),ipaddress.IPv6Address("::1"),ipaddress.IPv6Address("fd00:ec2::254")} or value.ipv4_mapped is not None or value.is_link_local or value.is_multicast

def validate_target(device):
    host=str(device.get("hostAddress") or device.get("host_address") or device.get("hostname") or "").strip("[]").lower()
    literal=_is_ip(host)
    hostname=bool(re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",host))
    if not host or len(host)>253 or any(char in host for char in " /@?#%") or host in INTERNAL_HOSTS or host.endswith(".localhost") or (literal and is_forbidden_address(host)) or (not literal and not hostname): raise ValueError("network_target_invalid")
    return host

def default_resolver(host):
    return [{"address":item[4][0],"family":item[0]} for item in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)]

def resolve_target(host,resolver=default_resolver,timeout=8):
    try:
        parsed=ipaddress.ip_address(host)
        return [{"address":str(parsed),"family":socket.AF_INET6 if parsed.version==6 else socket.AF_INET}]
    except ValueError: pass
    executor=ThreadPoolExecutor(max_workers=1)
    try: addresses=executor.submit(resolver,host).result(timeout=timeout)
    except FutureTimeout as error: raise NetworkTimeout("network_dns_timeout") from error
    finally: executor.shutdown(wait=False,cancel_futures=True)
    if not isinstance(addresses,list) or not addresses: raise NetworkTransportError("network_dns_invalid")
    normalized=[]
    for item in addresses:
        if not isinstance(item,dict) or not isinstance(item.get("address"),str): raise NetworkTransportError("network_dns_invalid")
        try: address=ipaddress.ip_address(item["address"])
        except ValueError as error: raise NetworkTransportError("network_dns_invalid") from error
        family=socket.AF_INET6 if address.version==6 else socket.AF_INET
        if item.get("family")!=family or is_forbidden_address(str(address)): raise NetworkTransportError("network_dns_prohibited")
        normalized.append({"address":str(address),"family":family})
    return normalized

def authorization_headers(credentials):
    credentials=credentials or {}
    if not isinstance(credentials,dict): raise ValueError("network_credentials_invalid")
    username,password,token=credentials.get("username"),credentials.get("password"),credentials.get("token")
    if token is not None:
        if username is not None or password is not None or not isinstance(token,str) or not 1<=len(token)<=2048: raise ValueError("network_credentials_invalid")
        return {"Authorization":"Bearer "+token}
    if username is None and password is None: return {}
    if not isinstance(username,str) or not isinstance(password,str) or not 1<=len(username)<=256 or not 1<=len(password)<=2048: raise ValueError("network_credentials_invalid")
    import base64
    return {"Authorization":"Basic "+base64.b64encode((username+":"+password).encode()).decode()}

class PinnedHttpsTransport:
    def __init__(self,connection_factory=http.client.HTTPSConnection,context_factory=ssl.create_default_context,socket_factory=socket.create_connection): self.connection_factory=connection_factory; self.context_factory=context_factory; self.socket_factory=socket_factory
    def request(self,host,port,addresses,headers,timeout):
        address=addresses[0]["address"]
        context=self.context_factory()
        connection=self.connection_factory(host,port,timeout=timeout,context=context)
        def connect():
            raw=self.socket_factory((address,port),timeout=timeout)
            connection.sock=context.wrap_socket(raw,server_hostname=host)
        connection.connect=connect
        try:
            connection.request("HEAD","/",headers=headers)
            response=connection.getresponse()
            if 300<=response.status<400: raise NetworkTransportError("network_https_redirect_rejected")
            size=response.getheader("content-length")
            if size is not None and (not str(size).isdigit() or int(size)>65536): raise NetworkTransportError("network_https_response_invalid")
            response.read(0)
            return {"statusCode":response.status,"service":response.getheader("server")}
        except socket.timeout as error: raise NetworkTimeout("network_https_timeout") from error
        except (OSError,ssl.SSLError,http.client.HTTPException) as error: raise NetworkTransportError("network_https_unreachable") from error
        finally:
            connection.close()

def _is_ip(host):
    try: ipaddress.ip_address(host); return True
    except ValueError: return False

class NetworkHttpsAdapter:
    id="network_https"
    def __init__(self,transport=None,resolver=default_resolver): self.transport=transport or PinnedHttpsTransport(); self.resolver=resolver
    def capabilities(self): return {**CAPABILITIES,"protocols":dict(CAPABILITIES["protocols"]),"vendors":dict(CAPABILITIES["vendors"]),"safeActions":[]}
    def probe(self,device,credentials):
        host=validate_target(device); port=device.get("port") or 443
        if not isinstance(port,int) or not 1<=port<=65535: raise ValueError("network_port_invalid")
        addresses=resolve_target(host,self.resolver,8); headers=authorization_headers(credentials)
        result=self.transport.request(host,port,addresses,headers,8)
        if not isinstance(result,dict) or not isinstance(result.get("statusCode"),int): raise NetworkTransportError("network_https_response_invalid")
        return {"reachable":result["statusCode"]<500,"statusCode":result["statusCode"],"service":result.get("service"),"host":host,"addresses":[item["address"] for item in addresses],"checkedAt":now()}
    def discover(self,device,credentials):
        probe=self.probe(device,credentials); vendor=str(device.get("vendor") or "unknown").lower()
        return {"platform":"Network Device","vendor":vendor if vendor in VENDORS else "unknown","model":None,"capabilities":self.capabilities(),"note":"Only HTTPS reachability is implemented for network devices.","connection":probe,"observedAt":probe["checkedAt"]}
    def validate_action(self,action,discovered=None): raise ValueError("action_unsupported_by_network")
    def execute(self,action_id,parameters,device,credentials): raise ValueError("action_unsupported_by_network")
    def verify(self,action_id,parameters,device,credentials):
        try:
            evidence=self.probe(device,credentials); passed=evidence["reachable"]
            return {"supported":True,"passed":passed,"state":"verified" if passed else "failed","reason":"fresh_https_reachability" if passed else "https_status_unreachable","evidence":evidence,"collectedAt":now()}
        except NetworkTimeout: return {"supported":False,"passed":False,"state":"unknown","reason":"network_https_timeout","evidence":{"source":"python-network-https"},"collectedAt":now()}
