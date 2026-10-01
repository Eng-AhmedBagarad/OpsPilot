"""Bounded Linux SSH adapter.  It deliberately exposes no arbitrary command API."""
import base64
import hashlib
import io
import socket
from datetime import datetime, timezone

from ..actions.validation import validate

HEALTH_COMMAND = "printf 'hostname='; hostname; printf '\\nplatform='; . /etc/os-release 2>/dev/null; printf '%s' \"$PRETTY_NAME\"; printf '\\nkernel='; uname -r; printf '\\nload='; cat /proc/loadavg; printf '\\nmemory='; awk '/MemTotal|MemAvailable/ {printf \\\"%s=%s \\\", $1, $2}' /proc/meminfo; printf '\\ndisk='; df -Pk / | tail -n 1"
COMMANDS = {
    "health": HEALTH_COMMAND,
    "release": "cat /etc/os-release 2>/dev/null | head -n 12",
    "service_list": "systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | head -n 100",
    "disk": "df -Pk",
}
CAPABILITIES = {
    "discovery": True, "shellExecution": False,
    "safeActions": ["collect_health", "get_service", "get_disk", "get_events", "collect_logs", "restart_service"],
    "protocols": {"ssh": {"supported": True, "detail": "Pinned SHA-256 host key required."}},
}

class SshSecurityError(RuntimeError): pass
class SshTimeout(RuntimeError): pass

def now(): return datetime.now(timezone.utc).isoformat()
def fingerprint(raw_key): return "SHA256:" + base64.b64encode(hashlib.sha256(raw_key).digest()).decode().rstrip("=")
def redacted_error(error):
    # Never reflect transport exceptions: they can include private-key paths or connection strings.
    return "ssh_timeout" if isinstance(error, (socket.timeout, TimeoutError, SshTimeout)) else "ssh_connection_failed"

class ParamikoTransport:
    """SSH v2 transport with a pinned key check before any user authentication."""
    def __init__(self, paramiko_module=None, socket_factory=socket.create_connection):
        self.paramiko_module=paramiko_module; self.socket_factory=socket_factory
    def _paramiko(self):
        if self.paramiko_module is not None: return self.paramiko_module
        import paramiko
        return paramiko
    def _private_key(self, material):
        paramiko=self._paramiko()
        errors=[]
        for key_type in (paramiko.RSAKey, paramiko.ECDSAKey, paramiko.Ed25519Key):
            try: return key_type.from_private_key(io.StringIO(material))
            except Exception as error: errors.append(error)
        raise SshSecurityError("ssh_private_key_invalid")
    def execute(self, device, credential, command, timeout=8):
        paramiko=self._paramiko()
        host=str(device.get("hostAddress") or device.get("host_address") or device.get("hostname") or "")
        port=int(device.get("port") or 22)
        expected=str(credential.get("hostFingerprint") or "")
        username=str(credential.get("username") or "")
        private_key=credential.get("privateKey")
        if not host or not username or not isinstance(private_key, str) or not expected.startswith("SHA256:"):
            raise SshSecurityError("ssh_credentials_or_pin_invalid")
        transport=None; sock=None
        try:
            sock=self.socket_factory((host, port), timeout=timeout)
            transport=paramiko.Transport(sock); transport.start_client(timeout=timeout)
            if fingerprint(transport.get_remote_server_key().asbytes()) != expected:
                raise SshSecurityError("ssh_host_key_mismatch")
            transport.auth_publickey(username, self._private_key(private_key))
            channel=transport.open_session(timeout=timeout); channel.settimeout(timeout); channel.exec_command(command)
            stdout=channel.makefile("rb", -1).read(1048577)
            stderr=channel.makefile_stderr("rb", -1).read(65537)
            if len(stdout)>1048576 or len(stderr)>65536: raise RuntimeError("ssh_output_limit")
            status=channel.recv_exit_status()
            if status != 0: raise RuntimeError("ssh_command_failed")
            return stdout.decode("utf-8", "replace")
        except (socket.timeout, TimeoutError) as error: raise SshTimeout("ssh_timeout") from error
        finally:
            if transport: transport.close()
            elif sock: sock.close()

def parse_health(raw):
    values={}
    for line in raw.splitlines():
        if "=" in line:
            key,value=line.split("=",1); values[key]=value
    memory=dict(item.split("=",1) for item in values.get("memory","").split() if "=" in item)
    disk=values.get("disk","").split()
    return {"host":values.get("hostname"),"platform":values.get("platform") or "Linux","kernel":values.get("kernel"),"loadAverage":[float(x) for x in values.get("load","").split()[:3] if x.replace(".","",1).isdigit()],"memoryTotalKb":int(memory.get("MemTotal",0) or 0) or None,"memoryAvailableKb":int(memory.get("MemAvailable",0) or 0) or None,"rootFilesystem":{"sizeKb":int(disk[1]) if len(disk)>1 and disk[1].isdigit() else None,"usedKb":int(disk[2]) if len(disk)>2 and disk[2].isdigit() else None,"availableKb":int(disk[3]) if len(disk)>3 and disk[3].isdigit() else None,"usedPercent":int(disk[4].rstrip("%")) if len(disk)>4 and disk[4].rstrip("%").isdigit() else None}}

class LinuxSshAdapter:
    id="linux_ssh"
    def __init__(self, transport=None): self.transport=transport or ParamikoTransport()
    def capabilities(self): return {**CAPABILITIES}
    def _run(self, device, credentials, command): return self.transport.execute(device, credentials, command, timeout=8)
    def validate_action(self, action, discovered=None):
        if action.id not in self.capabilities()["safeActions"]: raise ValueError("action_unsupported_by_linux")
        if discovered and action.id not in discovered.get("capabilities",{}).get("safeActions",[]): raise ValueError("action_unsupported_by_discovery")
        return True
    def discover(self, device, credentials):
        health=parse_health(self._run(device, credentials, COMMANDS["health"]))
        release=self._run(device, credentials, COMMANDS["release"])[:2048]
        return {"platform":"Linux","vendor":"Unknown","model":"Unknown","os":health,"release":release,"capabilities":self.capabilities(),"observedAt":now()}
    def execute(self, action_id, parameters, device, credentials):
        action=validate(action_id,"linux",parameters); self.validate_action(action)
        if action_id=="collect_health": return self.health(device,credentials)
        if action_id=="get_disk": return self.disk(device,credentials)
        if action_id in {"get_events","collect_logs"}: return self.events(device,credentials,parameters)
        if action_id=="get_service": return self.service(device,credentials,parameters)
        if action_id=="restart_service": return {"accepted":True,"actionId":action_id,"evidence":{"source":"python-linux-ssh","commandClass":"restart_service"},"stdout":self._run(device,credentials,"systemctl restart -- " + parameters["serviceName"])}
        raise ValueError("action_unsupported_by_linux")
    def health(self, device, credentials):
        value=parse_health(self._run(device,credentials,COMMANDS["health"])); total=value["memoryTotalKb"] or 0; available=value["memoryAvailableKb"] or 0; disk=value["rootFilesystem"]["usedPercent"]
        return {"status":"online","observedAt":now(),**value,"metrics":{"memory_percent":(1-available/total)*100 if total else None,"disk_free_percent":100-disk if disk is not None else None},"evidence":{"source":"python-linux-ssh","fresh":True}}
    def disk(self, device, credentials):
        lines=self._run(device,credentials,COMMANDS["disk"]).splitlines()[1:101]
        return {"filesystems":[{"filesystem":p[0],"sizeKb":int(p[1]),"usedKb":int(p[2]),"availableKb":int(p[3]),"usedPercent":int(p[4].rstrip("%")),"mount":" ".join(p[5:])} for line in lines if len((p:=line.split()))>=6]}
    def service(self, device, credentials, parameters):
        raw=self._run(device,credentials,"systemctl show --no-pager --property=Id,ActiveState,SubState,UnitFileState -- " + parameters["serviceName"])
        return dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
    def events(self, device, credentials, parameters):
        limit=parameters.get("limit",25); raw=self._run(device,credentials,f"journalctl --no-pager -n {limit} -o short-iso 2>/dev/null")
        return {"items":[{"message":line} for line in raw.splitlines() if line],"source":"journalctl"}
    def verify(self, action_id, parameters, device, credentials):
        try:
            if action_id in {"restart_service","get_service"}:
                evidence=self.service(device,credentials,parameters); passed=action_id=="get_service" or evidence.get("ActiveState")=="active"
            elif action_id=="get_disk": evidence=self.disk(device,credentials); passed=bool(evidence["filesystems"])
            elif action_id in {"get_events","collect_logs"}: evidence=self.events(device,credentials,parameters); passed=isinstance(evidence["items"],list)
            else: evidence=self.health(device,credentials); passed=evidence["status"]=="online"
            return {"supported":True,"passed":passed,"state":"verified" if passed else "failed","reason":"fresh_post_action_evidence" if passed else "postcondition_failed","evidence":evidence,"collectedAt":now()}
        except SshTimeout: return {"supported":False,"passed":False,"state":"unknown","reason":"ssh_timeout","evidence":{"source":"python-linux-ssh"},"collectedAt":now()}
