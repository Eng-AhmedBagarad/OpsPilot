ADAPTERS={"windows":"windows_https","linux":"linux_ssh","network":"network_https","cloud":"cloud_api","simulator":"simulator"}
def select(device_type):
    if device_type not in ADAPTERS: raise ValueError("adapter_unsupported")
    return ADAPTERS[device_type]
def adapter(device_type):
    if device_type=="simulator":
        from .simulator import SimulatorAdapter
        return SimulatorAdapter()
    if device_type=="linux":
        from .linux import LinuxSshAdapter
        return LinuxSshAdapter()
    if device_type=="windows":
        from .windows import WindowsHealthAdapter
        return WindowsHealthAdapter()
    if device_type=="network":
        from .network import NetworkHttpsAdapter
        return NetworkHttpsAdapter()
    raise ValueError("adapter_execution_not_migrated")
