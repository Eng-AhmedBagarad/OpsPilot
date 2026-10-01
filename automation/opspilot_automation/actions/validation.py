import re
from . import ACTIONS

SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
def validate(action_id, device_type, parameters):
    action=ACTIONS.get(action_id)
    if not action or not action.enabled: raise ValueError("action_not_allowed")
    if device_type not in action.device_types: raise ValueError("action_device_incompatible")
    if not isinstance(parameters,dict) or len(str(parameters))>4096: raise ValueError("parameters_invalid")
    keys=set(parameters)
    if not action.required <= keys or not keys <= action.required|action.optional: raise ValueError("parameters_invalid")
    if "serviceName" in parameters and (not isinstance(parameters["serviceName"],str) or not SERVICE.fullmatch(parameters["serviceName"])): raise ValueError("parameters_invalid")
    if "drive" in parameters and (not isinstance(parameters["drive"],str) or not re.fullmatch(r"[A-Za-z]:?|/",parameters["drive"])): raise ValueError("parameters_invalid")
    if "log" in parameters and parameters["log"] not in {"System","Application","journal"}: raise ValueError("parameters_invalid")
    if "limit" in parameters and (not isinstance(parameters["limit"],int) or not 1<=parameters["limit"]<=100): raise ValueError("parameters_invalid")
    return action
