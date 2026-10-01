from ..actions.validation import validate
from ..authorization import authorize
from ..policy import evaluate
from ..adapters import adapter
from ..verification import requirement

def run(payload, target_override=None):
    action=validate(payload.get("actionId"),payload.get("deviceType"),payload.get("parameters"))
    authorize(payload.get("authorization"),action)
    mode=evaluate(action,payload.get("policies",payload.get("policy")),payload.get("deviceStatus"))
    target=target_override or adapter(payload["deviceType"])
    audit={"organizationId":payload["authorization"]["organizationId"],"correlationId":payload["correlationId"],"action":"automation.lifecycle"}
    lifecycle=["DISCOVER","PLAN","POLICY_CHECK"]
    device=payload.get("device") or {}; credentials=payload.get("credentials") or {}
    discovery=target.discover(device, credentials) if payload["deviceType"] in {"linux","windows"} else target.discover(device)
    target.validate_action(action,discovery) if hasattr(target,"validate_action") else None
    plan={"actionId":action.id,"risk":action.risk.value,"adapter":target.id,"verificationRequirement":requirement(action.id)}
    if mode=="rejected": return {"contractVersion":"v1","status":"rejected","lifecycle":lifecycle+["FAILED"],"discovery":discovery,"plan":plan,"audit":{**audit,"outcome":"rejected"}}
    if mode=="approval_required" and not payload.get("executionAuthorized"):
        return {"contractVersion":"v1","status":"approval_required","lifecycle":lifecycle+["APPROVAL"],"discovery":discovery,"plan":plan,"audit":{**audit,"outcome":"approval_required"}}
    lifecycle.append("AUTO_APPROVAL" if mode=="automatic" else "APPROVAL")
    lifecycle.append("EXECUTE"); mode_value=(payload.get("simulator") or {}).get("mode","success")
    try: execution=target.execute(action.id,payload["parameters"],device,credentials) if payload["deviceType"] in {"linux","windows"} else target.execute(action.id,payload["parameters"],mode_value)
    except RuntimeError as error: return {"contractVersion":"v1","status":"failed","lifecycle":lifecycle+["FAILED"],"discovery":discovery,"plan":plan,"execution":{"accepted":False,"error":str(error)},"audit":{**audit,"outcome":"failed"}}
    lifecycle.append("VERIFY"); verification=target.verify(action.id,payload["parameters"],device,credentials) if payload["deviceType"] in {"linux","windows"} else target.verify(action.id,payload["parameters"],mode_value)
    status="verified" if verification["supported"] and verification["passed"] else "unknown" if not verification["supported"] else "failed"
    return {"contractVersion":"v1","status":status,"lifecycle":lifecycle+[status.upper()],"discovery":discovery,"plan":plan,"execution":execution,"verification":verification,"audit":{**audit,"outcome":status}}
