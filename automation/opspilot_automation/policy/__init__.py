from ..risk import Risk
def evaluate(action, policies, device_status):
    if isinstance(policies,dict): policies=[policies]
    policy=next((item for item in policies if isinstance(item,dict) and item.get("risk")==action.risk.value and item.get("enabled") is True),None)
    if not policy: raise PermissionError("policy_denied")
    if action.risk is Risk.DESTRUCTIVE: return "rejected"
    if action.risk is Risk.HIGH: return "approval_required"
    if action.risk is Risk.LOW and policy.get("mode")=="automatic": return "automatic"
    conditions=policy.get("conditions") or {}
    if action.risk is Risk.MEDIUM and policy.get("mode")=="policy_controlled" and action.id in conditions.get("allowedActions",[]) and (not conditions.get("requireHealthyDevice") or device_status=="online"): return "automatic"
    return "approval_required"
