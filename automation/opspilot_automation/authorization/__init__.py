def authorize(context, action):
    if not isinstance(context,dict) or not context.get("organizationId") or not context.get("userId") or not isinstance(context.get("permissions"),list): raise ValueError("authorization_context_invalid")
    permissions=set(context["permissions"])
    if "*" not in permissions and not action.permissions <= permissions: raise PermissionError("authorization_denied")

def authorize_discovery(context):
    if not isinstance(context,dict) or not context.get("organizationId") or not context.get("userId") or not isinstance(context.get("permissions"),list): raise ValueError("authorization_context_invalid")
    if "*" not in set(context["permissions"]) and "devices:read" not in set(context["permissions"]): raise PermissionError("authorization_denied")
