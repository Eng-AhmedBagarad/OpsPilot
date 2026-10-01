def requirement(action_id):
    return "service_active" if action_id=="restart_service" else "fresh_evidence"
