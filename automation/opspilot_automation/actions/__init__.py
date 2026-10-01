from dataclasses import dataclass
from ..risk import Risk

@dataclass(frozen=True)
class Action:
    id: str
    risk: Risk
    device_types: frozenset[str]
    permissions: frozenset[str]
    required: frozenset[str]
    optional: frozenset[str] = frozenset()
    enabled: bool = True

ACTIONS = {
 "collect_health": Action("collect_health",Risk.LOW,frozenset({"simulator","linux","windows"}),frozenset({"devices:read"}),frozenset()),
 "get_service": Action("get_service",Risk.LOW,frozenset({"simulator","linux","windows"}),frozenset({"devices:read"}),frozenset({"serviceName"})),
 "get_disk": Action("get_disk",Risk.LOW,frozenset({"simulator","linux","windows"}),frozenset({"devices:read"}),frozenset({"drive"})),
 "get_events": Action("get_events",Risk.LOW,frozenset({"simulator","linux","windows"}),frozenset({"devices:read"}),frozenset({"log"}),frozenset({"limit"})),
 "collect_logs": Action("collect_logs",Risk.MEDIUM,frozenset({"simulator","linux"}),frozenset({"operations:propose"}),frozenset(),frozenset({"limit"})),
 "restart_service": Action("restart_service",Risk.HIGH,frozenset({"simulator","linux"}),frozenset({"operations:propose","approvals:decide"}),frozenset({"serviceName"})),
 "backup_configuration": Action("backup_configuration",Risk.DESTRUCTIVE,frozenset(),frozenset({"operations:propose"}),frozenset(),enabled=False),
}
