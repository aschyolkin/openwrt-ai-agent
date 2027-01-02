from __future__ import annotations

import re
import subprocess
import time
from copy import deepcopy
from datetime import datetime, timedelta

from .errors import AgentError
from .log_monitor import collect_logread, prepare_candidates
from .redaction import redact_log_network_data


OVERVIEW_QUESTION = re.compile(
    r"(?:(?:расскажи|скажи|покажи|проверь)\s*,?\s+)?"
    r"(?:как дела(?: на роутере| у роутера)?|как там роутер|"
    r"как (?:себя чувствует|работает) роутер|"
    r"(?:общий )?статус роутера|(?:общее )?состояние роутера|"
    r"вс[её] (?:ли )?(?:в порядке|(?:нормально|хорошо|исправно)(?: работает)?|работает)"
    r"(?: на роутере| с роутером)?)[?!.]*",
    re.IGNORECASE,
)
_LOG_HEADER = re.compile(
    r"^(?P<when>\w+ \w+\s+\d+ \d\d:\d\d:\d\d \d{4})\s+"
    r"(?P<facility>\w+)\.(?P<level>\w+)\s+(?:\(\d+\)\s+)?"
    r"(?P<source>[\w.-]+)(?:\[\d+\])?:",
)
_LOG_HOURS = 1
_INFRASTRUCTURE_LOG_SOURCES = {"kernel", "netifd", "procd"}


def service_inventory(ubus) -> dict[str, dict[str, int]]:
    data = ubus.call("service", "list", {})
    if not isinstance(data, dict):
        raise AgentError("invalid_service_inventory", "Не удалось прочитать список служб procd")
    services = {}
    for name, service in data.items():
        if not isinstance(service, dict) or not isinstance(service.get("instances"), dict):
            continue
        instances = [item for item in service["instances"].values() if isinstance(item, dict)]
        running = sum(item.get("running") is True for item in instances)
        failed = sum(item.get("running") is False and bool(item.get("respawn")) for item in instances)
        if running or failed:
            services[name] = {"running_instances": running, "stopped_supervised_instances": failed}
    return services


def overview_logs(lines: list[str], services: dict | None, now: datetime) -> list[dict]:
    since = now - timedelta(hours=_LOG_HOURS)
    until = now + timedelta(minutes=1)
    allowed = _INFRASTRUCTURE_LOG_SOURCES | {name.casefold() for name in services or {}}
    recent = []
    headers = {}
    for line in lines:
        header = _LOG_HEADER.match(line)
        if header is None:
            continue
        source = header["source"].casefold()
        if source not in allowed and header["facility"] != "kern":
            continue
        try:
            stamp = datetime.strptime(header["when"], "%a %b %d %H:%M:%S %Y")
        except ValueError:
            continue
        if since <= stamp <= until:
            recent.append(line)
            headers[redact_log_network_data(line)] = (header, line[header.end():].strip())
    candidates, _ = prepare_candidates(recent, now, maximum=160)
    events = {}
    for line in reversed(candidates):
        header, message = headers[line]
        message = redact_log_network_data(message)[:250]
        key = (header["source"], message)
        if key not in events:
            events[key] = {
                "source": header["source"], "level": header["level"], "last_seen": header["when"],
                "message": message, "count": 0,
            }
        events[key]["count"] += 1
    return list(events.values())[:12]


def collect_overview(registry, context) -> dict:
    return registry.invoke_read_only("router_health", context, {})["data"]


_RESOURCE_TTL_SECONDS = 5


def _resources(context):
    from .tools.system import sys_resource_usage

    cached = getattr(context, "_overview_resources", None)
    now = time.monotonic()
    if isinstance(cached, tuple) and now - cached[0] < _RESOURCE_TTL_SECONDS:
        return deepcopy(cached[1]), round(now - cached[0], 2)
    data = sys_resource_usage(context, {})
    context._overview_resources = (time.monotonic(), deepcopy(data))
    return data, 0


def router_snapshot(context) -> dict:
    from .tools.network import net_interfaces_status

    snapshot = {}
    try:
        snapshot["resources"], snapshot["resources_age_seconds"] = _resources(context)
    except (AgentError, OSError):
        snapshot["resources"] = None
    try:
        snapshot["interfaces"] = [
            {key: item[key] for key in ("interface", "up", "pending", "available", "proto")}
            for item in net_interfaces_status(context, {})["interfaces"]
        ]
    except (AgentError, OSError):
        snapshot["interfaces"] = None
    try:
        snapshot["procd_services"] = service_inventory(context.ubus)
    except (AgentError, OSError):
        snapshot["procd_services"] = None
    try:
        snapshot["recent_log_events"] = overview_logs(
            collect_logread(), snapshot["procd_services"], datetime.now(),
        )
    except (OSError, RuntimeError, subprocess.SubprocessError):
        snapshot["recent_log_events"] = None
    snapshot["log_window_hours"] = _LOG_HOURS
    return snapshot
