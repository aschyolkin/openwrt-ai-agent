"""Read-only diagnostics for the R76S network."""
from __future__ import annotations

import subprocess
from time import monotonic

from .. import health_check
from ..errors import AgentError
from ..registry import tool
from ..router_overview import router_snapshot
from . import netshift_singbox, network, service_health
from .common import DOMAIN_PATTERN, EMPTY_OBJECT, dns_query, is_fakeip, normalize_domain, process_running

_DOMAIN = {"type": "object", "properties": {
    "domain": {"type": "string", "pattern": DOMAIN_PATTERN, "maxLength": 253},
}, "additionalProperties": False}


@tool(
    name="tunnel_health", parameters=EMPTY_OBJECT,
    network_side_effect="diagnostic_packets",
    description="Проверить handshake и счётчики wg_apt2, wg_awg и wg_awg2, выполнить ping Щёкино.",
)
def tunnel_health(context, arguments: dict) -> dict:
    try:
        interfaces = network.net_interfaces_status(context, {})["interfaces"]
    except (OSError, AgentError):
        interfaces = []
    tunnels = _tunnels(context, interfaces)
    try:
        reachable = health_check.r3s_reachable()
    except (OSError, subprocess.SubprocessError):
        reachable = None
    return {
        "tunnels": tunnels, "r3s_ping": reachable,
        "stale_after_seconds": health_check.TUNNEL_STALE_SECONDS,
        "note": "Статус UP определяй только по netifd_up. Он независим от handshake. Счётчики накопительные. Свежий handshake не подтверждает доступность сервиса.",
    }


def _tunnels(context, interfaces) -> dict:
    up = {item["interface"]: item["up"] for item in interfaces or []}
    previous = getattr(context, "_tunnel_sample", None)
    tunnels = {}
    samples = {}
    for name, handshake in health_check.tunnel_snapshot().items():
        device = network.net_device_stats(context, {"interface": name})
        stats = device.get("statistics") or {}
        samples[name] = (monotonic(), stats)
        delta = None
        if isinstance(previous, dict) and name in previous:
            stamp, before = previous[name]
            if stats and before:
                delta = {
                    "interval_seconds": round(samples[name][0] - stamp, 3),
                    "counters": {
                        key: value - before[key] for key, value in stats.items()
                        if value is not None and before.get(key) is not None and value >= before[key]
                    },
                }
        tunnels[name] = {
            "netifd_up": up.get(name), "delta": delta,
            "handshake": handshake, "exists": device["exists"],
            "operstate": device.get("operstate"), "statistics": device.get("statistics"),
        }
    context._tunnel_sample = samples
    return tunnels


def _dns_stage(answer: dict) -> dict:
    addresses = answer["addresses"]
    if not answer["ok"]:
        status = "unavailable" if answer.get("error") or answer.get("returncode") else "no_a_record"
    elif all(address in {"0.0.0.0", "127.0.0.1"} for address in addresses):
        status = "sinkhole"
    elif any(is_fakeip(address) for address in addresses):
        status = "fakeip"
    else:
        status = "resolved"
    return {"status": status, "address_count": len(addresses), "error": answer.get("error")}


def _dns_chain(context, domain: str, direct: dict) -> dict:
    adguard = _dns_stage(dns_query(context, domain, "10.110.112.1", 53))
    singbox = _dns_stage(direct)
    return {
        "domain": domain, "adguard": adguard, "singbox_direct": singbox,
        "possible_filtering": adguard["status"] == "sinkhole" and singbox["status"] in {"resolved", "fakeip"},
        "note": "Проверены только A-записи. Ответ из кэша не подтверждает доступность DoH.",
    }


@tool(
    name="dns_chain_health", parameters=_DOMAIN, sensitivity="medium",
    network_side_effect="diagnostic_dns_queries",
    description="Сравнить ответы AdGuard Home, sing-box и dnsmasq на порту 5353 для домена (по умолчанию example.org), отличить fake-IP от фильтрации.",
)
def dns_chain_health(context, arguments: dict) -> dict:
    domain = normalize_domain(arguments.get("domain", "example.org"))
    result = _dns_chain(context, domain, dns_query(context, domain, "127.0.0.42", 53))
    result["dnsmasq_local_5353"] = _dns_stage(dns_query(context, domain, "127.0.0.1", 5353))
    return result


def _observed_routes(context, domain: str) -> list | None:
    try:
        payload = netshift_singbox._clash_request(context, "GET", "/connections")
    except (AgentError, OSError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("connections"), list):
        return None
    routes = []
    for item in payload["connections"]:
        if not isinstance(item, dict) or not isinstance(item.get("metadata"), dict):
            continue
        host = str(item["metadata"].get("host", "")).lower().rstrip(".")
        if host == domain:
            chains = item.get("chains")
            routes.append({
                "inbound_type": str(item["metadata"].get("type") or "")[:64] or None,
                "chains": [name[:128] for name in chains[:8] if isinstance(name, str)] if isinstance(chains, list) else [],
            })
            if len(routes) == 5:
                break
    return routes


@tool(
    name="routing_explain", parameters={**_DOMAIN, "required": ["domain"]}, sensitivity="medium",
    network_side_effect="diagnostic_dns_and_local_api_reads",
    description="Объяснить маршрут домена по DNS, ручным спискам NetShift, TProxy и текущим соединениям Clash.",
)
def routing_explain(context, arguments: dict) -> dict:
    domain = normalize_domain(arguments["domain"])
    routing = netshift_singbox.netshift_check_domain_routing(context, {"domain": domain})
    routes = _observed_routes(context, domain)
    sections = routing["manual_list_matching_sections"]
    selectors = {}
    if sections:
        try:
            available = netshift_singbox._selectors(context)
            selectors = {
                name: available[name].get("now")
                for section in sections for name in (section, f"{section}-out") if name in available
            }
        except (AgentError, OSError):
            selectors = None
    firewall = service_health._firewall_interception_active(context)
    return {
        "domain": domain,
        "dns": _dns_chain(context, domain, routing["singbox_dns"]),
        "configured_direct_interfaces": netshift_singbox.direct_bindings(),
        "manual_list_matching_sections": sections, "matching_selectors": selectors,
        "community_list_matching_not_introspected": True,
        "singbox_process": process_running("sing-box"),
        "global_tproxy_active": firewall["active"] if firewall["checked"] else None,
        "active_traffic_observed": bool(routes) if routes is not None else None,
        "observed_chains": routes,
        "note": "Совпадение списка и fake-IP не доказывают выбор выхода. Нет соединений - маршрут не подтверждён.",
    }


@tool(
    name="router_health", parameters=EMPTY_OBJECT, sensitivity="medium",
    description="Сводка ресурсов, интерфейсов, туннелей, служб procd и недавних событий без активных проб.",
)
def router_health(context, arguments: dict) -> dict:
    snapshot = router_snapshot(context)
    return {**snapshot, "tunnels": _tunnels(context, snapshot["interfaces"])}
