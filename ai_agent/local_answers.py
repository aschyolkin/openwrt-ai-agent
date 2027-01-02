"""Exact standalone readings that need no external model."""
from __future__ import annotations

import re

from .router_overview import OVERVIEW_QUESTION, collect_overview


def local_answer(message, registry, context):
    text = " ".join(message.casefold().split()).rstrip("?.!")
    if OVERVIEW_QUESTION.fullmatch(text):
        return format_overview(collect_overview(registry, context))
    domain = re.fullmatch(r"(проверь dns|через что ид[её]т|проверь маршрут) ([a-z0-9.-]+[.][a-z]+)", text)
    if domain:
        dns = domain[1] == "проверь dns"
        tool = "dns_chain_health" if dns else "routing_explain"
        result = registry.invoke_read_only(tool, context, {"domain": domain[2]})["data"]
        return format_domain(result, dns)
    handshake = re.fullmatch(r"какой handshake у (wg_apt2|wg_awg2?)", text)
    if handshake or text in {"что с туннелем до щёкино", "что с туннелем до щекино", "работает ли туннель до щёкино"}:
        data = registry.invoke_read_only("tunnel_health", context, {})["data"]
        iface = handshake[1] if handshake else "wg_apt2"
        return _format_tunnel(data, iface)
    node = re.fullmatch(r"какая нода активна в (ai_section|main)", text)
    if node:
        data = registry.invoke_read_only("singbox_active_proxies", context, {})["data"]
        return _format_node(data, node[1] + "-out")
    if text not in ("какая температура", "какая температура cpu", "какая температура роутера",
                    "сколько свободной памяти", "uptime", "какой uptime"):
        return None
    data = registry.invoke_read_only("sys_resource_usage", context, {})["data"]
    return _format_resource(data, text)


def _format_tunnel(data: dict, iface: str) -> str:
    tunnel = data["tunnels"][iface]
    up = {True: "UP", False: "DOWN", None: "нет данных"}[tunnel["netifd_up"]]
    hs = tunnel["handshake"]
    status = {"interface_missing": "нет интерфейса", "collector_error": "нет данных о пирах",
              "never_connected": "нет handshake"}.get(hs["status"], f"handshake {hs['age_seconds']} с назад")
    answer = f"{iface} - {up}, {status}."
    if iface == "wg_apt2":
        ping = {True: "ответил", False: "не ответил", None: "не проверен"}[data["r3s_ping"]]
        stats = tunnel.get("statistics") or {}
        answer += f" R3S на ping {ping}."
        if stats.get("rx_bytes") is not None:
            answer += f" RX {stats['rx_bytes']} байт."
    return answer


def _format_node(data: dict, name: str) -> str:
    for selector in data["selectors"]:
        if selector["name"] == name and selector.get("active"):
            return f"{name} выбрал {selector['active']}. Трафик не проверен."
    bound = data.get("configured_direct_interfaces", {}).get(name)
    if bound:
        return f"{name} настроен через {bound}, без выбора ноды."
    return f"Нет данных об активном выходе {name}."


def _available_mib(resources: dict) -> float | None:
    fields = resources["memory"].get("MemAvailable", "").split()
    if not fields or not fields[0].isdigit():
        return None
    return int(fields[0]) / 1024


def _format_resource(data: dict, text: str) -> str:
    if "температур" in text:
        zones = data["cpu_temperatures_celsius"]
        cpu = [x for x in zones if re.search("cpu|core|package", x["zone"], re.I)]
        if not zones:
            return "Датчики недоступны."
        peak = max(x["celsius"] for x in cpu or zones)
        return f"CPU до {peak} °C." if cpu else f"Максимум по датчикам {peak} °C."
    if "памяти" in text:
        available = _available_mib(data)
        if available is not None:
            return f"Доступно {available:.0f} МиБ памяти."
        return "Нет показаний MemAvailable."
    if data.get("uptime_seconds") is None:
        return "Время работы недоступно."
    minutes = int(data["uptime_seconds"] // 60)
    return f"Без перезагрузки {minutes // 1440} д {minutes // 60 % 24} ч {minutes % 60} мин."


def scoped_prompt(prompt, names):
    if "[tools:" not in prompt:
        return prompt
    base, *sections = re.split(r"(?m)^\[tools:([^\]]+)\]\n", prompt)
    allowed = set(names) if names is not None else None
    selected = "".join(
        body for keys, body in zip(sections[::2], sections[1::2])
        if allowed is None or not allowed.isdisjoint(keys.split(","))
    )
    return base + selected + (
        "\nИтог для чата: максимум 3 короткие строки, до 40 слов. Только запрошенные факты. "
        "Без заголовков, таблиц, повторов и служебных полей. Исключения: явный запрос подробностей, "
        "планы, риски, подтверждения и откат."
    )


def format_domain(result, dns_only):
    dns = result if dns_only else result["dns"]
    labels = {"resolved": "есть A-запись", "fakeip": "Fake-IP", "unavailable": "сбой запроса",
              "no_a_record": "нет A-записи", "sinkhole": "возможная блокировка"}
    groups = {}
    for key, name in (("adguard", "AdGuard"), ("singbox_direct", "sing-box"), ("dnsmasq_local_5353", "dnsmasq")):
        if key in dns:
            groups.setdefault(dns[key]["status"], []).append(name)
    summary = ", ".join(f"{'/'.join(names)} - {labels[status]}" for status, names in groups.items())
    domain = result["domain"]
    if dns_only:
        return f"{domain}: {summary}."
    firewall = {True: "активен", False: "не обнаружен", None: "не проверен"}
    routes = result["observed_chains"]
    clients = [x for x in routes or [] if (x["inbound_type"] or "").lower().startswith("tproxy") and x["chains"]]
    if clients:
        chains = dict.fromkeys(" / ".join(x["chains"]) for x in clients)
        return f"{domain} через TProxy: " + ", ".join(chains) + "."
    reason = "Clash API недоступен" if routes is None else "нет цепочки TProxy в выборке"
    facts = [summary, "TProxy " + firewall[result["global_tproxy_active"]]]
    if result["manual_list_matching_sections"]:
        facts.append("ручные списки " + ", ".join(result["manual_list_matching_sections"]))
    return f"{domain}: выход не подтверждён, {reason}. " + ", ".join(filter(None, facts)) + "."


def _resource_summary(resources: dict | None) -> str:
    if not resources:
        return "ресурсы недоступны."
    disk = resources["storage"]
    metrics = [f"overlay {disk['used']/2**20:.0f} из {disk['total']/2**20:.0f} МиБ"]
    available = _available_mib(resources)
    if available is not None:
        metrics.append(f"доступно {available:.0f} МиБ ОЗУ")
    temps = [x["celsius"] for x in resources["cpu_temperatures_celsius"]]
    if temps:
        metrics.append(f"до {max(temps)} °C")
    if resources["cpu_percent"] is not None:
        metrics.insert(0, f"CPU {resources['cpu_percent']}%")
    return ", ".join(metrics) + "."


def format_overview(snapshot):
    lines = []
    for name, item in snapshot["tunnels"].items():
        hs = item["handshake"]
        label = {"interface_missing": "интерфейс отсутствует", "collector_error": "нет данных о пирах",
                 "never_connected": "нет handshake", "stale": f"старый handshake ({hs['age_seconds']} с)"}.get(hs["status"])
        if label:
            lines.append(f"{name} - {label}.")
    interfaces = snapshot.get("interfaces")
    if interfaces is None:
        lines.append("Нет данных об интерфейсах.")
    else:
        down = [x["interface"] for x in interfaces if not x["up"] and x["interface"] in ("lan", "wan", *snapshot["tunnels"])]
        if down:
            lines.append("Не подняты " + ", ".join(down) + ".")
    services = snapshot.get("procd_services")
    if services is None:
        lines.append("Нет данных procd.")
    else:
        stopped = [k for k, v in services.items() if v["stopped_supervised_instances"]]
        if stopped:
            lines.append("Остановленные экземпляры - " + ", ".join(stopped) + ".")
    logs = snapshot.get("recent_log_events")
    if logs is not None:
        sources = sorted({x["source"] for x in logs if x["count"] > 1 or x["level"] in ("crit", "alert", "emerg")})
        if sources:
            lines.append("Повторы или критические события за час - " + ", ".join(sources) + ".")
    else:
        lines.append("Журнал недоступен.")
    lines.append(_resource_summary(snapshot.get("resources")))
    return "\n".join(lines)
