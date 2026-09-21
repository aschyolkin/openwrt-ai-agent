from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from ..command import first_executable
from ..errors import AgentError
from ..metrics import cpu_temperatures, cpu_usage_percent
from ..redaction import redact_log_network_data
from ..registry import tool
from ..storage.audit import read_page
from .common import EMPTY_OBJECT

# Значения берутся из VictoriaMetrics (job "tula", node-exporter + собственные
# textfile-метрики router-metrics-collector, см. monitoring/README.md), не из
# локального сэмплера агента — та же история, что уже питает дашборды/алерты
# Grafana, без дублирующего /var/lib/ai-agent/metrics.sqlite.
METRIC_QUERIES: dict[str, dict[str, str]] = {
    "cpu_percent": {
        "current": '100 - avg(rate(node_cpu_seconds_total{instance="tula",mode="idle"}[5m])) * 100',
        "direction": "high_bad",
    },
    "mem_available_percent": {
        "current": '100 * node_memory_MemAvailable_bytes{instance="tula"} / node_memory_MemTotal_bytes{instance="tula"}',
        "direction": "low_bad",
    },
    "conntrack_count": {
        "current": 'node_nf_conntrack_entries{instance="tula"}',
        "direction": "high_bad",
    },
    "lan_client_count": {
        "current": 'lan_dhcp_leases{instance="tula"}',
        "direction": "neutral",
    },
}
MIN_SAMPLES_FOR_BASELINE = 20


def _percentile_query(base_expr: str, pct: float, days: int) -> str:
    return f"quantile_over_time({pct / 100}, ({base_expr})[{days}d:1m])"


@tool(
    name="sys_logread",
    description="Прочитать ограниченный хвост системного лога с маскированием секретов, доменов и IP.",
    parameters={
        "type": "object",
        "properties": {
            "service": {"type": "string", "enum": ["ai-agent", "netshift", "sing-box", "adguardhome", "zapret"]},
            "lines": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        "additionalProperties": False,
    },
    sensitivity="high",
)
def sys_logread(context, arguments: dict[str, Any]) -> dict[str, Any]:
    executable = first_executable(("/sbin/logread", "/usr/sbin/logread", "/usr/bin/logread"))
    argv = [executable]
    if arguments.get("service"):
        argv.extend(["-e", arguments["service"]])
    result = context.runner.run(argv, timeout=10, max_output_bytes=65536)
    limit = arguments.get("lines", 100)
    lines = result.stdout.splitlines()[-limit:]
    return {
        "service_filter": arguments.get("service"), "lines": [redact_log_network_data(line) for line in lines],
        "truncated": result.truncated,
    }


@tool(
    name="sys_resource_usage",
    description="Показать загрузку CPU (общую, load average и по ядрам), температуру, память, uptime и место на overlay.",
    parameters=EMPTY_OBJECT,
)
def sys_resource_usage(context, arguments: dict[str, Any]) -> dict[str, Any]:
    meminfo = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            name, value = line.split(":", 1)
            if name in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                meminfo[name] = value.strip()
    except OSError:
        pass
    try:
        loadavg = Path("/proc/loadavg").read_text(encoding="ascii").split()[:3]
    except OSError:
        loadavg = []
    try:
        uptime = float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        uptime = None
    overlay = shutil.disk_usage("/overlay" if Path("/overlay").exists() else "/")
    cpu_usage = cpu_usage_percent()
    cores = sorted(
        ((name, pct) for name, pct in cpu_usage.items() if name != "cpu"),
        key=lambda item: int(item[0][3:]) if item[0][3:].isdigit() else item[0],
    )
    return {
        "load_average": loadavg, "uptime_seconds": uptime, "memory": meminfo,
        "storage": {"total": overlay.total, "used": overlay.used, "free": overlay.free},
        "cpu_percent": cpu_usage.get("cpu"),
        "cpu_percent_per_core": [{"cpu": name, "usage_percent": pct} for name, pct in cores],
        "cpu_temperatures_celsius": cpu_temperatures(),
    }


@tool(
    name="backup_list",
    description="Показать локальные бэкапы конфигурационных действий без содержимого конфигов.",
    parameters={
        "type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
        "additionalProperties": False,
    },
)
def backup_list(context, arguments: dict[str, Any]) -> dict[str, Any]:
    return {"backups": context.backups.list(arguments.get("limit", 30))}


@tool(
    name="agent_audit_log",
    description=(
        "Прочитать журнал событий mutating-действий агента (что менялось, когда, статус, "
        "результат проверки). Не содержит ручных изменений по SSH — только действия агента."
    ),
    parameters={
        "type": "object",
        "properties": {
            "contains": {"type": "string", "maxLength": 128},
            "offset": {"type": "integer", "minimum": 0, "maximum": 20000},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        "additionalProperties": False,
    },
    sensitivity="medium",
)
def agent_audit_log(context, arguments: dict[str, Any]) -> dict[str, Any]:
    result = read_page(
        context.config.audit_path, str(arguments.get("contains", "")),
        int(arguments.get("offset", 0)), int(arguments.get("limit", 100)),
    )
    result["note"] = "Только действия самого агента (plan/confirm/apply/verify/rollback). Ручные изменения по SSH сюда не попадают."
    return result


@tool(
    name="sys_baseline_compare",
    description=(
        "Сравнить текущее значение метрики (CPU/память/conntrack/число клиентов LAN) с "
        "историческим baseline за последние N дней (данные из VictoriaMetrics) — чтобы "
        "понять, нормальное это значение или аномальное для этого роутера."
    ),
    parameters={
        "type": "object",
        "properties": {
            "metric": {"type": "string", "enum": list(METRIC_QUERIES)},
            "days_of_history": {"type": "integer", "minimum": 1, "maximum": 30},
        },
        "required": ["metric"],
        "additionalProperties": False,
    },
)
def sys_baseline_compare(context, arguments: dict[str, Any]) -> dict[str, Any]:
    metric = arguments["metric"]
    spec = METRIC_QUERIES[metric]
    base_expr = spec["current"]
    days = int(arguments.get("days_of_history", 7))
    vm = context.victoriametrics
    try:
        current = vm.instant_query(base_expr)
        sample_count = vm.instant_query(f"count_over_time(({base_expr})[{days}d:1m])")
    except AgentError as exc:
        return exc.to_dict()
    sample_count = int(sample_count) if sample_count is not None else 0
    if sample_count < MIN_SAMPLES_FOR_BASELINE:
        return {
            "metric": metric, "status": "insufficient_data",
            "sample_count": sample_count, "current": current,
            "interpretation": "Недостаточно накопленных сэмплов в VictoriaMetrics для baseline — не делай вывод о норме/аномалии по одному текущему значению.",
        }
    try:
        p5 = vm.instant_query(_percentile_query(base_expr, 5, days))
        p50 = vm.instant_query(_percentile_query(base_expr, 50, days))
        p95 = vm.instant_query(_percentile_query(base_expr, 95, days))
        minimum = vm.instant_query(f"min_over_time(({base_expr})[{days}d:1m])")
        maximum = vm.instant_query(f"max_over_time(({base_expr})[{days}d:1m])")
    except AgentError as exc:
        return exc.to_dict()
    if None in (p5, p50, p95):
        return {
            "metric": metric, "status": "insufficient_data",
            "sample_count": sample_count, "current": current,
            "interpretation": "VictoriaMetrics не вернула перцентили для этого диапазона — не делай вывод о норме/аномалии.",
        }
    direction = spec["direction"]
    if current is None:
        anomalous = False
    elif direction == "high_bad":
        anomalous = current > p95 and current > p50 * 1.3
    elif direction == "low_bad":
        anomalous = current < p5 and current < p50 * 0.7
    else:
        anomalous = current < p5 or current > p95
    return {
        "metric": metric, "status": "ok", "current": current, "sample_count": sample_count,
        "baseline": {"p5": p5, "p50": p50, "p95": p95, "min": minimum, "max": maximum},
        "anomalous": anomalous,
        "interpretation": "Baseline — эмпирический диапазон наблюдений, не жёсткий порог. Единичный выход за p95 — повод присмотреться, не готовый диагноз.",
    }

