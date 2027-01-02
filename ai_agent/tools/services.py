from __future__ import annotations

from typing import Any

from ..errors import AgentError, ValidationError
from ..models import MutationPlan, VerificationResult
from ..registry import ExecClass, tool
from .common import service_action, service_state


def apply_service_plan(context, plan: MutationPlan) -> dict[str, Any]:
    service = plan.prepared["service"]
    action = plan.prepared["action"]
    current = service_state(context, service)
    if any(current[key] != value for key, value in plan.rollback_data["previous_state"].items()):
        raise AgentError("state_changed", "Состояние сервиса изменилось после построения плана", {"expected": plan.rollback_data["previous_state"], "actual": current})
    return service_action(context, service, action, 90)


def verify_service_plan(context, plan: MutationPlan) -> VerificationResult:
    service = plan.prepared["service"]
    action = plan.prepared["action"]
    state = service_state(context, service)
    if action in {"start", "restart", "reload"}:
        ok = state["running"]
    elif action == "stop":
        ok = not state["running"]
    elif action == "enable":
        ok = state["enabled"]
    else:
        ok = not state["enabled"]
    return VerificationResult(ok, {"service": service, "action": action, "state": state}, "Состояние сервиса подтверждено" if ok else "Сервис не достиг ожидаемого состояния")


def rollback_service_plan(context, plan: MutationPlan, backup_dir: str) -> VerificationResult:
    service = plan.prepared["service"]
    previous = plan.rollback_data["previous_state"]
    current = service_state(context, service)
    for key, on, off in (("enabled", "enable", "disable"), ("running", "start", "stop")):
        if key in previous and current[key] != previous[key]:
            service_action(context, service, on if previous[key] else off, 90)
            current = service_state(context, service)
    ok = all(current[key] == value for key, value in previous.items())
    return VerificationResult(ok, {"expected": previous, "actual": current}, "Предыдущее состояние сервиса восстановлено" if ok else "Нужна ручная проверка сервиса")


@tool(
    name="sys_service_control",
    description=(
        "Управлять любым установленным procd/init.d сервисом после локального подтверждения: "
        "start, stop, restart, reload, enable или disable. Для ai-agent self-control запрещён."
    ),
    parameters={
        "type": "object",
        "properties": {
            "service": {"type": "string", "pattern": r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"},
            "action": {"type": "string", "enum": ["start", "stop", "restart", "reload", "enable", "disable"]},
        },
        "required": ["service", "action"],
        "additionalProperties": False,
    },
    exec_class=ExecClass.MUTATING,
    network_side_effect="service_state_change",
    applier=apply_service_plan,
    verifier=verify_service_plan,
    rollback=rollback_service_plan,
)
def sys_service_control(context, arguments: dict[str, Any]) -> MutationPlan:
    return plan_service_action(context, arguments["service"], arguments["action"])


def plan_service_action(context, service: str, action: str) -> MutationPlan:
    if service == "ai-agent":
        raise ValidationError("ai-agent не может безопасно управлять собственным процессом")
    previous = service_state(context, service)
    critical = service in {"network", "firewall", "dropbear", "dnsmasq", "uhttpd", "odhcpd"}
    warning = " ВНИМАНИЕ: действие может нарушить сеть или доступ по SSH." if critical and action in {"stop", "restart", "reload", "disable"} else ""
    return MutationPlan(
        summary=f"Выполнить service {service} {action}.{warning}",
        diff=f"runtime service {service}: {previous} -> action={action}",
        targets=[f"runtime:service:{service}"],
        precondition_hashes={f"runtime:service:{service}": repr(previous)},
        prepared={"service": service, "action": action},
        services=[service],
        verifier="service running/enabled state",
        rollback_data={"previous_state": previous},
    )
