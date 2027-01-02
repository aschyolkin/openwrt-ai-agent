from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any

from ..adapters import state_hashes
from ..command import first_executable
from ..errors import AgentError, ValidationError
from ..models import MutationPlan, VerificationResult
from ..redaction import redact_text
from ..registry import ExecClass, tool


_PACKAGE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+_.-]{0,127}")
_APK_WORLD = "/etc/apk/world"

# Packages this agent must never remove: SSH access, its own Python runtime,
# apk itself, UCI/UBus (everything else is built on them), procd and the base
# OS. Losing any of these either strands the router (no remote access) or
# breaks the agent while it's mid-action. Package names carry version suffixes
# on this OpenWrt build (e.g. libuci20250120), so this matches by prefix.
_PROTECTED_PACKAGE = re.compile(
    r"^(lib)?python3(-[a-z0-9_.+-]+)?$|^dropbear$|^openssh-(server|sftp-server)$|"
    r"^apk(-[a-z0-9_.+-]+)?$|^u(ci|bus)(d)?$|^lib(uci|ubus)[a-z0-9._-]*$|"
    r"^procd([a-z0-9_.+-]*)?$|^busybox$|^base-files$|^kernel$|^firewall4$",
    re.IGNORECASE,
)


def _apk() -> str:
    return first_executable(("/usr/bin/apk",))


def _installed_version(context, package: str) -> str | None:
    result = context.runner.run([_apk(), "info", "-e", "-v", package], timeout=20, max_output_bytes=8192)
    if result.returncode == 1 and not (result.timed_out or result.truncated or result.stderr or result.stdout):
        return None
    match = re.fullmatch(re.escape(package) + r"-([0-9][a-zA-Z0-9+_.~-]*)", result.stdout.strip())
    if not result.ok or result.truncated or not match:
        raise AgentError("apk_query_failed", f"Не удалось проверить версию пакета {package}")
    return match.group(1)


def _installed(context, package: str) -> bool:
    return _installed_version(context, package) is not None


def _can_restore_world(context, plan: MutationPlan, backup_dir: str) -> bool:
    if not plan.backup_files:
        return True
    try:
        meta = context.backups.validate(backup_dir)
    except AgentError:
        return False
    if meta["uci"] or len(meta["files"]) != 1 or meta["files"][0]["path"] != _APK_WORLD:
        return False
    entry = meta["files"][0]
    if not entry["backup"] or not Path(_APK_WORLD).is_file():
        return False
    if entry["sha256"] != plan.precondition_hashes.get(f"file:{_APK_WORLD}"):
        return False
    package = re.compile(re.escape(plan.prepared["package"]) + r"(?=$|[@<>=~])")

    def other_packages(path: Path) -> list[str]:
        return sorted(line for line in path.read_text(encoding="utf-8").splitlines() if not package.match(line))

    # Never overwrite unrelated changes made since the action.
    return other_packages(Path(backup_dir) / entry["backup"]) == other_packages(Path(_APK_WORLD))


def _restore_world(context, plan: MutationPlan, backup_dir: str) -> bool:
    if not plan.backup_files:
        return True
    # apk and its scripts may have changed world since the preflight check.
    if not _can_restore_world(context, plan, backup_dir):
        return False
    context.backups.restore(backup_dir)
    return True


def _install_apply(context, plan: MutationPlan) -> dict[str, Any]:
    package = plan.prepared["package"]
    if _installed(context, package):
        raise AgentError("state_changed", "Пакет уже установлен после планирования")
    result = context.runner.run([_apk(), "add", package], timeout=180, max_output_bytes=32768)
    return {
        "package": package,
        "version": _installed_version(context, package),
        "returncode": result.returncode,
        "stdout": redact_text(result.stdout[-8192:]),
        "stderr": redact_text(result.stderr[-8192:]),
        "timed_out": result.timed_out,
        "truncated": result.truncated,
    }


def _install_verify(context, plan: MutationPlan) -> VerificationResult:
    package = plan.prepared["package"]
    installed = _installed(context, package)
    return VerificationResult(
        installed,
        {"package_installed": installed, "manager": "apk"},
        f"Пакет {package} установлен" if installed else f"Пакет {package} не найден среди установленных",
    )


def _install_rollback(context, plan: MutationPlan, backup_dir: str) -> VerificationResult:
    package = plan.prepared["package"]
    current = _installed_version(context, package)
    if current is None:
        ok = _restore_world(context, plan, backup_dir)
        return VerificationResult(ok, {"package_removed": True, "world_restored": ok},
                                  "Пакет отсутствует" if ok else "Проверьте apk world вручную")
    if not _can_restore_world(context, plan, backup_dir):
        return VerificationResult(False, {"world_restored": False}, "Проверьте apk world и его бэкап вручную")
    expected = context.backups.read_meta(backup_dir).get("apply_result", {}).get("version")
    if current != expected:
        return VerificationResult(False, {"version": current}, "Версия установленного пакета не подтверждена")
    result = context.runner.run([_apk(), "del", package], timeout=180, max_output_bytes=32768)
    removed = not _installed(context, package)
    ok = result.ok and removed and _restore_world(context, plan, backup_dir)
    return VerificationResult(
        ok,
        {"apk_del_ok": result.ok, "package_removed": removed, "world_restored": ok},
        f"Откат выполнен: пакет {package} удалён" if ok else "Откат удаления пакета требует ручной проверки",
    )


def _remove_apply(context, plan: MutationPlan) -> dict[str, Any]:
    package = plan.prepared["package"]
    version = plan.prepared.get("version")
    if not version:
        raise AgentError("state_changed", "В плане нет версии пакета. Постройте план заново")
    if _installed_version(context, package) != version:
        raise AgentError("state_changed", "Версия пакета изменилась после планирования")
    result = context.runner.run([_apk(), "del", package], timeout=180, max_output_bytes=32768)
    return {
        "package": package,
        "returncode": result.returncode,
        "stdout": redact_text(result.stdout[-8192:]),
        "stderr": redact_text(result.stderr[-8192:]),
        "timed_out": result.timed_out,
        "truncated": result.truncated,
    }


def _remove_verify(context, plan: MutationPlan) -> VerificationResult:
    package = plan.prepared["package"]
    removed = not _installed(context, package)
    return VerificationResult(
        removed,
        {"package_removed": removed, "manager": "apk"},
        f"Пакет {package} удалён" if removed else f"Пакет {package} всё ещё установлен",
    )


def _remove_rollback(context, plan: MutationPlan, backup_dir: str) -> VerificationResult:
    package = plan.prepared["package"]
    version = plan.prepared.get("version")
    if not version:
        return VerificationResult(False, {}, "Исходная версия пакета неизвестна")
    current = _installed_version(context, package)
    if current is not None:
        ok = current == version and _restore_world(context, plan, backup_dir)
        return VerificationResult(ok, {"package_restored": ok, "version": current},
                                  "Исходная версия уже установлена" if ok else "Проверьте версию пакета и apk world вручную")
    if not _can_restore_world(context, plan, backup_dir):
        return VerificationResult(False, {"world_restored": False}, "Проверьте apk world и его бэкап вручную")
    result = context.runner.run([_apk(), "add", f"{package}={version}"], timeout=180, max_output_bytes=32768)
    restored = _installed_version(context, package) == version
    ok = result.ok and restored and _restore_world(context, plan, backup_dir)
    return VerificationResult(
        ok,
        {"apk_add_ok": result.ok, "package_restored": restored, "world_restored": ok},
        f"Откат выполнен: пакет {package} установлен снова" if ok else "Откат установки пакета требует ручной проверки",
    )


@tool(
    name="sys_package_install",
    description=(
        "Установить один пакет из настроенных репозиториев OpenWrt через apk. Используй по явной просьбе "
        "установить пакет. Tool строит план и требует подтверждение; произвольные flags, URL и файлы запрещены."
    ),
    parameters={
        "type": "object",
        "properties": {"package": {"type": "string", "pattern": r"^[a-zA-Z0-9][a-zA-Z0-9+_.-]{0,127}$"}},
        "required": ["package"],
        "additionalProperties": False,
    },
    exec_class=ExecClass.MUTATING,
    sensitivity="high",
    network_side_effect="package_download_and_install_scripts",
    applier=_install_apply,
    verifier=_install_verify,
    rollback=_install_rollback,
)
def sys_package_install(context, arguments: dict[str, Any]) -> MutationPlan:
    package = str(arguments["package"])
    if not _PACKAGE_NAME.fullmatch(package):
        raise ValidationError("Недопустимое имя пакета")
    if _installed(context, package):
        raise ValidationError("Пакет уже установлен", {"package": package})
    before = ["installed packages\n"]
    after = ["installed packages\n", f"+ {package} (apk add)\n"]
    diff = "".join(difflib.unified_diff(before, after, fromfile="apk world (current)", tofile="apk world (planned)"))
    targets = [f"file:{_APK_WORLD}"] if Path(_APK_WORLD).is_file() else []
    return MutationPlan(
        summary=f"Установить пакет {package} через apk из настроенных репозиториев",
        diff=diff,
        targets=targets,
        precondition_hashes=state_hashes(targets),
        prepared={"package": package, "manager": "apk", "previously_installed": False},
        backup_files=[_APK_WORLD] if targets else [],
        verifier="apk info -e package",
        rollback_data={"operation": "apk del", "package": package},
    )


@tool(
    name="sys_package_remove",
    description=(
        "Удалить один установленный пакет OpenWrt через apk. Используй по явной просьбе удалить пакет; "
        "если пользователь говорит «этот пакет», возьми точное имя из истории диалога. Tool строит план "
        "и требует подтверждение; произвольные flags запрещены."
    ),
    parameters={
        "type": "object",
        "properties": {"package": {"type": "string", "pattern": r"^[a-zA-Z0-9][a-zA-Z0-9+_.-]{0,127}$"}},
        "required": ["package"],
        "additionalProperties": False,
    },
    exec_class=ExecClass.MUTATING,
    sensitivity="high",
    network_side_effect="package_removal_and_scripts",
    applier=_remove_apply,
    verifier=_remove_verify,
    rollback=_remove_rollback,
)
def sys_package_remove(context, arguments: dict[str, Any]) -> MutationPlan:
    package = str(arguments["package"])
    if not _PACKAGE_NAME.fullmatch(package):
        raise ValidationError("Недопустимое имя пакета")
    if _PROTECTED_PACKAGE.match(package):
        raise ValidationError(
            "Пакет защищён от удаления: критичен для SSH-доступа, самого агента или базовой системы роутера",
            {"package": package},
        )
    version = _installed_version(context, package)
    if version is None:
        raise ValidationError("Пакет не установлен", {"package": package})
    before = ["installed packages\n", f"+ {package}={version} (installed)\n"]
    after = ["installed packages\n"]
    diff = "".join(difflib.unified_diff(before, after, fromfile="apk world (current)", tofile="apk world (planned)"))
    targets = [f"file:{_APK_WORLD}"] if Path(_APK_WORLD).is_file() else []
    return MutationPlan(
        summary=f"Удалить установленный пакет {package} через apk",
        diff=diff,
        targets=targets,
        precondition_hashes=state_hashes(targets),
        prepared={"package": package, "manager": "apk", "previously_installed": True, "version": version},
        backup_files=[_APK_WORLD] if targets else [],
        verifier="apk info -e package должен вернуть not installed",
        rollback_data={"operation": "apk add", "package": package, "version": version},
    )
