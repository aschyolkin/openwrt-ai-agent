"""Быстрая детерминированная проверка критичного состояния (без LLM), раз в минуту.

Только то, что действительно требует реакции: тоннель недоступен дольше 5 минут,
перегрев, отказ накопителя, перебор паролей. Всё остальное сюда не добавлять.
Критические проверки выполняются круглосуточно.
"""
from __future__ import annotations

import re
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .log_monitor import _parse_log_time, buffered_events
from .monitor_state import load_state, save_state
from .telegram import TelegramError

TUNNEL_STALE_SECONDS = 300
TEMP_CRITICAL_C = 75.0
TEMP_CONSECUTIVE_RUNS = 10  # запуск раз в минуту: 10 подряд = ~10 минут
COOLDOWN_SECONDS = 6 * 3600
AUTH_WINDOW = timedelta(minutes=10)
AUTH_THRESHOLD = 5

# Щёкино (R3S) — отдельно и «сразу»: пинг конца трубы 10.99.99.2 на каждом запуске
# (cron раз в минуту), без ожидания 5 минут. wg_apt2 поэтому исключён из проверки handshake.
R3S_PEER = "10.99.99.2"
IMMEDIATE_IFACES = {"wg_apt2"}

TUNNEL_NAMES = {
    "wg_awg": "AmneziaWG ai_section (VPS 38.180.83.87)",
    "wg_awg2": "AmneziaWG main (VPS 78.17.24.156)",
    "wg_apt2": "WireGuard-труба до Щёкино",
}

AUTH_FAILURE = re.compile(
    r"(dropbear.*(Bad password attempt|Login attempt for nonexistent user)|"
    r"luci: failed login|sshd.*Failed password|ai-agent.*unauthorized)",
    re.IGNORECASE,
)
KERNEL_LOG = re.compile(r"^\S+\s+\S+\s+\d+\s+\S+\s+\d{4}\s+kern\.\S+\s+kernel:")
STORAGE_FAILURE = re.compile(
    r"(I/O error|blk_update_request|mmcblk\d.*(error|timeout|fail)|mmc\d.*(error|timeout)|"
    r"EXT4-fs.*error|f2fs.*(error|corrupt|inconsistent)|Remounting filesystem read-only|"
    r"read-only file system)",
    re.IGNORECASE,
)


def _run(command: list[str]) -> str:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
        return completed.stdout if completed.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def tunnel_handshakes(now_epoch: int) -> dict[str, int | None]:
    """Возраст последнего handshake в секундах по интерфейсам (None — ни разу)."""
    latest: dict[str, int] = {}
    for tool in ("awg", "wg"):
        for line in _run([tool, "show", "all", "latest-handshakes"]).splitlines():
            parts = line.split()
            if len(parts) != 3 or not parts[2].isdigit():
                continue
            iface, stamp = parts[0], int(parts[2])
            latest[iface] = max(latest.get(iface, 0), stamp)
    return {
        iface: max(0, now_epoch - stamp) if stamp else None
        for iface, stamp in latest.items()
    }


def tunnel_snapshot(now_epoch=None, reader=tunnel_handshakes) -> dict:
    ages = reader(int(time.time()) if now_epoch is None else now_epoch)
    result = {}
    for iface in TUNNEL_NAMES:
        age = ages.get(iface)
        if iface not in ages:
            status = "collector_error" if Path("/sys/class/net", iface).exists() else "interface_missing"
        elif age is None:
            status = "never_connected"
        else:
            status = "stale" if age > TUNNEL_STALE_SECONDS else "fresh"
        result[iface] = {"age_seconds": age, "status": status}
    return result


def r3s_reachable() -> bool:
    return subprocess.run(
        ["ping", "-c", "3", "-W", "1", R3S_PEER], capture_output=True, timeout=15, check=False,
    ).returncode == 0


def max_temperature_c() -> float | None:
    values: list[float] = []
    for zone in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            values.append(int(zone.read_text().strip()) / 1000.0)
        except (OSError, ValueError):
            continue
    return max(values) if values else None


def read_logread() -> list[str]:
    lines = _run(["/sbin/logread"]).splitlines()
    try:
        buffered_events(lines, datetime.now(), save=True)
    except OSError:
        pass
    return lines


class HealthCheck:
    def __init__(self, telegram_client, chat_ids: list[int], state_path: str,
                 handshakes: Callable[[int], dict[str, int | None]] = tunnel_handshakes,
                 temperature: Callable[[], float | None] = max_temperature_c,
                 logs: Callable[[], list[str]] = read_logread,
                 r3s_ping: Callable[[], bool] = r3s_reachable):
        self.telegram = telegram_client
        self.chat_ids = chat_ids
        self.state_path = Path(state_path)
        self.handshakes = handshakes
        self.temperature = temperature
        self.logs = logs
        self.r3s_ping = r3s_ping

    def _cooldown_ok(self, state: dict[str, Any], key: str, epoch: int) -> bool:
        last = int(state.setdefault("cooldowns", {}).get(key) or 0)
        if epoch - last < COOLDOWN_SECONDS:
            return False
        state["cooldowns"][key] = epoch
        return True

    def run(self, now: datetime | None = None) -> dict[str, Any]:
        now = now or datetime.now()
        epoch = int(now.timestamp())
        state = load_state(self.state_path)
        alerts: list[str] = []

        # 1. Тоннели: одно уведомление на один отвал, пока handshake снова не станет свежим.
        down = state.setdefault("tunnels_down", {})
        snapshot = tunnel_snapshot(epoch, self.handshakes)
        for iface, item in snapshot.items():
            status = item["status"]
            age = item["age_seconds"]
            if status == "fresh" or (iface in IMMEDIATE_IFACES and status in ("never_connected", "stale")):
                down.pop(iface, None)
            elif iface not in down:
                down[iface] = epoch
                reason = {
                    "interface_missing": "интерфейс отсутствует",
                    "collector_error": "нет данных о пирах, проверьте сбор статистики",
                    "never_connected": "согласование ключей ещё не наблюдалось",
                    "stale": f"последний handshake {age} с назад",
                }[status]
                alerts.append(f"КРИТИЧНО: {iface} - {reason}. Проверьте связность.")

        # 1b. Канал до Щёкино: уведомление сразу на первом же провале (3 пинга подряд).
        try:
            r3s_ok = self.r3s_ping()
        except (OSError, subprocess.SubprocessError):
            r3s_ok = False
        if r3s_ok:
            down.pop("r3s_link", None)
        elif "r3s_link" not in down:
            down["r3s_link"] = epoch
            alerts.append(
                "КРИТИЧНО: нет связи со Щёкино (R3S)\n\nТруба 10.99.99.2 не отвечает на пинг. "
                "Либо оборвался канал между квартирами (WAN/тоннель), либо лёг сам R3S."
            )

        # 2. Перегрев: десять запусков подряд выше порога.
        temp = self.temperature()
        if temp is not None and temp >= TEMP_CRITICAL_C:
            state["temp_hits"] = int(state.get("temp_hits") or 0) + 1
            if state["temp_hits"] >= TEMP_CONSECUTIVE_RUNS and self._cooldown_ok(state, "overheat", epoch):
                alerts.append(
                    f"КРИТИЧНО: перегрев роутера\n\nТемпература {temp:.0f} °C наблюдается 10 проверок подряд "
                    f"(порог {TEMP_CRITICAL_C:.0f} °C). Проверить вентиляцию и нагрузку."
                )
        else:
            state["temp_hits"] = 0

        # 3-4. Логи за последние 10 минут: накопитель и перебор паролей.
        recent = [
            line for line in self.logs()
            if (stamp := _parse_log_time(line, now)) is not None and now - AUTH_WINDOW <= stamp <= now + timedelta(minutes=1)
        ]
        storage = [line for line in recent if KERNEL_LOG.match(line) and STORAGE_FAILURE.search(line)]
        if storage and self._cooldown_ok(state, "storage", epoch):
            alerts.append(
                "КРИТИЧНО: ошибки накопителя\n\nВ журнале ядра ошибки диска/файловой системы: "
                + storage[-1][:160] + "\n\nСделать бэкап и проверить носитель."
            )
        auth = [line for line in recent if AUTH_FAILURE.search(line)]
        if len(auth) >= AUTH_THRESHOLD and self._cooldown_ok(state, "auth", epoch):
            alerts.append(
                f"КРИТИЧНО: похоже на подбор пароля\n\n{len(auth)} неудачных попыток входа за 10 минут "
                "(SSH/LuCI). Проверить, кто подключается."
            )

        pending = state.pop("pending_notifications", [])
        pending.extend([chat, alert[:900], 0] for alert in alerts for chat in self.chat_ids)
        failed = 0
        for chat, text, attempts in pending:
            if chat not in self.chat_ids:
                continue
            try:
                self.telegram.send_message(chat, text)
            except TelegramError as exc:
                failed += 1
                if attempts < 3 and exc.status_code not in (400, 403):
                    state.setdefault("pending_notifications", []).append([chat, text, attempts + 1])
        save_state(self.state_path, state)
        return {"delivery_errors": failed, "alerts": [a.splitlines()[0] for a in alerts], "temp": temp}
