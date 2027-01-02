from __future__ import annotations

import fcntl
import json
import os
import syslog
import traceback
from datetime import datetime
from pathlib import Path

import requests

from .adapters import UBusAdapter, UCIAdapter, load_agent_config
from .command import CommandRunner
from .config import load_env_file
from .errors import AgentError
from .llm_provider import make_llm_client
from .log_monitor import LogMonitor, buffered_events, collect_logread
from .redaction import redact_text
from .router_overview import service_inventory
from .telegram import DEFAULT_TELEGRAM_PROXY, TelegramBotClient


def runtime_state(ubus: UBusAdapter) -> dict[str, str]:
    try:
        services = service_inventory(ubus)
    except (AgentError, OSError):
        return {}
    aliases = {"ai-agent": "ai_agent", "ai-agent-telegram": "telegram", "sing-box": "sing_box"}
    states = {}
    for name, instances in services.items():
        if instances["stopped_supervised_instances"]:
            status = "degraded" if instances["running_instances"] else "stopped"
        else:
            status = "running"
        if name == "ai-agent" and status == "running":
            status = "ready"
        states[aliases.get(name, name)] = status
    return states


def main() -> None:
    with open("/var/run/ai-agent-log-monitor.lock", "w", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        try:
            runner = CommandRunner()
            config = load_agent_config(UCIAdapter(runner))
            telegram_env = load_env_file(
                os.environ.get("AI_AGENT_TELEGRAM_ENV", "/etc/ai-agent/telegram.env"),
            )
            chats = [int(item.strip()) for item in telegram_env.get("TELEGRAM_ALLOWED_CHAT_IDS", "").split(",") if item.strip()]
            http = requests.Session()
            http.trust_env = False
            llm = make_llm_client(config, config.complex_model_id, http)
            telegram = TelegramBotClient(
                telegram_env["TELEGRAM_BOT_TOKEN"], proxy=telegram_env.get("TELEGRAM_PROXY") or DEFAULT_TELEGRAM_PROXY,
            )
            monitor = LogMonitor(
                llm, telegram, chats, str(Path(config.state_dir) / "log-monitor-state.json"),
            )
            events = buffered_events(collect_logread(), datetime.now(), save=True)
            result = monitor.run(events, current_state=runtime_state(UBusAdapter(runner)))
            print(json.dumps(result, ensure_ascii=False))
        except Exception:
            # Без этого cron-запуск, упавший на исключении (сеть до LLM/Telegram,
            # битый секрет и т.п.), выглядел бы неотличимо от "cron не сработал" —
            # last_run_epoch в state-файле просто не обновится и трассировка нигде
            # не осядет (сислог на роутере — кольцевой буфер без файла).
            syslog.openlog("ai-agent-log-monitor", syslog.LOG_PID)
            safe_traceback = redact_text(traceback.format_exc()).strip().replace("\n", " | ")
            syslog.syslog(syslog.LOG_ERR, "run failed: " + safe_traceback)
            raise


if __name__ == "__main__":
    main()
