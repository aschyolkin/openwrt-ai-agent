from __future__ import annotations

import fcntl
import json
import os
import syslog
import traceback
from pathlib import Path

from .adapters import UCIAdapter, load_agent_config
from .command import CommandRunner
from .config import load_env_file
from .health_check import HealthCheck
from .redaction import redact_text
from .telegram import DEFAULT_TELEGRAM_PROXY, TelegramBotClient


def main() -> None:
    with open("/var/run/ai-agent-health-check.lock", "w", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        try:
            config = load_agent_config(UCIAdapter(CommandRunner()))
            telegram_env = load_env_file(
                os.environ.get("AI_AGENT_TELEGRAM_ENV", "/etc/ai-agent/telegram.env"),
            )
            chats = [int(item.strip()) for item in telegram_env.get("TELEGRAM_ALLOWED_CHAT_IDS", "").split(",") if item.strip()]
            telegram = TelegramBotClient(
                telegram_env["TELEGRAM_BOT_TOKEN"], proxy=telegram_env.get("TELEGRAM_PROXY") or DEFAULT_TELEGRAM_PROXY,
            )
            check = HealthCheck(telegram, chats, str(Path(config.state_dir) / "health-check-state.json"))
            print(json.dumps(check.run(), ensure_ascii=False))
        except Exception:
            syslog.openlog("ai-agent-health-check", syslog.LOG_PID)
            safe_traceback = redact_text(traceback.format_exc()).strip().replace("\n", " | ")
            syslog.syslog(syslog.LOG_ERR, "run failed: " + safe_traceback)
            raise


if __name__ == "__main__":
    main()
