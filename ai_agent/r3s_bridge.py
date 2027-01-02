"""One Telegram poller on R76S. Dedicated forced SSH command on R3S."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

KEY = Path("/etc/ai-agent/r3s.key")
TARGET = re.compile(r"(?<![\w@.\-])r3s(?![\w\-]|\.\w)", re.I)
OTHER = re.compile(r"\br76s\b", re.I)


def request(method, params):
    if not KEY.is_file():
        return {"message": "Нет ответа от R3S. Не настроен ключ подключения."}
    try:
        result = subprocess.run(
            ["/usr/bin/dbclient", "-T", "-i", str(KEY), "root@10.110.111.1", "agent"],
            input=(json.dumps([method, params]) + "\n").encode(),
            env={**os.environ, "HOME": "/root"},
            capture_output=True, timeout=200, check=True, start_new_session=True,
        )
        response = json.loads(result.stdout)
        if isinstance(response, dict):
            return response
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return {"message": "Нет ответа от R3S. Перед повтором проверьте состояние операции."}


def serve():
    from .config import load_env_file
    from .telegram_main import _core_request

    method, params = json.loads(sys.stdin.buffer.readline(65536))
    env = load_env_file("/etc/ai-agent/telegram.env")
    sessions = {"telegram:" + i.strip() for i in env["TELEGRAM_ALLOWED_CHAT_IDS"].split(",") if i.strip()}
    if params.get("session_id") not in sessions:
        raise SystemExit(1)
    if method == "chat":
        text = params["message"]
        if set(params) != {"session_id", "message"} or not TARGET.search(text) or OTHER.search(text):
            raise SystemExit(1)
        params["message"] = re.sub(r"^\s*/?r3s\b[\s,:-]*", "", text, flags=re.I) or "статус роутера"
    elif method in {"confirm", "rollback", "reverify"}:
        fields = {"session_id", "action_id"}
        if method != "reverify":
            fields.add("approve")
            if not isinstance(params.get("approve"), bool):
                raise SystemExit(1)
        if set(params) != fields or not isinstance(params["action_id"], str):
            raise SystemExit(1)
    else:
        raise SystemExit(1)
    print(json.dumps(_core_request("/var/run/ai-agent.sock", method, params)))


if __name__ == "__main__":
    serve()
