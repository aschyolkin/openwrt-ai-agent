"""R3S only. Verify DNS and the HTTPS virtual host behind WAN DNAT."""
import json
import os
import socket
import subprocess
from ipaddress import IPv4Address
from pathlib import Path

from .telegram import TelegramError

DOMAIN = "ai-shepni.ru"
STATE = Path("/etc/ai-agent/r3s-site.json")


def wan_ip():
    data = json.loads(subprocess.check_output(["/sbin/ifstatus", "Rostelecom"], timeout=4))
    if data.get("up") and data.get("ipv4-address"):
        return str(IPv4Address(data["ipv4-address"][0]["address"]))
    return None


def probe(ip):
    if not ip:
        return "нет IPv4 на WAN"
    cmd = ["/usr/bin/curl", "-q", "-sL", "--noproxy", "*", "--proto", "=https",
           "--max-redirs", "4", "--connect-timeout", "5", "--max-time", "15",
           "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{url_effective}"]
    for host in (DOMAIN, "www." + DOMAIN):
        try:
            addresses = socket.gethostbyname_ex(host)[2]
        except OSError:
            return f"ошибка DNS для {host}"
        if set(addresses) != {ip}:
            return f"DNS {host} не совпадает с IPv4 WAN"
        cmd.extend(["--connect-to", f"{host}:443:10.110.111.2:30021"])
    rules = subprocess.check_output(
        ["/usr/sbin/nft", "-n", "list", "chain", "inet", "fw4", "dstnat_wan"], text=True, timeout=4)
    if not any("tcp dport 443 " in line and "dnat ip to 10.110.111.2:30021" in line
               for line in rules.splitlines()):
        return "не найдено перенаправление WAN TCP 443 на веб-сервер"
    result = subprocess.run(cmd + [f"https://{DOMAIN}/"], capture_output=True, text=True, timeout=20)
    if result.returncode:
        return {7: "нет соединения", 28: "таймаут HTTPS", 60: "ошибка сертификата TLS",
                47: "слишком много перенаправлений"}.get(result.returncode, f"ошибка curl {result.returncode}")
    code, size, url = result.stdout.split(maxsplit=2)
    if code != "200":
        return f"HTTP {code}"
    if not float(size):
        return "пустая страница"
    if not url.startswith(("https://ai-shepni.ru/", "https://www.ai-shepni.ru/")):
        return "перенаправление на другой домен"
    return None


def update(state, ip, error, chats):
    alerts = []
    old = state.get("ip")
    if ip:
        if old and old != ip:
            alerts.append(f"Изменился IPv4 WAN (Rostelecom)\n{old} → {ip}")
        state["ip"] = ip
    count = min(3, state.get("failures", 0) + 1) if error else 0
    if count == 3 and state.get("failures") != 3:
        alerts.append(f"{DOMAIN} недоступен, 3 неудачные проверки подряд. Причина - {error}.")
    elif not error and state.get("failures") == 3:
        alerts.append(f"{DOMAIN} снова доступен по HTTPS (HTTP 200).")
    state["failures"] = count
    queue = state.setdefault("pending", [])
    queue.extend([chat, "[R3S] " + text] for text in alerts for chat in chats)
    state["pending"] = queue[-64:]


def save(path, state):
    tmp = path.with_suffix(".tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(state, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def run(bot, chats, path=STATE):
    state = json.loads(path.read_text()) if path.exists() else {}
    before = json.dumps(state)
    try:
        ip = wan_ip()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        ip = None
    try:
        error = probe(ip)
    except (OSError, ValueError, subprocess.SubprocessError):
        error = "не удалось завершить проверку HTTPS"
    update(state, ip, error, chats)
    if before != json.dumps(state):
        save(path, state)
    while state["pending"]:
        chat, text = state["pending"][0]
        if chat in chats:
            try:
                bot.send_message(chat, text)
            except TelegramError as exc:
                if exc.status_code not in (400, 403):
                    break
        state["pending"].pop(0)
        save(path, state)
    return {"site_error": error, "pending": len(state["pending"])}
