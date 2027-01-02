"""Prepare a fresh R3S-only install tree without credentials or a second poller."""
import shutil
import sys
from pathlib import Path

root = Path(sys.argv[1])
root.mkdir(mode=0o700)
for name in ("ai_agent", "bin", "etc"):
    shutil.copytree(name, root / name, ignore=shutil.ignore_patterns("__pycache__", "*.bak*", "*.env"))
shutil.copy("install.sh", root)
for p in root.rglob("*"):
    if not p.is_file():
        continue
    s = p.read_text()
    s = s.replace("10.110.112.1", "10.110.111.1").replace('instance="tula"', 'instance="r3s"')
    s = s.replace("wg_apt2", "wg_apt1").replace("до Щёкино", "до Тулы").replace("до щёкино", "до тулы").replace("до щекино", "до тулы")
    if p.name == "health_check_main.py":
        s = s.replace("from .health_check import HealthCheck", "from .health_check import HealthCheck\nfrom . import r3s_site")
        s = s.replace("print(json.dumps(check.run(), ensure_ascii=False))",
                      "result = check.run()\n            result.update(r3s_site.run(telegram, chats))\n            print(json.dumps(result, ensure_ascii=False))")
    if p.name == "health_check.py":
        s = s[:s.index("# Щёкино")] + "IMMEDIATE_IFACES = set()\n" + s[s.index("TUNNEL_NAMES ="):]
        s = s[:s.index("        # 1b.")] + s[s.index("        # 2. Перегрев"):]
        s = s[:s.index("def r3s_reachable")] + """def r3s_reachable():
    # ICMP is filtered towards R76S. Report handshake separately.
    return None


""" + s[s.index("def max_temperature_c"):]
        s = s.replace('send_message(chat, text)', 'send_message(chat, "[R3S] " + text)')
    if p.name == "log_monitor.py":
        s = s.replace('send_message(chat_id, alert)', 'send_message(chat_id, "[R3S] " + alert)')
    if p.name == "system_prompt.md":
        s = "Ты работаешь на NanoPi R3S в Щёкино. LAN 10.110.111.1, wg_apt1 до R76S в Туле. Telegram опрашивает R76S. Не меняй NetShift.\n" + s.replace("до R3S", "до R76S")
    if p.name == "local_answers.py":
        s = s.replace(" R3S на ping", " R76S на ping")
    if p.name == "diagnostics.py":
        s = s.replace("выполнить ping Щёкино", "проверить туннель до Тулы")
    if p.name == "install.sh":
        s = s.replace("python3-ubus python3-uci", "python3-ubus python3-uci curl")
        s = s.replace(" -delete", " -exec rm -f {} +")
        s = s.replace("/etc/init.d/ai-agent-telegram enable", "/etc/init.d/ai-agent-telegram disable").replace("/etc/init.d/ai-agent-telegram restart", ":")
    if p.name == "ai-agent-telegram" and p.parent.name == "init.d":
        s = s[:s.index("start_service()")] + "start_service() { return 0; }\n"
    p.write_text(s)
