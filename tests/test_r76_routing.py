import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from ai_agent.conversation import bounded_history
from ai_agent.health_check import HealthCheck
from ai_agent.llm_client import Orchestrator
from ai_agent.local_answers import local_answer, scoped_prompt
from ai_agent.log_monitor import buffered_events, group_events
from ai_agent.model_router import ModelRouter
from ai_agent.telegram import TelegramError
from ai_agent.tools.netshift_singbox import _clash_request


class R76Tests(unittest.TestCase):
    def test_scope(self):
        router = ModelRouter(None, None)
        prompt = Path("ai_agent/prompts/system_prompt.md").read_text()
        names = router.select("Почему не работает DNS для YouTube?").tool_names
        self.assertTrue({"sys_logread", "routing_explain", "dns_chain_health"} <= set(names))
        self.assertNotIn("ssh_open_wan_access", scoped_prompt(prompt, names))
        self.assertIn("tunnel_health", router.select("Что с туннелем до Щёкино?").tool_names)

    def test_no_selector(self):
        registry = Mock()
        registry.invoke_read_only.return_value = {"data": {"selectors": [],
            "configured_direct_interfaces": {"ai_section-out": "wg_awg"}}}
        self.assertIn("wg_awg", local_answer("Какая нода активна в ai_section?", registry, None))

    def test_deny_out_of_scope_call(self):
        client = Mock(model="fake")
        client.chat.side_effect = [{"tool_calls": [{"id": "x", "function": {
            "name": "netshift_reload", "arguments": "{}"}}]}, {"content": "ok"}]
        registry, actions, sessions = Mock(), Mock(), Mock()
        registry.schemas.return_value = []
        registry.get.return_value.exec_class.value = "mutating"
        sessions.history_with_summary.return_value = []
        chat = Orchestrator(client, registry, actions, sessions, None, "test", model_router=ModelRouter(client, client))
        chat.chat("test", "привет")
        actions.plan.assert_not_called()
        self.assertIn("tool_not_allowed", str(sessions.append_message.call_args_list))

    def test_budget(self):
        history = [{"role": "user", "content": "q"},
                   {"role": "assistant", "reasoning_content": "x"*12000, "tool_calls": [{"id": "a"}]},
                   {"role": "tool", "tool_call_id": "a", "content": "ok"}]
        self.assertEqual(bounded_history(history, 12000)[-1]["content"], "ok")

    def test_event_rotation(self):
        now = datetime(2026, 12, 12, 12)
        lines = [f"Sat Dec 12 11:0{i}:01 2026 daemon.err test: failed 1.2.3.4" for i in range(2)]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "test.json"
            buffered_events(lines, now, save=True, path=path)
            events = buffered_events([], now, path=path)
            self.assertEqual(len(events), 2)
            self.assertNotIn("1.2.3.4", str(events))
            self.assertIn("x2", group_events(events)[0])

    def test_telegram_failure_isolated(self):
        with tempfile.TemporaryDirectory() as d:
            bot = Mock()
            bot.send_message.side_effect = [TelegramError("blocked", status_code=403), {}]
            check = HealthCheck(bot, [1, 2], d + "/state", lambda _: dict(wg_apt2=1, wg_awg=1, wg_awg2=1),
                                lambda: 40, lambda: [], lambda: False)
            self.assertEqual(check.run()["delivery_errors"], 1)
            self.assertEqual(bot.send_message.call_count, 2)
            state = json.loads(check.state_path.read_text(encoding="utf-8"))
            self.assertTrue(state["tunnels_down"])

    def test_explicit_endpoint_auth(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "env"
            path.write_text("CLASH_API_SECRET=" + "x"*20)
            path.chmod(0o600)
            context = SimpleNamespace(http=Mock(), config=SimpleNamespace(
                clash_api_url="http://127.0.0.1:9090", secrets_path=str(path)))
            context.http.request.return_value.is_redirect = False
            _clash_request(context, "GET", "/proxies")
            kwargs = context.http.request.call_args.kwargs
            self.assertFalse(kwargs["allow_redirects"])
            self.assertIn("Authorization", kwargs["headers"])

    def test_overview_units_and_missing_handshake(self):
        from ai_agent.local_answers import format_overview
        snapshot = {"resources": {"storage": {"used": 369*2**20, "total": 1000*2**20},
                     "memory": {}, "cpu_temperatures_celsius": [], "cpu_percent": 0},
                    "tunnels": {"wg_apt2": {"handshake": {"status": "never_connected", "age_seconds": None}}}}
        answer = format_overview(snapshot)
        self.assertIn("369 из 1000 МиБ", answer)
        self.assertIn("wg_apt2 - нет handshake", answer)

    def test_domain_without_evidence(self):
        from ai_agent.local_answers import format_domain
        result = {"domain": "example.org", "dns": {}, "global_tproxy_active": True,
                  "manual_list_matching_sections": [], "observed_chains": [
                      {"inbound_type": "mixed", "chains": ["main-out"]}]}
        answer = format_domain(result, False)
        self.assertIn("не подтверждён", answer)
        self.assertNotIn("main-out", answer)

    def test_up_without_handshake(self):
        registry = Mock()
        registry.invoke_read_only.return_value = {"data": {"r3s_ping": False, "tunnels": {
            "wg_apt2": {"netifd_up": True, "statistics": {"rx_bytes": 0},
                        "handshake": {"status": "never_connected", "age_seconds": None}}}}}
        message = local_answer("Что с туннелем до Щёкино?", registry, None)
        self.assertIn("UP", message)
        self.assertIn("не ответил", message)
        self.assertIn("RX 0 байт", message)

    def test_short_readings(self):
        registry = Mock()
        registry.invoke_read_only.return_value = {"data": {"cpu_temperatures_celsius": [
            {"zone": "package-thermal", "celsius": 40}, {"zone": "gpu", "celsius": 55}]}}
        self.assertEqual(local_answer("Какая температура CPU?", registry, None), "CPU до 40 °C.")
        registry.invoke_read_only.return_value = {"data": {"domain": "example.org",
            "adguard": {"status": "sinkhole"}, "singbox_direct": {"status": "resolved"},
            "dnsmasq_local_5353": {"status": "resolved"}}}
        answer = local_answer("Проверь DNS example.org", registry, None)
        self.assertIn("AdGuard - возможная блокировка", answer)
        self.assertEqual(answer.count("есть A-запись"), 1)
