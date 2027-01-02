import unittest
from unittest.mock import Mock, patch

from ai_agent.llm_client import Orchestrator
from ai_agent.model_router import ModelRouter, complex_read_only_tools_for, read_only_tools_for
from ai_agent.registry import ToolRegistry
from ai_agent.safety.actions import ActionManager
from ai_agent.tools.netshift_singbox import netshift_switch_node


class ModelRouterTests(unittest.TestCase):
    def setUp(self):
        self.simple = Mock(model="glm-5.3-flash")
        self.complex = Mock(model="glm-5.4")
        self.router = ModelRouter(self.simple, self.complex)

    def test_known_read_only_uses_flash(self):
        for message in ("Покажи загрузку CPU", "проверь статус AdGuard", "какая температура CPU?", "/start"):
            with self.subTest(message=message):
                route = self.router.select(message)
                self.assertIs(route.client, self.simple)
                self.assertEqual(route.route, "simple_read_only")

    def test_mutation_always_uses_complex_model(self):
        for message in ("перезапусти netshift", "открой порт 8443", "добавь github.com в main", "проверь и перезапусти Telegram"):
            with self.subTest(message=message):
                route = self.router.select(message)
                self.assertIs(route.client, self.complex)
                self.assertEqual(route.route, "complex")
                self.assertIsNone(route.tool_names)

    def test_unknown_long_and_multiline_use_complex_model(self):
        self.assertIs(self.router.select("разберись почему всё странно").client, self.complex)
        self.assertIs(self.router.select("объясни логику отсутствия соединения сервиса").client, self.complex)
        self.assertIs(self.router.select("покажи статус\nи объясни причины").client, self.complex)
        self.assertIs(self.router.select("проверь " + "x" * 500).client, self.complex)

    def test_network_topic_does_not_override_change_request(self):
        for message in ("Смени ноду в ai_section", "Настрой ai_section", "Поменяй ноду в ai_section",
                        "Проверь статус и смени ноду в ai_section", "Выбери другую ноду в ai_section"):
            with self.subTest(message=message):
                route = self.router.select(message)
                self.assertEqual(route.route, "complex")
                self.assertIsNone(route.tool_names)
        lookup = self.router.select("Какие ноды доступны в ai_section?")
        self.assertEqual(lookup.route, "complex_read_only")
        self.assertIn("singbox_active_proxies", lookup.tool_names)
        self.assertNotIn("netshift_switch_node", lookup.tool_names)

    @patch("ai_agent.tools.netshift_singbox._selectors")
    def test_change_node_stops_at_confirmation(self, selectors):
        selectors.return_value = {"ai_section-out": {"now": "old", "all": ["old", "new"]}}
        registry = ToolRegistry()
        spec = registry.register(netshift_switch_node)
        sessions = Mock()
        sessions.history_with_summary.return_value = []
        actions = ActionManager(registry, sessions, Mock(), Mock(), "unused", 300)
        self.complex.chat.return_value = {"tool_calls": [{"id": "switch", "function": {
            "name": "netshift_switch_node", "arguments": '{"selector":"ai_section-out","node":"new"}',
        }}]}
        chat = Orchestrator(self.complex, registry, actions, sessions, None, "prompt", model_router=self.router)
        with patch.object(actions, "_audit"), patch.object(spec, "applier") as apply:
            result = chat.chat("test", "Смени ноду в ai_section на new")
            apply.assert_not_called()
        self.assertEqual(result["status"], "awaiting_confirmation")
        self.assertIn("+ new", result["plan"]["diff"])
        sessions.create_action.assert_called_once()

    def test_simple_topics_get_only_small_relevant_read_only_sets(self):
        route = self.router.select("покажи состояние сетевых интерфейсов")
        self.assertEqual(route.route, "simple_read_only")
        self.assertLessEqual(len(route.tool_names), 5)
        self.assertIn("net_interfaces_status", route.tool_names)
        self.assertNotIn("sys_service_control", route.tool_names)
        telegram = read_only_tools_for("проверь работу телеграм")
        self.assertIn("netshift_service_health", telegram)
        self.assertIn("netshift_check_domain_routing", telegram)

    def test_complex_read_only_uses_small_topic_specific_set(self):
        route = self.router.select("проанализируй, почему Telegram иногда теряет соединение")
        self.assertEqual(route.route, "complex_read_only")
        self.assertLessEqual(len(route.tool_names), 8)
        self.assertIn("netshift_service_health", route.tool_names)
        self.assertIn("sys_logread", route.tool_names)
        self.assertNotIn("netshift_reload", route.tool_names)
        self.assertNotIn("sys_service_control", route.tool_names)

    def test_unknown_complex_keeps_full_tools_for_safety(self):
        route = self.router.select("неизвестное действие со странным объектом")
        self.assertEqual(route.route, "complex")
        self.assertIsNone(route.tool_names)
        self.assertLessEqual(len(complex_read_only_tools_for("разберись почему всё странно")), 8)

    def test_generic_check_without_topic_escalates_to_full_toolset(self):
        # "проверь ещё раз" carries no topic keyword of its own — it's typically
        # a follow-up continuing whatever was just discussed (e.g. a netshift/VPN
        # node outage). Routing it to the cheap model with a guessed, wrong-topic
        # tool set previously let the model answer confidently about nonexistent
        # VPN nodes with zero relevant tools available.
        for message in ("проверь ещё раз", "проверь", "покажи статус"):
            with self.subTest(message=message):
                route = self.router.select(message)
                self.assertIs(route.client, self.complex)
                self.assertEqual(route.route, "complex")
                self.assertIsNone(route.tool_names)

    def test_ambiguity_and_multiple_topics_use_complex_model(self):
        for message in (
            "проверь работу телеграм",
            "покажи правила файрвола",
            "покажи загрузку CPU за вчера",
            "покажи загрузку CPU и статус AdGuard",
            "статус AdGuard для этого домена",
            "какая температура CPU? А что было вчера?",
            "покажи загрузку CPU и реши что делать",
        ):
            with self.subTest(message=message):
                self.assertIs(self.router.select(message).client, self.complex)

    def test_greeting_without_topic_still_uses_cheap_model_with_no_tools(self):
        route = self.router.select("/start")
        self.assertIs(route.client, self.simple)
        self.assertEqual(route.tool_names, ())

    def test_node_and_country_questions_get_netshift_tools(self):
        # "нод"/"страну" alone used to fall through every topic branch (only
        # "netshift|sing-box|vpn|прокс" triggered it) and land on the cheap
        # model with zero tools, even though READ_ONLY_HINTS matched on "нод".
        for message in ("какие ноды доступны для смены страны в ai_section?", "смени ноду на другую страну"):
            with self.subTest(message=message):
                tools = read_only_tools_for(message)
                self.assertIn("singbox_active_proxies", tools)


if __name__ == "__main__":
    unittest.main()
