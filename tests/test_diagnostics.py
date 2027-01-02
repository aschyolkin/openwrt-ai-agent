import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ai_agent.errors import AgentError, ValidationError
from ai_agent.registry import ExecClass, ToolRegistry
from ai_agent.router_overview import collect_overview
from ai_agent.tools import register_all

MODULE = "ai_agent.tools.diagnostics"
DIRECT = {"ok": True, "addresses": ["198.18.1.1"]}


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.registry = ToolRegistry()
        register_all(self.registry)
        self.context = SimpleNamespace(ubus=Mock(), uci=Mock())

    def read(self, name, **arguments):
        return self.registry.invoke_read_only(name, self.context, arguments)["data"]

    def test_schema(self):
        for name in ("tunnel_health", "dns_chain_health", "router_health", "routing_explain"):
            self.assertEqual(self.registry.get(name).exec_class, ExecClass.READ_ONLY)
            with self.assertRaises(ValidationError):
                self.read(name, command="arbitrary")
        with self.assertRaises(ValidationError):
            self.read("routing_explain")
        with self.assertRaises(ValidationError):
            self.read("dns_chain_health", domain="example.org/path")

    @patch(MODULE + ".dns_query")
    def test_dns_sinkhole_is_distinct_from_timeout(self, query):
        for answer, status in (
            ({"ok": True, "addresses": ["0.0.0.0"]}, "sinkhole"),
            ({"ok": False, "addresses": [], "returncode": 9}, "unavailable"),
            ({"ok": False, "addresses": [], "returncode": 0}, "no_a_record"),
        ):
            query.side_effect = [DIRECT, answer, DIRECT]
            data = self.read("dns_chain_health")
            self.assertEqual(query.call_args.args[-2:], ("127.0.0.1", 5353))
            self.assertEqual(data["domain"], "example.org")
            self.assertEqual(data["singbox_direct"]["status"], "fakeip")
            self.assertEqual(data["adguard"]["status"], status)
            self.assertEqual(data["possible_filtering"], status == "sinkhole")

    @patch(MODULE + ".netshift_singbox._selectors", return_value={"main-out": {"now": "node"}, "unrelated": {"now": "private"}})
    @patch(MODULE + ".process_running", return_value=True)
    @patch(MODULE + ".service_health._firewall_interception_active", return_value={"checked": False})
    @patch(MODULE + ".netshift_singbox._clash_request")
    @patch(MODULE + ".netshift_singbox.dns_query", return_value=DIRECT)
    @patch(MODULE + ".dns_query", return_value=DIRECT)
    def test_routing_exact_host_and_missing_evidence(self, agh, dns, clash, *_):
        self.context.uci.get_all.return_value = {"main": {".type": "section"}}
        self.context.uci.get.return_value = "*.example.org"
        unrelated = {"metadata": {"host": "other.example.org"}, "chains": ["private"]}
        matched = {"metadata": {"host": "WWW.Example.org.", "type": "TProxy", "sourceIP": "private"}, "chains": ["main"]}
        clash.side_effect = [{"connections": [unrelated, matched]}, {"connections": [unrelated]},
                             AgentError("failed", "private")]
        for expected in (True, False, None):
            data = self.read("routing_explain", domain="www.example.org")
            self.assertEqual(data["manual_list_matching_sections"], ["main"])
            self.assertIs(data["active_traffic_observed"], expected)
            self.assertIsNone(data["global_tproxy_active"])
            self.assertNotIn("private", str(data))
            if expected:
                self.assertEqual(data["observed_chains"], [{"inbound_type": "TProxy", "chains": ["main"]}])
                self.assertEqual(data["matching_selectors"], {"main-out": "node"})
        self.assertEqual(dns.call_count, 3)
        self.assertEqual(agh.call_count, 3)

    @patch("ai_agent.router_overview.collect_logread", return_value=[])
    @patch("ai_agent.tools.system.sys_resource_usage", return_value={"cpu_percent": 3})
    @patch(MODULE + ".network.net_device_stats", return_value={"exists": True, "statistics": {"rx_bytes": 42}})
    @patch(MODULE + ".health_check.tunnel_snapshot")
    def test_overview_caches_only_resources(self, handshakes, device, resources, _):
        self.context.ubus.call.side_effect = OSError()
        handshakes.return_value = {name: {"age_seconds": None, "status": "unknown"}
                                   for name in ("wg_apt2", "wg_awg", "wg_awg2")}
        with patch("ai_agent.router_overview.time.monotonic", side_effect=[0, 0, 4, 5, 5]):
            for age in (0, 4, 0):
                data = collect_overview(self.registry, self.context)
                self.assertEqual(data["resources_age_seconds"], age)
                self.assertIsNone(data["interfaces"])
                self.assertIsNone(data["procd_services"])
                self.assertEqual(data["tunnels"]["wg_awg2"]["statistics"]["rx_bytes"], 42)
        self.assertEqual(resources.call_count, 2)
        self.assertEqual(handshakes.call_count, 3)
        self.assertEqual(device.call_count, 9)

    @patch(MODULE + ".health_check.r3s_reachable", side_effect=[False, OSError()])
    @patch(MODULE + ".health_check.tunnel_snapshot", return_value={"wg_apt2": {"status": "never_connected"}})
    @patch(MODULE + ".network.net_device_stats")
    def test_tunnel_counter_delta_and_reset(self, device, *_):
        device.side_effect = [
            {"exists": True, "statistics": {"rx_bytes": 55, "tx_dropped": 1}},
            {"exists": True, "statistics": {"rx_bytes": 0, "tx_dropped": 3}},
        ]
        first = self.read("tunnel_health")
        self.assertFalse(first["r3s_ping"])
        self.assertIsNone(first["tunnels"]["wg_apt2"]["delta"])
        second = self.read("tunnel_health")
        self.assertIsNone(second["r3s_ping"])
        self.assertEqual(second["tunnels"]["wg_apt2"]["delta"]["counters"], {"tx_dropped": 2})
