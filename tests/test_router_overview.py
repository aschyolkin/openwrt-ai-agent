import unittest
from datetime import datetime
from unittest.mock import Mock

from ai_agent.router_overview import OVERVIEW_QUESTION, overview_logs, service_inventory


class RouterOverviewTests(unittest.TestCase):
    def test_general_status_is_separate_from_targeted_diagnostics(self):
        self.assertTrue(OVERVIEW_QUESTION.fullmatch("расскажи как дела"))
        self.assertTrue(OVERVIEW_QUESTION.fullmatch("Покажи общий статус роутера."))
        self.assertTrue(OVERVIEW_QUESTION.fullmatch("все ли нормально работает?"))
        self.assertTrue(OVERVIEW_QUESTION.fullmatch("Всё ли в порядке?"))
        self.assertTrue(OVERVIEW_QUESTION.fullmatch("Проверь, всё ли работает на роутере."))
        self.assertFalse(OVERVIEW_QUESTION.fullmatch("расскажи как дела у zapret"))
        self.assertFalse(OVERVIEW_QUESTION.fullmatch("всё ли нормально работает с DNS?"))

    def test_procd_inventory_reports_new_services_and_supervised_failures(self):
        ubus = Mock()
        ubus.call.return_value = {
            "new-proxy": {"instances": {"main": {"running": True, "command": ["secret"]}}},
            "new-dns": {"instances": {"main": {"running": False, "respawn": {"retry": 5}}}},
            "one-shot": {"instances": {"main": {"running": False}}},
            "firewall": {},
        }
        self.assertEqual(service_inventory(ubus), {
            "new-proxy": {"running_instances": 1, "stopped_supervised_instances": 0},
            "new-dns": {"running_instances": 0, "stopped_supervised_instances": 1},
        })

    def test_recent_logs_include_current_services_and_kernel(self):
        now = datetime(2026, 12, 9, 23, 37)
        current = "Wed Dec  9 23:30:00 2026 daemon.err new-proxy[42]: transport failed"
        kernel = "Wed Dec  9 23:31:00 2026 kern.err kernel: disk error"
        old = "Wed Dec  9 22:00:00 2026 daemon.err new-proxy[42]: old failure"
        removed = "Wed Dec  9 23:32:00 2026 daemon.err zapret[43]: old failure"
        cron = "Wed Dec  9 23:33:00 2026 cron.err crond[44]: USER root pid 45 cmd /etc/netshift-failover.sh"
        events = overview_logs([old, current, current, kernel, removed, cron], {"new-proxy": {}, "crond": {}}, now)
        self.assertEqual([(item["source"], item["message"], item["count"]) for item in events], [
            ("kernel", "disk error", 1),
            ("new-proxy", "transport failed", 2),
        ])
