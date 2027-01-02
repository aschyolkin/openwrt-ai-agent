import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock

from ai_agent.log_monitor import LogMonitor, buffered_events, prepare_candidates, recent_or_new_lines, suspicious_lines
from ai_agent.log_monitor_main import runtime_state
from ai_agent.telegram import FakeTelegramClient


NOW = datetime(2026, 8, 28, 12, 0, 0)


class LogMonitorTests(unittest.TestCase):
    def test_buffer_preserves_watchdog_after_rotation_without_leaking_network_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.json"
            line = "Fri Aug 28 11:00:00 2026 kern.crit kernel: watchdog reset on 192.0.2.1 private.example"
            buffered_events([line], NOW, path=path, save=True)
            events = buffered_events([], NOW, path=path)
            self.assertIn("kern.crit", events[0])
            self.assertNotIn("192.0.2.1", path.read_text())
            self.assertNotIn("private.example", path.read_text())
            llm = Mock()
            llm.chat.side_effect = RuntimeError("offline")
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [1], str(Path(temporary) / "state.json"))
            result = monitor.run(events, NOW, {"ai_agent": "ready"})
            self.assertTrue(result["alerted"])
            self.assertIn("watchdog reset", telegram.sent[0]["text"])
            self.assertIn("kern.crit", llm.chat.call_args.args[0][1]["content"])
            self.assertFalse(monitor.run(events, NOW)["alerted"])

    def test_watchdog_survives_both_buffer_and_model_limits(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.json"
            lines = ["Fri Aug 28 11:00:00 2026 kern.crit kernel: watchdog reset"]
            lines.extend(f"Fri Aug 28 11:00:01 2026 daemon.err test: failure {i}" for i in range(600))
            events = buffered_events(lines, NOW, path=path, save=True)
            self.assertEqual(len(events), 512)
            self.assertEqual(buffered_events(lines, NOW, path=path, save=True), events)
            llm = Mock()
            llm.chat.side_effect = RuntimeError("offline")
            monitor = LogMonitor(llm, FakeTelegramClient(), [1], str(Path(temporary) / "state.json"))
            result = monitor.run(events, NOW)
            self.assertEqual(result["candidates"], 120)
            self.assertTrue(result["alerted"])

    def test_buffer_suppresses_only_local_upstream_in_maintenance_window(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.json"
            lines = [
                "Fri Aug 28 11:00:00 2026 user.notice netshift: Stopped sing-box health monitor",
                "Fri Aug 28 11:00:01 2026 user.notice AdGuardHome: [error] exchange failed upstream=127.0.0.42:53 connection refused",
                "Fri Aug 28 11:00:02 2026 daemon.err ai-agent-telegram: Telegram polling failed",
                "Fri Aug 28 11:00:03 2026 user.notice AdGuardHome: [error] exchange failed upstream=192.0.2.1:53 connection refused",
                "Fri Aug 28 11:00:05 2026 user.notice netshift: Started sing-box health monitor",
                "Fri Aug 28 11:02:00 2026 user.notice AdGuardHome: [error] exchange failed upstream=127.0.0.42:53 connection refused",
            ]
            buffered_events(lines[:3], NOW, path=path, save=True)
            events = buffered_events(lines[3:], NOW, path=path)
            candidates, meta = prepare_candidates(events, NOW)
            self.assertEqual(meta["maintenance_suppressed"], 2)
            self.assertEqual([line[11:19] for line in candidates], ["11:00:03", "11:02:00"])
            self.assertNotIn("192.0.2.1", str(events))
            self.assertNotIn("127.0.0.42", str(events))

    def test_buffer_counts_dns_bursts_once_across_overlapping_reads_and_rotation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.json"
            prefix = "Fri Aug 28 11:00:00 2026 daemon.err AdGuardHome: dnsproxy: unpacking udp packet "
            lines = [prefix + "bad rdata private.example"] * 620
            buffered_events(lines, NOW, path=path, save=True)
            lines.append(prefix + "buffer size too small")
            lines.append("Fri Aug 28 11:00:01 2026 daemon.err AdGuardHome: dnsproxy: reading msg proto=tcp unexpected EOF")
            buffered_events(lines, NOW, path=path, save=True)
            buffered_events(lines, NOW, path=path, save=True)
            events = buffered_events([], NOW, path=path)
            self.assertNotIn("private.example", path.read_text())
            self.assertNotIn("unpacking", path.read_text())
            llm = Mock()
            monitor = LogMonitor(llm, FakeTelegramClient(), [1], str(Path(temporary) / "state.json"))
            result = monitor.run(events, NOW)
            self.assertEqual(result["malformed_dns"], 622)
            self.assertEqual(result["malformed_dns_types"], {
                "bad_rdata": 620, "buffer_too_small": 1, "unexpected_eof": 1,
            })
            self.assertEqual(result["malformed_dns_first"], "2026-08-28T11:00:00")
            self.assertEqual(result["malformed_dns_last"], "2026-08-28T11:00:01")
            self.assertEqual(monitor.run(events, NOW)["malformed_dns"], 0)
            llm.chat.assert_not_called()

    def test_cursor_in_netshift_window_keeps_stop_marker_and_dns_counts(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.json"
            llm = Mock()
            monitor = LogMonitor(llm, FakeTelegramClient(), [1], str(Path(temporary) / "state.json"))
            lines = [
                "Fri Aug 28 11:00:00 2026 user.notice netshift: Stopped sing-box health monitor",
                "Fri Aug 28 11:00:01 2026 daemon.err AdGuardHome: dnsproxy: unpacking udp packet bad rdata",
            ]
            first = monitor.run(buffered_events(lines, NOW, path=path, save=True), NOW)
            self.assertEqual(first["malformed_dns"], 1)
            lines.extend([
                "Fri Aug 28 11:00:02 2026 daemon.err AdGuardHome: dnsproxy: unpacking udp packet bad rdata",
                "Fri Aug 28 11:00:03 2026 daemon.err AdGuardHome: exchange failed upstream=127.0.0.42:53 connection refused",
                "Fri Aug 28 11:00:04 2026 user.notice netshift: Started sing-box health monitor",
            ])
            buffered_events(lines, NOW, path=path, save=True)
            second = monitor.run(buffered_events([], NOW, path=path, save=True), NOW)
            self.assertEqual(second["malformed_dns"], 1)
            self.assertEqual(second["maintenance_suppressed"], 1)
            llm.chat.assert_not_called()

    def test_mixed_instances_do_not_confirm_recovery(self):
        ubus = Mock()
        ubus.call.return_value = {"sing-box": {"instances": {
            "one": {"running": True}, "two": {"running": False, "respawn": {"retry": 5}},
        }}}
        self.assertEqual(runtime_state(ubus)["sing_box"], "degraded")

    def test_recovery_requires_matching_service_for_every_event(self):
        ssh = "Fri Aug 28 11:00:00 2026 authpriv.err dropbear[1]: authentication failure"
        service = "Fri Aug 28 11:00:01 2026 daemon.err sing-box[2]: failed to start"
        auth = "Fri Aug 28 11:00:02 2026 daemon.err ai-agent[3]: unauthorized"
        healthy = {"ai_agent": "ready", "telegram": "running", "adguardhome": "running", "sing_box": "running"}
        for lines, state, alert in (
            ([ssh], {"ai_agent": "ready"}, True),
            ([ssh, service], healthy, True),
            ([auth], healthy, True),
            ([service], {"ai_agent": "ready"}, True),
            ([service], {"sing_box": "stopped"}, True),
            ([service], {"sing_box": "running"}, False),
        ):
            with self.subTest(lines=lines, state=state), tempfile.TemporaryDirectory() as temporary:
                llm = Mock()
                llm.chat.return_value = {"content": '{"severity":"critical","title":"Сбой"}'}
                monitor = LogMonitor(llm, FakeTelegramClient(), [1], str(Path(temporary) / "state.json"))
                events = buffered_events(lines, NOW, path=Path(temporary) / "events.json")
                result = monitor.run(events, NOW, current_state=state)
                self.assertEqual(result["alerted"], alert)
                self.assertEqual(result.get("suppressed_recovered", False), not alert)

    def test_recent_window_and_cursor(self):
        lines = ["Fri Aug 28 07:00:00 old", "Fri Aug 28 09:00:00 warning failed", "Fri Aug 28 11:00:00 error"]
        self.assertEqual(recent_or_new_lines(lines, {}, NOW), lines[1:])
        state = {"last_line_hash": __import__("hashlib").sha256(lines[1].encode()).hexdigest()}
        self.assertEqual(recent_or_new_lines(lines, state, NOW), lines[2:])

    def test_benign_logs_skip_llm_and_alert(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            result = monitor.run(["Fri Aug 28 11:00:00 daemon.notice service started"], NOW)
            self.assertFalse(result["alerted"])
            llm.chat.assert_not_called()

    def test_warning_is_redacted_and_sent_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            llm.chat.return_value = {"content": '{"severity":"critical","title":"Сбой DNS","summary":"Повторы","evidence":["timeout"],"recommended_actions":["проверить DNS"]}'}
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            line = "Fri Aug 28 11:00:00 daemon.err token=abc123456789 error to 8.8.8.8 example.com"
            first = monitor.run([line], NOW)
            second = monitor.run([line], NOW)
            self.assertTrue(first["alerted"])
            self.assertFalse(second["alerted"])
            sent_payload = llm.chat.call_args.args[0][1]["content"]
            self.assertNotIn("abc123456789", sent_payload)
            self.assertNotIn("8.8.8.8", sent_payload)
            self.assertEqual(len(telegram.sent), 1)

    def test_warning_is_never_sent(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            llm.chat.return_value = {"content": '{"severity":"warning","title":"DNS","summary":"x","evidence":[],"recommended_actions":[]}'}
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [1], str(Path(temporary) / "state.json"))
            result = monitor.run(["Fri Aug 28 11:00:00 daemon.err sing-box: dial tcp: i/o timeout"], NOW)
            self.assertFalse(result["alerted"])
            self.assertEqual(telegram.sent, [])

    def test_quiet_hours_skip_everything(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [1], str(Path(temporary) / "state.json"))
            for hour, minute in ((0, 0), (3, 20), (7, 29)):
                result = monitor.run(["Fri Aug 28 02:00:00 kernel: I/O error"], datetime(2026, 8, 28, hour, minute))
                self.assertEqual(result["skipped"], "quiet_hours")
            llm.chat.assert_not_called()
            self.assertEqual(telegram.sent, [])
            self.assertFalse((Path(temporary) / "state.json").exists())
            result = monitor.run([], datetime(2026, 8, 28, 7, 30))
            self.assertNotIn("skipped", result)

    def test_telegram_token_in_transport_trace_is_redacted_before_llm(self):
        with tempfile.TemporaryDirectory() as temporary:
            token = "1234567890:AAGabcdefghijklmnopqrstuvwxyz_123456"
            llm = Mock()
            llm.chat.return_value = {"content": '{"severity":"none","title":"","summary":"","evidence":[],"recommended_actions":[]}'}
            monitor = LogMonitor(
                llm, FakeTelegramClient(), [4242],
                str(Path(temporary) / "state.json"),
            )
            line = (
                "Fri Aug 28 11:00:00 daemon.err ProxyError: failed URL "
                f"https://api.telegram.org/bot{token}/sendMessage"
            )
            monitor.run([line], NOW)
            sent_payload = llm.chat.call_args.args[0][1]["content"]
            self.assertNotIn(token, sent_payload)
            self.assertIn("***redacted-telegram-token***", sent_payload)

    def test_critical_fallback_alerts_when_llm_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            llm.chat.side_effect = RuntimeError("offline")
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            result = monitor.run(["Fri Aug 28 11:00:00 kern.crit kernel panic detected"], NOW)
            self.assertTrue(result["alerted"])
            self.assertEqual(result["severity"], "critical")

    def test_recovered_service_is_suppressed_not_alerted(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            llm.chat.return_value = {"content": '{"severity":"critical","title":"ai-agent failed","summary":"duplicate tool","evidence":["duplicate"],"recommended_actions":[]}'}
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            result = monitor.run(
                ["Fri Aug 28 11:00:00 daemon.err ai-agent failed duplicate tool"], NOW,
                current_state={"ai_agent": "ready", "telegram": "running"},
            )
            self.assertEqual(result["severity"], "none")
            self.assertTrue(result["suppressed_recovered"])
            self.assertFalse(result["alerted"])
            self.assertEqual(telegram.sent, [])

    def test_suspicious_filter_removes_expected_disconnect_noise(self):
        lines = [
            "Fri Aug 28 11:00:00 authpriv.err dropbear[1]: Exit root: Disconnect received",
            "Fri Aug 28 11:00:30 cron.err crond[1]: USER root pid 2 cmd /usr/bin/ai-agent-metrics-sample",
            "Fri Aug 28 11:01:00 daemon.err sing-box failed",
        ]
        self.assertEqual(len(suspicious_lines(lines)), 1)

    def test_netshift_maintenance_transients_are_suppressed_without_llm(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            lines = [
                "Fri Aug 28 11:00:00 user.notice netshift: Stopped sing-box health monitor",
                "Fri Aug 28 11:00:01 user.notice netshift: Stop sing-box",
                "Fri Aug 28 11:00:02 user.notice AdGuardHome: [error] dnsproxy: exchange failed "
                'upstream=127.0.0.42:53 err="connection refused"',
                "Fri Aug 28 11:00:04 daemon.err ai-agent-telegram: Telegram polling failed; retry in 1s",
                "Fri Aug 28 11:00:11 user.notice netshift: Started sing-box health monitor",
            ]
            result = monitor.run(lines, NOW, current_state={"sing_box": "running", "adguardhome": "running"})
            self.assertEqual(result["maintenance_suppressed"], 2)
            self.assertEqual(result["candidates"], 0)
            self.assertFalse(result["alerted"])
            llm.chat.assert_not_called()

    def test_malformed_dns_burst_never_alerts_and_skips_llm(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            lines = [
                "Fri Aug 28 11:00:00 user.notice AdGuardHome: [error] dnsproxy: "
                'unpacking udp packet err="bad question name: dns: bad rdata"'
                for _ in range(620)
            ]
            result = monitor.run(lines, NOW, current_state={"adguardhome": "running"})
            self.assertEqual(result["malformed_dns"], 620)
            self.assertEqual(result["candidates"], 0)
            self.assertFalse(result["alerted"])
            self.assertEqual(telegram.sent, [])
            llm.chat.assert_not_called()
            self.assertEqual(result["malformed_dns_types"]["bad_rdata"], 620)

    def test_malformed_dns_matches_every_unpack_wording(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            lines = [
                'Fri Aug 28 11:00:00 user.notice AdGuardHome[1]: [error] dnsproxy: unpacking udp packet err="dns: bad rdata"',
                'Fri Aug 28 11:00:01 user.notice AdGuardHome[1]: [error] dnsproxy: unpacking udp packet err="dns: buffer size too small"',
                'Fri Aug 28 11:00:02 user.notice AdGuardHome: [error] dnsproxy: unpacking udp packet err="bad question name: dns: bad rdata"',
                'Fri Aug 28 11:00:03 user.notice AdGuardHome: [error] dnsproxy: reading msg proto=tcp err="unexpected EOF"',
                'Fri Aug 28 11:00:04 user.notice AdGuardHome[1]: [error] dnsproxy: handling tcp; unpacking msg err="bad question name: dns: buffer size too small"',
            ]
            result = monitor.run(lines, NOW, current_state={"adguardhome": "running"})
            self.assertEqual(result["malformed_dns"], 5)
            self.assertEqual(result["candidates"], 0)
            self.assertFalse(result["alerted"])
            llm.chat.assert_not_called()

    def test_real_problem_next_to_malformed_dns_still_alerts(self):
        with tempfile.TemporaryDirectory() as temporary:
            llm = Mock()
            llm.chat.return_value = {"content": json.dumps({
                "severity": "critical", "title": "sing-box упал",
                "summary": "Процесс sing-box остановлен.",
                "evidence": ["sing-box: panic"], "recommended_actions": ["Перезапустить sing-box"],
            })}
            telegram = FakeTelegramClient()
            monitor = LogMonitor(llm, telegram, [4242], str(Path(temporary) / "state.json"))
            lines = [
                'Fri Aug 28 11:00:00 user.notice AdGuardHome[1]: [error] dnsproxy: unpacking udp packet err="dns: bad rdata"'
                for _ in range(300)
            ] + ["Fri Aug 28 11:05:00 daemon.err sing-box[123]: panic: runtime error"]
            result = monitor.run(lines, NOW, current_state={"adguardhome": "running"})
            self.assertEqual(result["malformed_dns"], 300)
            self.assertEqual(result["candidates"], 1)
            self.assertTrue(result["alerted"])
            self.assertNotIn("DNS", telegram.sent[0]["text"])

    def test_agent_own_info_lines_are_not_analysed_but_warnings_are(self):
        lines = [
            "Fri Aug 28 11:00:00 daemon.err python3[3049]: ai-agent[3049]: INFO ai-agent.llm: "
            "llm_usage model=deepseek-flash route=complex prompt_tokens=8464 tool_calls=1",
            "Fri Aug 28 11:00:01 daemon.err python3[3049]: ai-agent[3049]: WARNING ai-agent.core: "
            "follow-up turn failed: llm_unavailable",
        ]
        candidates, _meta = prepare_candidates(lines, NOW)
        self.assertEqual(len(candidates), 1)
        self.assertIn("WARNING", candidates[0])

    def test_alert_formatter_enforces_small_hard_limit(self):
        alert = LogMonitor._format_alert({
            "severity": "warning",
            "title": "T" * 500,
            "summary": "S" * 1000,
            "evidence": ["E" * 500 for _ in range(8)],
            "recommended_actions": ["A" * 500 for _ in range(8)],
        })
        self.assertLessEqual(len(alert), 900)
        self.assertNotIn("E" * 161, alert)
        self.assertNotIn("A" * 161, alert)


if __name__ == "__main__":
    unittest.main()
