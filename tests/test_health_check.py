import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from ai_agent.health_check import HealthCheck, tunnel_handshakes
from ai_agent.telegram import FakeTelegramClient

DAY = datetime(2026, 8, 28, 12, 0, 0)
NIGHT = datetime(2026, 8, 28, 3, 0, 0)


def make(directory, handshakes=None, temp=40.0, logs=None, r3s=None):
    telegram = FakeTelegramClient()
    check = HealthCheck(
        telegram, [1], str(Path(directory) / "s.json"),
        handshakes=lambda now: {"wg_awg": 30, "wg_awg2": 30, "wg_apt2": 30, **(handshakes or {})},
        temperature=lambda: temp,
        logs=lambda: logs or [],
        r3s_ping=(r3s if r3s is not None else (lambda: True)),
    )
    return check, telegram


class HealthCheckTests(unittest.TestCase):
    @patch("ai_agent.health_check._run")
    def test_tunnel_handshakes_keeps_freshest_valid_handshake(self, run):
        run.side_effect = [
            "awg0 peer-a 0\nawg0 peer-b 970\nawg0 peer-c 910\nawg0 peer-d 0",
            "wg0 peer-e 0\nwg1 peer-f 1001\nwg2 peer-g invalid",
        ]
        self.assertEqual(tunnel_handshakes(1000), {"awg0": 30, "wg0": None, "wg1": 0})

    def test_healthy_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d)
            self.assertEqual(check.run(DAY)["alerts"], [])
            self.assertEqual(tg.sent, [])

    def test_tunnel_alert_once_per_outage_then_rearms(self):
        with tempfile.TemporaryDirectory() as d:
            hs = {"wg_awg2": 400}
            check, tg = make(d, handshakes=hs)
            check.run(DAY)
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)
            hs["wg_awg2"] = 20
            check.run(DAY)
            hs["wg_awg2"] = 900
            check.run(DAY)
            self.assertEqual(len(tg.sent), 2)

    def test_tunnel_under_five_minutes_is_silent(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, handshakes={"wg_awg2": 299})
            check.run(DAY)
            self.assertEqual(tg.sent, [])

    def test_overheat_needs_consecutive_runs(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, temp=80.0)
            for _ in range(9):
                check.run(DAY)
            self.assertEqual(tg.sent, [])
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)

    def test_storage_error_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, logs=["Fri Aug 28 11:58:00 2026 kern.err kernel: blk_update_request: I/O error, dev mmcblk0"])
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)

    def test_dropbear_terminal_error_does_not_trigger_storage_alert(self):
        line = "Fri Aug 28 11:58:00 2026 authpriv.err dropbear[6326]: ioctl(TIOCSCTTY): I/O error"
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, logs=[line])
            check.run(DAY)
            self.assertEqual(tg.sent, [])

    def test_brute_force_needs_threshold(self):
        line = "Fri Aug 28 11:55:00 2026 auth.warn dropbear[1]: Bad password attempt for 'root' from 1.2.3.4:5"
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, logs=[line] * 4)
            check.run(DAY)
            self.assertEqual(tg.sent, [])
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, logs=[line] * 5)
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)

    def test_r3s_link_alerts_immediately_once_and_rearms(self):
        state = {"ok": False}
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, r3s=lambda: state["ok"], handshakes={"wg_apt2": 9999})
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)
            self.assertIn("Щёкино", tg.sent[0][1] if isinstance(tg.sent[0], tuple) else str(tg.sent[0]))
            check.run(DAY)
            self.assertEqual(len(tg.sent), 1)
            state["ok"] = True
            check.run(DAY)
            state["ok"] = False
            check.run(DAY)
            self.assertEqual(len(tg.sent), 2)

    def test_critical_checks_continue_at_night(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d, handshakes={"wg_awg2": 9999}, r3s=lambda: False)
            check.run(NIGHT)
            check.run(DAY)
            self.assertEqual(len(tg.sent), 2)

    def test_missing_tunnels(self):
        with tempfile.TemporaryDirectory() as d:
            check, tg = make(d)
            check.handshakes = lambda now: {}
            self.assertEqual(len(check.run(DAY)["alerts"]), 3)


if __name__ == "__main__":
    unittest.main()
