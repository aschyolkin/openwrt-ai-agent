from __future__ import annotations

import unittest
from unittest.mock import patch

from ai_agent import metrics


class CpuUsagePercentTests(unittest.TestCase):
    def test_computes_usage_from_two_samples(self):
        before = {"cpu": [100, 0, 100, 800, 0, 0, 0, 0, 0, 0]}
        after = {"cpu": [150, 0, 150, 850, 0, 0, 0, 0, 0, 0]}
        with patch("ai_agent.metrics.time.sleep"), \
                patch("ai_agent.metrics.read_proc_stat_cpu_lines", side_effect=[before, after]):
            usage = metrics.cpu_usage_percent()
        self.assertIn("cpu", usage)
        self.assertGreater(usage["cpu"], 0.0)


class CpuTemperaturesTests(unittest.TestCase):
    def test_missing_thermal_dir_returns_empty_list(self):
        with patch("pathlib.Path.is_dir", return_value=False):
            self.assertEqual(metrics.cpu_temperatures(), [])


if __name__ == "__main__":
    unittest.main()
