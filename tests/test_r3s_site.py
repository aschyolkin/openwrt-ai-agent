import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ai_agent import r3s_site as site


class SiteTests(unittest.TestCase):
    def test_transitions(self):
        state = {}
        for ip, error in [('192.0.2.1', None), (None, 'offline'), ('192.0.2.1', None)]:
            site.update(state, ip, error, [1])
        self.assertFalse(state['pending'])
        for _ in range(6):
            site.update(state, '192.0.2.2', 'DNS', [1])
        self.assertEqual(len(state['pending']), 2)
        self.assertIn('192.0.2.1 → 192.0.2.2', state['pending'][0][1])
        for _ in range(2):
            site.update(state, '192.0.2.2', None, [1])
        self.assertEqual(len(state['pending']), 3)

    @patch.object(site, 'probe', return_value=None)
    @patch.object(site, 'wan_ip', side_effect=['192.0.2.1','192.0.2.2','192.0.2.2','192.0.2.2'])
    def test_retry_and_stable_storage(self, wan, probe):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'state.json'
            bot = Mock()
            bot.send_message.side_effect = [site.TelegramError('offline'), None]
            for expected in (0, 1, 0):
                self.assertEqual(site.run(bot, [1], path)['pending'], expected)
            with patch.object(site, 'save') as write:
                site.run(bot, [1], path)
                write.assert_not_called()
            self.assertEqual(bot.send_message.call_count, 2)

    @patch.object(site.socket, 'gethostbyname_ex', return_value=('', [], ['192.0.2.1']))
    @patch.object(site.subprocess, 'run')
    @patch.object(site.subprocess, "check_output", return_value="tcp dport 443 dnat ip to 10.110.111.2:30021")
    def test_https(self, rules, curl, dns):
        self.assertIn('DNS', site.probe('192.0.2.2'))
        curl.return_value.returncode = 0
        for code in ['503 20','200 0','200 30']:
            curl.return_value.stdout = code + ' https://www.ai-shepni.ru/'
            self.assertEqual(site.probe('192.0.2.1') is None, code == '200 30')
        curl.return_value.returncode = 60
        self.assertIn('TLS', site.probe('192.0.2.1'))
        rules.return_value = ''
        self.assertIn('WAN TCP 443', site.probe('192.0.2.1'))

    @patch.object(site, "wan_ip", side_effect=site.subprocess.TimeoutExpired("ifstatus", 4))
    def test_wan_query_failure(self, wan):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'state.json'
            bot = Mock()
            for _ in range(3):
                site.run(bot, [1], path)
            bot.send_message.assert_called_once()
