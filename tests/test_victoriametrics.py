from __future__ import annotations

import unittest
from unittest.mock import MagicMock

import requests

from ai_agent.errors import AgentError
from ai_agent.victoriametrics import VictoriaMetricsClient


class VictoriaMetricsClientTests(unittest.TestCase):
    def _client(self, session):
        return VictoriaMetricsClient("http://10.110.111.2:8428", session)

    def test_returns_value_from_result(self):
        session = MagicMock()
        session.get.return_value = MagicMock(
            status_code=200,
            json=lambda: {"data": {"result": [{"value": [1758000000, "42.5"]}]}},
        )
        client = self._client(session)
        self.assertEqual(client.instant_query("node_nf_conntrack_entries"), 42.5)

    def test_empty_result_returns_none(self):
        session = MagicMock()
        session.get.return_value = MagicMock(status_code=200, json=lambda: {"data": {"result": []}})
        client = self._client(session)
        self.assertIsNone(client.instant_query("node_nf_conntrack_entries"))

    def test_network_error_raises_retryable_agent_error(self):
        session = MagicMock()
        session.get.side_effect = requests.ConnectionError("no route to host")
        client = self._client(session)
        with self.assertRaises(AgentError) as ctx:
            client.instant_query("node_nf_conntrack_entries")
        self.assertEqual(ctx.exception.code, "victoriametrics_unavailable")
        self.assertTrue(ctx.exception.retryable)

    def test_http_error_status_raises(self):
        session = MagicMock()
        session.get.return_value = MagicMock(status_code=500, json=lambda: {})
        client = self._client(session)
        with self.assertRaises(AgentError) as ctx:
            client.instant_query("node_nf_conntrack_entries")
        self.assertEqual(ctx.exception.code, "victoriametrics_api_error")
        self.assertTrue(ctx.exception.retryable)

    def test_malformed_response_raises(self):
        session = MagicMock()
        session.get.return_value = MagicMock(status_code=200, json=lambda: {"unexpected": True})
        client = self._client(session)
        with self.assertRaises(AgentError) as ctx:
            client.instant_query("node_nf_conntrack_entries")
        self.assertEqual(ctx.exception.code, "victoriametrics_invalid_response")


if __name__ == "__main__":
    unittest.main()
