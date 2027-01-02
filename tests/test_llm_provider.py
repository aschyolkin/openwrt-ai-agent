import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ai_agent.config import AgentConfig
from ai_agent.errors import AgentError
from ai_agent.llm_provider import FailoverLLMClient, provider_state


class FailoverLLMClientTests(unittest.TestCase):
    def test_state_read_error_returns_no_diagnostics_and_logs_only_errno(self):
        with patch.object(Path, "open", side_effect=PermissionError(13, "private diagnostic path")):
            with self.assertLogs("ai-agent.llm", "WARNING") as logs:
                self.assertEqual(provider_state(AgentConfig()), {})
        self.assertIn("errno=13", logs.output[0])
        self.assertNotIn("private diagnostic path", str(logs.output))

    def test_state_write_failure_preserves_primary_result_and_error(self):
        primary = Mock(model="glm", provider="Z.AI")
        primary.chat.return_value = {"content": "response"}
        fallback = Mock()
        failure = AgentError("llm_unavailable", "Timeout", retryable=True)
        with tempfile.TemporaryDirectory() as directory:
            client = FailoverLLMClient(primary, fallback, Path(directory) / "outage")
            with patch("ai_agent.llm_provider.json.dump", side_effect=OSError(28, "private details")):
                with self.assertLogs("ai-agent.llm", "WARNING") as logs:
                    self.assertEqual(client.chat([], []), {"content": "response", "_model": "glm"})
                    primary.chat.side_effect = failure
                    with self.assertRaises(AgentError) as raised:
                        client.chat([], [])
        self.assertIs(raised.exception, failure)
        fallback.chat.assert_not_called()
        self.assertEqual(len(logs.output), 2)
        self.assertNotIn("private details", str(logs.output))

    def test_state_failure_after_fallback_preserves_response(self):
        primary = Mock(model="glm", provider="Z.AI")
        primary.chat.side_effect = AgentError("llm_unavailable", "Timeout")
        fallback = Mock(model="deepseek", provider="DeepSeek")
        fallback.chat.return_value = {"content": "fallback"}
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "outage"
            state.write_text("100", encoding="ascii")
            client = FailoverLLMClient(primary, fallback, state)
            with patch("ai_agent.llm_provider.fcntl.flock", side_effect=[None, OSError(5, "private details")]):
                with self.assertLogs("ai-agent.llm", "WARNING") as logs:
                    self.assertEqual(client.chat([], []), {"content": "fallback", "_model": "deepseek"})
        self.assertNotIn("private details", str(logs.output))

    def test_failed_requests_share_timer_and_success_resets_it(self):
        primary = Mock(model="glm", provider="Z.AI")
        fallback = Mock(model="deepseek", provider="DeepSeek")
        fallback.chat.return_value = {"content": "fallback"}
        primary.chat.side_effect = AgentError("llm_api_error", "Unavailable", {"status": 503})
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "outage"
            chat = FailoverLLMClient(primary, fallback, state)
            monitor = FailoverLLMClient(primary, fallback, state)
            with patch("ai_agent.llm_provider.time.time", return_value=100):
                with self.assertRaises(AgentError):
                    chat.chat([], [])
            with patch("ai_agent.llm_provider.time.time", return_value=999):
                with self.assertRaises(AgentError):
                    monitor.chat([], [])
            fallback.chat.assert_not_called()
            with patch("ai_agent.llm_provider.time.time", return_value=1000):
                self.assertEqual(monitor.chat([], [])["_model"], "deepseek")
            primary.chat.side_effect = None
            primary.chat.return_value = {"content": "recovered"}
            self.assertEqual(chat.chat([], [])["_model"], "glm")
            primary.chat.side_effect = AgentError("llm_unavailable", "Timeout")
            with patch("ai_agent.llm_provider.time.time", return_value=1002):
                with self.assertRaises(AgentError):
                    chat.chat([], [])

    def test_bad_credentials_do_not_use_fallback(self):
        primary = Mock(model="glm", provider="Z.AI")
        primary.chat.side_effect = AgentError("llm_api_error", "Unauthorized", {"status": 401})
        fallback = Mock(model="deepseek", provider="DeepSeek")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "outage"
            state.write_text("100", encoding="ascii")
            with self.assertRaises(AgentError):
                FailoverLLMClient(primary, fallback, state).chat([], [])
            fallback.chat.assert_not_called()
