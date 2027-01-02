from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from ai_agent.config import AgentConfig
from ai_agent.core import AgentCore
from ai_agent.errors import AgentError
from ai_agent.llm_client import LLMClient, Orchestrator
from ai_agent.storage.sessions import SessionStore


class LocalChatTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        config = AgentConfig(
            state_dir=temporary.name, secrets_path=str(Path(temporary.name) / "missing"),
            system_prompt_path=str(Path(temporary.name) / "prompt"), conversation_max_chars=4000,
        )
        with patch("ai_agent.core.requests.Session"):
            self.core = AgentCore(config)
        self.addCleanup(self.core.sessions.connection.close)
        self.core.startup_warnings = ["startup warning"]
        self.read = Mock(return_value={"data": {"uptime_seconds": 3660, "memory": {"MemAvailable": "2048 kB"}}})
        self.core.registry.invoke_read_only = self.read

    def test_local_chat_without_key_records_each_turn_once_and_consumes_warnings(self):
        first = self.core.chat("local", " uptime ")
        self.assertEqual(first["message"], "Без перезагрузки 0 д 1 ч 1 мин.")
        self.assertEqual(first["warnings"], ["startup warning"])
        self.assertEqual(first["model_route"], "local")
        self.assertEqual(first["usage"]["llm_calls"], 0)
        second = self.core.chat("local", "Сколько свободной памяти?")
        self.assertEqual(second["message"], "Доступно 2 МиБ памяти.")
        self.assertNotIn("warnings", second)
        self.assertEqual(self.core.sessions.history("local"), [
            {"role": "user", "content": "uptime"},
            {"role": "assistant", "content": first["message"]},
            {"role": "user", "content": "Сколько свободной памяти?"},
            {"role": "assistant", "content": second["message"]},
        ])
        self.assertEqual(self.core.sessions.usage_history("local"), [])
        self.core.http.post.assert_not_called()

    def test_missing_key_and_model_status_preserve_history_and_warnings(self):
        self.assertTrue(self.core.chat("local", "/model")["ok"])
        self.assertEqual(self.core.chat("local", "привет")["error"], "missing_api_key")
        self.read.assert_not_called()
        for error in (OSError("unreadable"), AgentError("tool_failed", "failure")):
            self.read.side_effect = error
            result = self.core.chat("local", "uptime")
            self.assertEqual(result["error"], "missing_api_key")
            self.assertEqual(result["session_id"], "local")
        self.assertEqual(self.core.sessions.history("local"), [])
        self.assertEqual(self.core.startup_warnings, ["startup warning"])

    def test_invalid_input_is_rejected_before_local_tools_without_key(self):
        for message, code in (("  ", "empty_message"), ("uptime" + " " * 8192, "message_too_large"),
                              ("uptime" + "?" * 4000, "conversation_budget_exceeded")):
            with self.subTest(code=code), self.assertRaises(AgentError) as raised:
                self.core.chat("local", message)
            self.assertEqual(raised.exception.code, code)
        self.read.assert_not_called()
        self.assertEqual(self.core.sessions.history("local"), [])

    def test_configured_client_handles_local_failure_and_skips_local_check_on_follow_up(self):
        client = Mock(model="fake")
        client.chat.side_effect = [{"content": "fallback"}, {"content": "continued"}]
        self.read.side_effect = OSError("unreadable")
        chat = Orchestrator(client, self.core.registry, Mock(), self.core.sessions, None, "prompt")
        session = self.core.sessions.ensure_session("local")
        self.assertEqual(chat.chat(session, "uptime")["message"], "fallback")
        self.assertEqual(chat.chat(session, "uptime", persist_user=False)["message"], "continued")
        self.read.assert_called_once()
        self.assertEqual([m["role"] for m in self.core.sessions.history(session)], ["user", "assistant", "assistant"])


class LLMClientFailureTests(unittest.TestCase):
    def test_success_exposes_usage_and_request_sizes_to_orchestrator(self):
        response = Mock(status_code=200)
        response.headers = {"x-request-id": "request-usage"}
        response.json.return_value = {
            "choices": [{"message": {"role": "assistant", "content": "готово"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 5842, "completion_tokens": 413, "total_tokens": 6255,
                "prompt_tokens_details": {"cached_tokens": 1200},
            },
        }
        http = Mock()
        http.post.return_value = response
        client = LLMClient("https://example.invalid/v1", "secret-api-key-value", "model", session=http)
        result = client.chat([{"role": "user", "content": "статус"}], [{"type": "function"}])
        self.assertEqual(result["_usage"]["total_tokens"], 6255)
        self.assertEqual(result["_usage"]["cached_tokens"], 1200)
        self.assertEqual(result["_request_metrics"]["tools_count"], 1)
        self.assertEqual(result["_request_metrics"]["request_id"], "request-usage")

    def test_tool_requests_resend_reasoning_content_for_every_assistant_turn(self):
        response = Mock(status_code=200)
        response.headers = {}
        response.json.return_value = {"choices": [{"message": {"role": "assistant", "content": "ок"}, "finish_reason": "stop"}]}
        http = Mock()
        http.post.return_value = response
        client = LLMClient("https://example.invalid", "secret-api-key-value", "model", session=http)
        history = [
            {"role": "user", "content": "старый вопрос"},
            {"role": "assistant", "content": "старый ответ"},
            {"role": "assistant", "content": "", "reasoning_content": "думаю", "tool_calls": []},
        ]
        client.chat(history, [{"type": "function"}])
        sent = http.post.call_args.kwargs["json"]["messages"]
        self.assertEqual(sent[1]["reasoning_content"], "")
        self.assertEqual(sent[2]["reasoning_content"], "думаю")
        self.assertNotIn("reasoning_content", sent[0])
        self.assertNotIn("reasoning_content", history[1])

        client.chat(history, [])
        self.assertNotIn("reasoning_content", http.post.call_args.kwargs["json"]["messages"][1])

    def test_network_failure_is_retryable_and_contains_no_secret(self):
        http = Mock()
        http.post.side_effect = requests.Timeout("upstream timeout")
        client = LLMClient("https://example.invalid/v1", "secret-api-key-value", "model", session=http)

        with self.assertRaises(AgentError) as raised:
            client.chat([], [])

        self.assertEqual(raised.exception.code, "llm_unavailable")
        self.assertTrue(raised.exception.retryable)
        self.assertNotIn("secret-api-key-value", str(raised.exception))

    def test_server_error_is_retryable_and_exposes_only_request_metadata(self):
        response = Mock(status_code=503)
        response.headers = {"x-request-id": "request-123"}
        http = Mock()
        http.post.return_value = response
        client = LLMClient("https://example.invalid/v1", "secret-api-key-value", "model", session=http)

        with self.assertRaises(AgentError) as raised:
            client.chat([], [])

        self.assertEqual(raised.exception.code, "llm_api_error")
        self.assertTrue(raised.exception.retryable)
        self.assertEqual(raised.exception.details["status"], 503)
        self.assertEqual(raised.exception.details["request_id"], "request-123")
        self.assertNotIn("secret-api-key-value", str(raised.exception))

    def test_orchestrator_failure_does_not_create_pending_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            sessions = SessionStore(str(Path(temporary) / "sessions.sqlite"))
            session_id = sessions.ensure_session("llm-failure")
            client = Mock()
            client.chat.side_effect = AgentError("llm_unavailable", "upstream unavailable", retryable=True)
            actions = Mock()
            orchestrator = Orchestrator(client, Mock(), actions, sessions, None, "test prompt")

            with self.assertRaises(AgentError) as raised:
                orchestrator.chat(session_id, "проверь статус")

            self.assertEqual(raised.exception.code, "llm_unavailable")
            actions.plan.assert_not_called()
            self.assertEqual(sessions.list_actions(), [])


if __name__ == "__main__":
    unittest.main()
