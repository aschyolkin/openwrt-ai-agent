import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from ai_agent.conversation import bounded_history, encoded_size
from ai_agent.errors import AgentError
from ai_agent.llm_client import Orchestrator
from ai_agent.registry import ExecClass
from ai_agent.storage.sessions import SessionStore


def exchange(index, content, arguments="{}"):
    call_id = f"c{index}"
    return [
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": call_id, "type": "function", "function": {"name": "probe", "arguments": arguments}},
        ]},
        {"role": "tool", "tool_call_id": call_id, "content": content},
    ]


class ConversationBudgetTests(unittest.TestCase):
    def assert_complete_calls(self, messages):
        pending = []
        for message in messages:
            if message.get("tool_calls"):
                self.assertFalse(pending)
                pending = [call["id"] for call in message["tool_calls"]]
            elif message["role"] == "tool":
                self.assertIn(message["tool_call_id"], pending)
                pending.remove(message["tool_call_id"])
            else:
                self.assertFalse(pending)
        self.assertFalse(pending)

    def test_seven_large_results_stay_within_budget_without_modifying_transcript(self):
        messages = [{"role": "user", "content": "проверь всё"}]
        for index in range(7):
            messages.extend(exchange(index, json.dumps({"text": 'строка"\n' * 2500})))
        original = copy.deepcopy(messages)

        result = bounded_history(messages, 12000)

        self.assertLessEqual(encoded_size(result), 12000)
        self.assertEqual(messages, original)
        self.assertEqual(result[0], messages[0])
        self.assertEqual(len(result), len(messages))
        self.assert_complete_calls(result)
        self.assertTrue(json.loads(result[2]["content"])["context_truncated"])

    def test_drops_entire_older_exchange_when_arguments_alone_exceed_budget(self):
        messages = [{"role": "user", "content": "inspect"}]
        for index in range(4):
            messages.extend(exchange(index, '{"ok":true}', json.dumps({"value": "x" * 2000})))
        result = bounded_history(messages, 4000)
        self.assertLessEqual(encoded_size(result), 4000)
        self.assert_complete_calls(result)
        self.assertEqual(result[-2]["tool_calls"], messages[-2]["tool_calls"])
        self.assertEqual(result[-1], messages[-1])

    def test_parallel_tool_call_group_is_not_split(self):
        first = exchange(0, "large" * 3000, json.dumps({"value": "x" * 3000}))
        first[0]["tool_calls"].append({
            "id": "parallel", "type": "function", "function": {"name": "probe", "arguments": "{}"},
        })
        first.append({"role": "tool", "tool_call_id": "parallel", "content": "result"})
        messages = [{"role": "user", "content": "inspect"}] + first + exchange(1, '{"ok":true}')
        result = bounded_history(messages, 2000)
        self.assertLessEqual(encoded_size(result), 2000)
        self.assert_complete_calls(result)
        self.assertEqual(result[-1]["tool_call_id"], "c1")

    def test_user_request_is_never_silently_truncated(self):
        with self.assertRaises(AgentError) as raised:
            bounded_history([{"role": "user", "content": "x" * 5000}], 4000)
        self.assertEqual(raised.exception.code, "conversation_budget_exceeded")

    def test_history_summary_also_bounds_a_single_large_turn(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SessionStore(str(Path(directory) / "db"))
            self.addCleanup(store.connection.close)
            store.append_message("s", {"role": "user", "content": "inspect"})
            for index in range(7):
                for message in exchange(index, json.dumps({"text": "x" * 16000})):
                    store.append_message("s", message)
            original = store.history("s")
            result = store.history_with_summary("s", 12000)
            self.assertLessEqual(encoded_size(result), 12000)
            self.assert_complete_calls(result)
            self.assertEqual(store.history("s"), original)

    def test_every_llm_iteration_is_bounded_and_full_results_remain_stored(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SessionStore(str(Path(directory) / "db"))
            self.addCleanup(store.connection.close)
            sent = []

            def chat(messages, tools):
                sent.append(copy.deepcopy(messages))
                if len(sent) < 8:
                    return exchange(len(sent), "")[0]
                return {"role": "assistant", "content": "done"}

            client = SimpleNamespace(chat=chat, model="test")
            registry = Mock()
            registry.schemas.return_value = []
            registry.get.return_value = SimpleNamespace(exec_class=ExecClass.READ_ONLY)
            registry.invoke_read_only.return_value = {"output": "x" * 16000}
            orchestrator = Orchestrator(client, registry, Mock(), store, None, "fixed prompt")

            result = orchestrator.chat("s", "inspect")

            self.assertEqual(result["message"], "done")
            self.assertEqual(len(sent), 8)
            for messages in sent:
                self.assertEqual(messages[0]["content"], "fixed prompt")
                self.assertLessEqual(encoded_size(messages[1:]), 12000)
                self.assert_complete_calls(messages[1:])
            self.assertGreater(encoded_size(store.history("s")), 12000)
            stored_tools = [m for m in store.history("s") if m["role"] == "tool"]
            self.assertTrue(all("preview_tail" not in json.loads(m["content"]) for m in stored_tools))


if __name__ == "__main__":
    unittest.main()
