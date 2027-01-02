import unittest
from unittest.mock import Mock, patch

from ai_agent.telegram import FakeTelegramClient
from ai_agent.telegram_worker import TelegramWorker


class Routing(unittest.TestCase):
    @patch("ai_agent.r3s_bridge.request")
    def test_routes(self, remote):
        client = FakeTelegramClient()
        local = Mock(return_value={"message": "ok"})
        worker = TelegramWorker(client, local, frozenset({1}))
        remote.return_value = {"status": "awaiting_confirmation", "action_id": "a1"}
        def ask(i, text, chat=1):
            return worker.handle_update({"update_id": i, "message": {"chat": {"id": chat}, "text": text}})
        ask(1, "Память на R3s?")
        self.assertIn("r3s:confirm:a1:yes", str(client.sent))
        ask(2, "продолжай")
        ask(3, "r3s.example.com")
        ask(4, "R76S и R3S")
        ask(5, "r3s статус", 2)
        self.assertEqual(local.call_count, 2)
        self.assertEqual(remote.call_count, 1)
        worker.handle_update({"update_id": 6, "callback_query": {"id": "x", "data": "r3s:confirm:a1:yes", "message": {"chat": {"id": 1}}}})
        remote.assert_called_with("confirm", {"session_id": "telegram:1", "action_id": "a1", "approve": True})

    @patch("ai_agent.r3s_bridge.KEY")
    def test_missing_key_and_old_cached_plan(self, key):
        key.is_file.return_value = False
        client = FakeTelegramClient()
        local = Mock()
        worker = TelegramWorker(client, local, frozenset({1}))
        params = {"session_id": "telegram:1", "message": "r3s статус"}
        worker._active_update_id = 7
        worker._pending_core = {"update_id": 7, "key": worker._core_cache_key("chat", params),
                                "response": {"status": "awaiting_confirmation", "action_id": "local"}}
        worker.handle_update({"update_id": 7, "message": {"chat": {"id": 1}, "text": params["message"]}})
        local.assert_not_called()
        self.assertIn("Нет ответа", str(client.sent))
        self.assertNotIn("local", str(client.sent))

    @patch.dict("os.environ", {"HOME": "/"})
    @patch("ai_agent.r3s_bridge.KEY")
    @patch("ai_agent.r3s_bridge.subprocess.run")
    def test_procd_home(self, run, key):
        from ai_agent.r3s_bridge import request
        key.is_file.return_value = True
        run.return_value.stdout = b'{"ok":true}'
        self.assertTrue(request("chat", {"message": "R3S статус"})["ok"])
        self.assertEqual(run.call_args.kwargs["env"]["HOME"], "/root")
        self.assertNotIn("-y", run.call_args.args[0])
