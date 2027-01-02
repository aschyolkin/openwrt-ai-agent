import json
import os
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ai_agent.config import AgentConfig
from ai_agent.core import AgentCore
from ai_agent.storage.audit import append_record, cleanup, read_page
from ai_agent.storage.sessions import SessionStore


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = SessionStore(str(Path(self.temporary.name) / "db"))
        self.addCleanup(self.store.connection.close)
        self.now = int(time.time())
        self.old = self.now - 60 * 86400
        self.cutoff = self.now - 30 * 86400

    def message(self, sid, at, role="user", content="text", **fields):
        with patch("ai_agent.storage.sessions.time.time", return_value=at):
            self.store.append_message(sid, {"role": role, "content": content, **fields})

    def action(self, sid, state, at, follow_up=None):
        with self.store.connection:
            self.store.connection.execute(
                """INSERT INTO actions
                (id, session_id, tool_name, arguments_json, plan_json, state,
                 created_at, updated_at, expires_at, follow_up_state)
                VALUES (?, ?, 'probe', '{}', '{}', ?, ?, ?, ?, ?)""",
                (sid, sid, state, at, at, self.now + 300, follow_up),
            )

    def test_prunes_old_messages_usage_and_terminal_actions(self):
        self.message("old", self.old)
        self.action("old", "verified", self.old)
        self.message("new", self.now)
        self.action("new", "verified", self.now)
        with patch("ai_agent.storage.sessions.time.time", return_value=self.old):
            self.store.record_llm_usage("old", {})
        self.store.record_llm_usage("new", {})

        counts, protected = self.store.cleanup(self.cutoff)

        self.assertEqual(counts, {"messages": 1, "llm_usage": 1, "actions": 1, "sessions": 1})
        self.assertEqual(protected, set())
        self.assertEqual(self.store.history("old"), [])
        self.assertIsNone(self.store.get_action("old"))
        self.assertIsNotNone(self.store.get_action("new"))
        self.assertEqual(len(self.store.usage_history("new")), 1)
        again, _ = self.store.cleanup(self.cutoff)
        self.assertFalse(any(again.values()))

    def test_unresolved_actions_and_running_follow_up_keep_their_transcripts(self):
        states = ["pending", "confirmed", "applying", "applied", "rollback_pending", "manual_review"]
        for state in states:
            self.message(state, self.old)
            self.action(state, state, self.old)
        self.message("follow-up", self.old)
        self.action("follow-up", "verified", self.old, "running")

        counts, protected = self.store.cleanup(self.cutoff)

        self.assertEqual(protected, set(states + ["follow-up"]))
        self.assertEqual(counts["actions"], 0)
        self.assertEqual(counts["messages"], 0)
        self.assertTrue(all(self.store.history(sid) for sid in protected))

    def test_retention_boundary_keeps_user_and_complete_tool_exchange(self):
        self.message("s", self.old, content="obsolete")
        self.message("s", self.old, "assistant", "old answer")
        self.message("s", self.cutoff - 10, content="keep this request")
        self.message("s", self.cutoff - 5, "assistant", "", tool_calls=[{"id": "c"}])
        self.message("s", self.cutoff + 5, "tool", "result", tool_call_id="c")
        self.message("s", self.now, "assistant", "done")

        counts, _ = self.store.cleanup(self.cutoff)

        self.assertEqual(counts["messages"], 2)
        history = self.store.history("s")
        self.assertEqual(history[0]["content"], "keep this request")
        self.assertEqual([m["role"] for m in history], ["user", "assistant", "tool", "assistant"])

    def test_core_maintenance_prunes_audit_and_preserves_protected_action_records(self):
        self.message("protected", self.old)
        self.action("protected", "manual_review", self.old)
        path = str(Path(self.temporary.name) / "audit.log")
        for sid in ("obsolete", "protected"):
            append_record(path, {"ts": self.old, "action_id": sid})
        core = object.__new__(AgentCore)
        core.config = AgentConfig(state_dir=self.temporary.name)
        core.sessions = self.store
        core.backups = Mock()
        core.backups.cleanup.return_value = 2
        core._session_locks = tuple(threading.RLock() for _ in range(64))

        result = core.dispatch({"method": "cleanup_backups"})

        self.assertEqual(result["removed"], 2)
        self.assertEqual(result["audit_removed"], 1)
        self.assertEqual(read_page(path, "", 0, 10)["entries"][0]["action_id"], "protected")
        self.assertEqual(self.store.get_action("protected")["state"], "manual_review")

    def test_config_retention_default_and_bounds(self):
        self.assertEqual(AgentConfig.from_mapping({}).history_retention_days, 30)
        self.assertEqual(AgentConfig.from_mapping({"history_retention_days": "-1"}).history_retention_days, 1)
        self.assertEqual(AgentConfig.from_mapping({"history_retention_days": "999"}).history_retention_days, 365)
        self.assertEqual(AgentConfig.from_mapping({"history_retention_days": "oops"}).history_retention_days, 30)


class AuditRetentionTests(unittest.TestCase):
    def test_atomic_cleanup_keeps_recent_protected_and_damaged_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.log"
            path.write_text(
                '{"ts":1,"action_id":"old"}\n'
                '{"ts":1,"action_id":"protected"}\n'
                '{"ts":100,"action_id":"recent"}\n'
                'broken record\n',
            )
            self.assertEqual(cleanup(str(path), 50, {"protected"}), 1)
            self.assertIn("broken record", path.read_text())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            append_record(str(path), {"ts": 200, "action_id": "appended"})
            self.assertEqual(
                [r["action_id"] for r in read_page(str(path), "", 0, 10)["entries"]],
                ["appended", "recent", "protected"],
            )

    def test_failed_replace_leaves_original_audit_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.log"
            original = '{"ts":1,"action_id":"old"}\n'
            path.write_text(original)
            with patch("ai_agent.storage.audit.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    cleanup(str(path), 50, set())
            self.assertEqual(path.read_text(), original)
            self.assertFalse(list(Path(directory).glob(".audit-*")))

    def test_cleanup_with_no_expired_records_does_not_rewrite_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.log"
            append_record(str(path), {"ts": 100})
            with patch("ai_agent.storage.audit.tempfile.mkstemp") as create_temporary:
                self.assertEqual(cleanup(str(path), 50, set()), 0)
            create_temporary.assert_not_called()

    def test_concurrent_append_survives_cleanup_replace(self):
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "audit.log")
            append_record(path, {"ts": 1, "action_id": "old"})
            replacing = threading.Event()
            release = threading.Event()
            appending = threading.Event()
            real_replace = os.replace

            def delayed_replace(source, target):
                replacing.set()
                if not release.wait(5):
                    raise TimeoutError("test failed to release cleanup")
                real_replace(source, target)

            def append():
                appending.set()
                append_record(path, {"ts": 100, "action_id": "new"})

            with ThreadPoolExecutor(max_workers=2) as pool:
                with patch("ai_agent.storage.audit.os.replace", side_effect=delayed_replace):
                    cleaning = pool.submit(cleanup, path, 50, set())
                    try:
                        self.assertTrue(replacing.wait(5))
                        writing = pool.submit(append)
                        self.assertTrue(appending.wait(5))
                    finally:
                        release.set()
                    self.assertEqual(cleaning.result(timeout=5), 1)
                    writing.result(timeout=5)
            self.assertEqual(read_page(path, "", 0, 10)["entries"][0]["action_id"], "new")

    def test_page_read_memory_does_not_scale_with_whole_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.log"
            with path.open("w") as handle:
                for index in range(4000):
                    handle.write(json.dumps({"ts": index, "action_id": str(index), "data": "x" * 2000}) + "\n")
            tracemalloc.start()
            try:
                page = read_page(str(path), "", 0, 2)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(page["total"], 4000)
            self.assertEqual([r["ts"] for r in page["entries"]], [3999, 3998])
            self.assertLess(peak, path.stat().st_size // 4)


if __name__ == "__main__":
    unittest.main()
