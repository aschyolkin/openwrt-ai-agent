from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from ai_agent.errors import AgentError
from ai_agent.models import MutationPlan
from ai_agent.safety.backup import BackupStore
from ai_agent.tools.backup import backup_restore, _backup_restore_verify, _backup_restore_rollback


class BackupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        config = root / "config"
        config.mkdir()
        override = patch("ai_agent.safety.backup._CONFIG", config)
        override.start()
        self.addCleanup(override.stop)
        self.uci = Mock()
        self.uci.export.return_value = "package example\n"
        self.store = BackupStore(str(root / "backups"), self.uci)
        self.context = SimpleNamespace(backups=self.store)
        self.config = config / "example"
        self.file = root / "file"
        self.plan = MutationPlan("test", "", [], {}, uci_packages=["example"], backup_files=[str(self.file)])

    def snapshot(self):
        self.config.write_text("config")
        self.config.chmod(0o640)
        self.file.write_text("original")
        self.file.chmod(0o755)
        return self.store.create("example", "test", self.plan)

    def test_content_and_mode(self):
        directory = self.snapshot()
        for path in Path(directory).iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.file.unlink()
        self.config.write_text("other")
        self.config.chmod(0o600)
        plan = backup_restore(self.context, {"backup": Path(directory).name})
        self.assertTrue(_backup_restore_rollback(self.context, plan, directory).ok)
        self.assertEqual(self.file.read_text(), "original")
        self.assertEqual(self.config.read_text(), "config")
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.file.write_text("drift")
        self.assertFalse(_backup_restore_verify(self.context, plan).ok)

    def test_missing_files_are_deleted_and_verified(self):
        directory = self.store.create("example", "test", self.plan)
        self.uci.export.assert_not_called()
        for path in (self.config, self.file):
            path.write_text("created")
        plan = backup_restore(self.context, {"backup": Path(directory).name})
        self.assertIn("delete file", plan.diff)
        self.store.restore(directory)
        self.assertFalse(self.config.exists())
        self.assertFalse(self.file.exists())
        self.config.touch()
        self.assertFalse(_backup_restore_verify(self.context, plan).ok)

    def test_corrupt_copy_stops_before_any_change(self):
        directory = self.snapshot()
        self.config.write_text("new")
        for name in ("file-0.bak", "example.config.bak", "example.export"):
            with self.subTest(name=name):
                path = Path(directory) / name
                original = path.read_bytes()
                path.write_text("corrupt")
                with self.assertRaises(AgentError):
                    self.store.restore(directory)
                self.uci.import_text.assert_not_called()
                self.assertEqual(self.config.read_text(), "new")
                path.write_bytes(original)

    def test_missing_does_not_follow_symlink(self):
        directory = self.store.create("example", "test", self.plan)
        self.file.symlink_to(self.config)
        with self.assertRaises(AgentError):
            self.store.restore(directory)
        self.assertTrue(self.file.is_symlink())
