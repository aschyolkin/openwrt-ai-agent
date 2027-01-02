from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ai_agent.errors import AgentError, ValidationError
from ai_agent.models import CommandResult
from ai_agent.safety.backup import BackupStore
from ai_agent.tools.packages import (
    _install_apply,
    _install_rollback,
    _install_verify,
    _remove_apply,
    _remove_rollback,
    _remove_verify,
    sys_package_install,
    sys_package_remove,
)


class FakeRunner:
    def __init__(self):
        self.installed = False
        self.calls = []
        self.version = "1.2-r0"

    def run(self, argv, **_kwargs):
        self.calls.append(argv)
        if argv[1:3] == ["info", "-e"]:
            return CommandResult(argv, 0 if self.installed else 1, f"{argv[-1]}-{self.version}\n" if self.installed else "", "")
        if argv[1] == "add":
            self.installed = True
            return CommandResult(argv, 0, "installed\n", "")
        if argv[1] == "del":
            self.installed = False
            return CommandResult(argv, 0, "removed\n", "")
        raise AssertionError(argv)


class PackageToolTests(unittest.TestCase):
    def setUp(self):
        self.runner = FakeRunner()
        self.context = SimpleNamespace(runner=self.runner, backups=Mock())
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.world = Path(root.name) / "world"
        world_patch = patch("ai_agent.tools.packages._APK_WORLD", str(self.world))
        world_patch.start()
        self.addCleanup(world_patch.stop)
        self.apk = patch("ai_agent.tools.packages._apk", return_value="/usr/bin/apk")
        self.apk.start()

    def tearDown(self):
        self.apk.stop()

    def test_install_plan_apply_verify_and_rollback(self):
        plan = sys_package_install(self.context, {"package": "coreutils-whoami"})
        self.assertIn("coreutils-whoami", plan.summary)
        self.assertEqual(plan.prepared["manager"], "apk")
        applied = _install_apply(self.context, plan)
        self.assertEqual(applied["returncode"], 0)
        self.context.backups.read_meta.return_value = {"apply_result": applied}
        self.assertTrue(_install_verify(self.context, plan).ok)
        self.assertTrue(_install_rollback(self.context, plan, "unused").ok)
        self.assertFalse(self.runner.installed)

    def test_rejects_invalid_or_already_installed_package(self):
        with self.assertRaises(ValidationError):
            sys_package_install(self.context, {"package": "bad;reboot"})
        self.runner.installed = True
        with self.assertRaises(ValidationError):
            sys_package_install(self.context, {"package": "coreutils-whoami"})

    def test_remove_plan_apply_verify_and_rollback(self):
        self.runner.installed = True
        plan = sys_package_remove(self.context, {"package": "coreutils-whoami"})
        self.assertIn("Удалить", plan.summary)
        removed = _remove_apply(self.context, plan)
        self.assertEqual(removed["returncode"], 0)
        self.assertTrue(_remove_verify(self.context, plan).ok)
        self.assertTrue(_remove_rollback(self.context, plan, "unused").ok)
        self.assertTrue(self.runner.installed)

        self.assertIn(["/usr/bin/apk", "add", "coreutils-whoami=1.2-r0"], self.runner.calls)

    def test_remove_checks_version_before_and_after(self):
        self.runner.installed = True
        plan = sys_package_remove(self.context, {"package": "example"})
        self.runner.version = "1.3-r1"
        with self.assertRaises(AgentError):
            _remove_apply(self.context, plan)
        self.runner.installed = False
        self.assertFalse(_remove_rollback(self.context, plan, "unused").ok)

    def test_remove_apply_rejects_legacy_plan_without_version(self):
        self.runner.installed = True
        plan = sys_package_remove(self.context, {"package": "example"})
        del plan.prepared["version"]
        self.runner.calls.clear()
        with self.assertRaises(AgentError) as raised:
            _remove_apply(self.context, plan)
        self.assertEqual(raised.exception.code, "state_changed")
        self.assertEqual(self.runner.calls, [])

    def test_install_rollback_refuses_other_version(self):
        plan = sys_package_install(self.context, {"package": "example"})
        applied = _install_apply(self.context, plan)
        self.context.backups.read_meta.return_value = {"apply_result": applied}
        self.runner.version = "1.3-r0"
        self.assertFalse(_install_rollback(self.context, plan, "unused").ok)
        self.assertTrue(self.runner.installed)

    def test_rollback_checks_world_before_changing_packages(self):
        backups = self.context.backups = BackupStore(str(self.world.parent / "backups"), Mock())
        for planner, apply, rollback in (
            (sys_package_install, _install_apply, _install_rollback),
            (sys_package_remove, _remove_apply, _remove_rollback),
        ):
            for failure in ("corrupt_backup", "foreign_change"):
                with self.subTest(tool=planner.__name__, failure=failure):
                    self.runner.installed = planner is sys_package_remove
                    self.world.write_text(("example\n" if self.runner.installed else "") + "example-extra\n")
                    plan = planner(self.context, {"package": "example"})
                    directory = backups.create(f"{planner.__name__}_{failure}", planner.__name__, plan)
                    applied = apply(self.context, plan)
                    backups.update_state(directory, "applied", {"apply_result": applied})
                    self.world.write_text(("example\n" if self.runner.installed else "") + "example-extra\n")
                    if failure == "corrupt_backup":
                        (Path(directory) / "file-0.bak").write_text("example=9\nexample-extra\n")
                    else:
                        self.world.write_text("example-extra=9\n")
                    before = self.world.read_text()
                    self.runner.calls.clear()

                    self.assertFalse(rollback(self.context, plan, directory).ok)
                    self.assertFalse(any(call[1] in ("add", "del") for call in self.runner.calls))
                    self.assertEqual(self.world.read_text(), before)

    def test_install_rollback_rechecks_world_after_apk(self):
        backups = self.context.backups = BackupStore(str(self.world.parent / "backups"), Mock())
        self.world.write_text("example-extra\n")
        plan = sys_package_install(self.context, {"package": "example"})
        directory = backups.create("abc", "sys_package_install", plan)
        applied = _install_apply(self.context, plan)
        backups.update_state(directory, "applied", {"apply_result": applied})
        self.world.write_text("example\nexample-extra\n")
        run = self.runner.run

        def run_with_foreign_change(argv, **kwargs):
            if argv[1] == "del":
                self.world.write_text("example-extra=9\n")
            return run(argv, **kwargs)

        with patch.object(self.runner, "run", side_effect=run_with_foreign_change):
            self.assertFalse(_install_rollback(self.context, plan, directory).ok)
        self.assertFalse(self.runner.installed)
        self.assertEqual(self.world.read_text(), "example-extra=9\n")

    def test_remove_rollback_restores_world_without_clobbering_foreign_changes(self):
        self.context.backups = BackupStore(str(self.world.parent / "backups"), Mock())
        self.runner.installed = True
        self.world.write_text("example\nexample-extra\n")
        plan = sys_package_remove(self.context, {"package": "example"})
        directory = self.context.backups.create("abc", "sys_package_remove", plan)
        _remove_apply(self.context, plan)
        self.world.write_text("example=1.2-r0\nexample-extra\n")
        self.assertTrue(_remove_rollback(self.context, plan, directory).ok)
        self.assertEqual(self.world.read_text(), "example\nexample-extra\n")
        self.world.write_text("example=1.2-r0\nexample-extra=9\n")
        self.assertFalse(_remove_rollback(self.context, plan, directory).ok)
        self.assertEqual(self.world.read_text(), "example=1.2-r0\nexample-extra=9\n")

    def test_remove_rejects_missing_package(self):
        with self.assertRaises(ValidationError):
            sys_package_remove(self.context, {"package": "coreutils-whoami"})

    def test_remove_rejects_protected_packages(self):
        self.runner.installed = True
        for package in (
            "python3", "python3-sqlite3", "python3-ubus", "python3-uci", "libpython3-3.13",
            "dropbear", "openssh-server", "openssh-sftp-server",
            "apk", "apk-tools", "apk-mbedtls",
            "uci", "libuci20250120", "libuci-lua",
            "ubus", "ubusd", "libubus20251202", "libubus-lua",
            "procd", "procd-seccomp", "procd-ujail",
            "busybox", "base-files", "kernel", "firewall4",
        ):
            calls_before = len(self.runner.calls)
            with self.assertRaises(ValidationError, msg=package):
                sys_package_remove(self.context, {"package": package})
            self.assertEqual(len(self.runner.calls), calls_before, f"{package} should be rejected before touching apk")

    def test_remove_allows_unprotected_lookalikes(self):
        self.runner.installed = True
        for package in ("openssh-client", "luci-app-firewall", "coreutils-whoami"):
            plan = sys_package_remove(self.context, {"package": package})
            self.assertIn(package, plan.summary)


if __name__ == "__main__":
    unittest.main()
