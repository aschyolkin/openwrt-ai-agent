import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ai_agent.command import CommandRunner
from ai_agent.errors import AgentError, ValidationError
from ai_agent.models import CommandResult, MutationPlan
from ai_agent.tools.adguardhome import agh_restart, _agh_restart_apply, _agh_restart_rollback
from ai_agent.tools.common import service_action, service_call, service_status
from ai_agent.tools.services import apply_service_plan, plan_service_action, rollback_service_plan


class ServiceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.state = {"running": False, "enabled": False}
        self.actions = []
        self.context = SimpleNamespace()
        self.state_patch = patch("ai_agent.tools.services.service_state", side_effect=lambda *_: dict(self.state))
        self.action_patch = patch("ai_agent.tools.services.service_action", side_effect=self.change)
        self.state_patch.start()
        self.action_patch.start()
        self.addCleanup(self.state_patch.stop)
        self.addCleanup(self.action_patch.stop)

    def change(self, context, service, action, timeout):
        self.actions.append((service, action))
        if action in {"start", "restart", "reload"}:
            self.state["running"] = True
        elif action == "stop":
            self.state["running"] = False
        elif action in {"enable", "disable"}:
            self.state["enabled"] = action == "enable"
        return {"service": service, "action": action}

    def test_agh_restart_rollback_restores_initially_stopped_state(self):
        plan = agh_restart(self.context, {})
        _agh_restart_apply(self.context, plan)
        self.assertTrue(self.state["running"])
        result = _agh_restart_rollback(self.context, plan, "")
        self.assertTrue(result.ok)
        self.assertEqual(self.state, {"running": False, "enabled": False})
        self.assertEqual(self.actions, [("adguardhome", "restart"), ("adguardhome", "stop")])

    def test_generic_rollback_restores_running_and_enabled(self):
        self.state = {"running": True, "enabled": True}
        plan = plan_service_action(self.context, "dnsmasq", "stop")
        apply_service_plan(self.context, plan)
        self.state["enabled"] = False
        result = rollback_service_plan(self.context, plan, "")
        self.assertTrue(result.ok)
        self.assertEqual(self.state, {"running": True, "enabled": True})

    def test_stale_plan_is_rejected_before_mutation(self):
        plan = agh_restart(self.context, {})
        self.state["enabled"] = True
        with self.assertRaises(AgentError) as raised:
            _agh_restart_apply(self.context, plan)
        self.assertEqual(raised.exception.code, "state_changed")
        self.assertEqual(self.actions, [])

    def test_old_agh_plan_restores_running_without_guessing_enabled(self):
        plan = MutationPlan("restart", "", [], {}, rollback_data={"was_running": False})
        self.state["enabled"] = True
        _agh_restart_apply(self.context, plan)
        result = _agh_restart_rollback(self.context, plan, "")
        self.assertTrue(result.ok)
        self.assertEqual(self.state, {"running": False, "enabled": True})

    def test_failed_rollback_command_is_not_silently_ignored(self):
        plan = plan_service_action(self.context, "dnsmasq", "restart")
        apply_service_plan(self.context, plan)
        with patch("ai_agent.tools.services.service_action", side_effect=AgentError("service_action_failed", "failed")):
            with self.assertRaises(AgentError):
                rollback_service_plan(self.context, plan, "")

    def test_self_control_is_denied(self):
        with self.assertRaises(ValidationError):
            plan_service_action(self.context, "ai-agent", "stop")
        with self.assertRaises(ValidationError):
            service_action(self.context, "ai-agent", "stop")


class ServiceCommandTests(unittest.TestCase):
    @patch("ai_agent.tools.common.Path.is_file", return_value=True)
    @patch("ai_agent.tools.common.first_executable", return_value="/sbin/service")
    def test_dynamic_service_uses_allowlisted_wrapper(self, executable, _exists):
        runner = Mock()
        runner.run.return_value = CommandResult([], 0, "", "")
        service_call(SimpleNamespace(runner=runner), "dnsmasq", "restart", 90)
        argv = runner.run.call_args.args[0]
        CommandRunner()._validate(argv)
        self.assertEqual(argv, ["/sbin/service", "dnsmasq", "restart"])
        self.assertNotIn("/etc/init.d/dnsmasq", executable.call_args.args[0])

    @patch("ai_agent.tools.common.Path.is_file", return_value=True)
    @patch("ai_agent.tools.common.first_executable", return_value="/etc/init.d/adguardhome")
    def test_fixed_direct_script_fallback_remains_supported(self, _exe, _exists):
        runner = Mock()
        runner.run.return_value = CommandResult([], 0, "", "")
        service_call(SimpleNamespace(runner=runner), "adguardhome", "restart")
        argv = runner.run.call_args.args[0]
        CommandRunner()._validate(argv)
        self.assertEqual(argv, ["/etc/init.d/adguardhome", "restart"])

    @patch("ai_agent.tools.common.service_call")
    def test_timeout_and_secret_redaction_are_shared(self, call):
        call.return_value = CommandResult([], 0, "", "token=secret-value", timed_out=True)
        self.assertFalse(service_status(None, "dnsmasq")["running"])
        with self.assertRaises(AgentError) as raised:
            service_action(None, "dnsmasq", "restart")
        self.assertEqual(raised.exception.code, "service_action_failed")
        self.assertTrue(raised.exception.details["timed_out"])
        self.assertNotIn("secret-value", raised.exception.details["stderr"])

    def test_invalid_service_name_is_rejected_before_any_command(self):
        runner = Mock()
        with self.assertRaises(ValidationError):
            service_call(SimpleNamespace(runner=runner), "../evil", "restart")
        runner.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
