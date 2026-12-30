"""Regression tests for the 2026-12-22 security audit fixes."""
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from modules import safety_gate

ROOT = Path(__file__).resolve().parents[1]


class AuditFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules, {key: Mock() for key in
                                     ("cv2", "numpy", "human_mouse", "pyautogui", "pyttsx3")}):
            import jarvis
            cls.module = jarvis

    def setUp(self):
        temp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = self.root / "config.json"
        config.write_text("{}")
        cls = self.module.JarvisAgent
        self.agent = cls.__new__(cls)
        self.agent.config_path = str(config)
        self.agent._cancel_event = threading.Event()
        self.agent.temp_files = []
        self.agent._open_controls({"audit_log_enabled": False, "kill_switch_file": "KILL"})
        self.agent._lookup_recovery_pattern = lambda *a, **k: ([], "")
        self.agent._remember_recovery_pattern = lambda *a, **k: None
        self.agent.ai_api_key = ""

    def test_file_op_alias_outside_safe_dir_requires_approval(self):
        allowed = self.root / "allowed"
        outside = self.root / "outside"
        allowed.mkdir()
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("outside-secret")
        for field in ("file", "filename"):
            with self.subTest(field=field):
                plan = [{"action": "file_op", "params": {"operation": "read_text", field: str(secret)}}]
                with patch.object(safety_gate, "SAFE_DIRS", (allowed,)):
                    gate = self.agent.gate_plan_for_execution(plan)
                self.assertEqual(gate["highest_risk"], "high")
                self.assertEqual(gate["needs_approval_for_step"], [True])
                with patch.object(safety_gate, "SAFE_DIRS", (allowed,)), \
                        patch.object(self.agent, "_execute_action") as execute:
                    outcome = self.agent._run_plan("", "", plan, save_memory=False)
                self.assertFalse(outcome["success"])
                self.assertTrue(outcome.get("requires_user"))
                execute.assert_not_called()

    def test_gate_normalizes_aliases_env_vars_and_quotes(self):
        allowed = self.root / "allowed"
        outside = self.root / "outside"
        allowed.mkdir()
        outside.mkdir()
        safe = allowed / "safe.txt"
        safe.write_text("safe")
        secret = outside / "secret.txt"
        secret.write_text("outside-secret")
        env_name = "JARVIS_AUDIT_GATE_OUTSIDE"
        env_path = (f"%{env_name}%\\secret.txt" if os.name == "nt"
                    else f"${env_name}/secret.txt")
        variants = (
            {"operation": "read_text", "target": str(safe), "file": str(secret)},
            {"operation": "read_text", "path": env_path},
            {"operation": "read_text", "path": f'"{secret}"'},
        )
        with patch.dict(os.environ, {env_name: str(outside)}):
            for params in variants:
                with self.subTest(params=params):
                    plan = [{"action": "file_op", "params": params}]
                    with patch.object(safety_gate, "SAFE_DIRS", (allowed,)):
                        gate = self.agent.gate_plan_for_execution(plan)
                    self.assertEqual(gate["highest_risk"], "high")
                    self.assertEqual(gate["needs_approval_for_step"], [True])
                    with patch.object(safety_gate, "SAFE_DIRS", (allowed,)), \
                            patch.object(self.agent, "_execute_action") as execute:
                        outcome = self.agent._run_plan("", "", plan, save_memory=False)
                    self.assertFalse(outcome["success"])
                    self.assertTrue(outcome.get("requires_user"))
                    execute.assert_not_called()

    def test_gate_module_merges_parameter_containers(self):
        allowed = self.root / "parameters-allowed"
        allowed.mkdir()
        safe = allowed / "notes.txt"
        safe.write_text("ordinary")
        with patch.object(safety_gate, "SAFE_DIRS", (allowed,)):
            verdict = safety_gate.gate_plan([{
                "action": "file_op",
                "parameters": {"operation": "read_text", "path": str(safe)},
            }])
        self.assertEqual(verdict.highest_risk, "medium")
        self.assertEqual(verdict.needs_approval_for_step, [True])

    def test_open_url_rejects_local_paths_and_non_http_schemes(self):
        self.assertTrue(self.module._safe_http_url("https://example.com/a?b=1&c=2"))
        self.assertTrue(self.module._safe_http_url("HTTP://example.com/path"))
        for bad in (
            str(self.root / "payload.bat"),
            "file:///C:/Windows/System32/calc.exe",
            "ms-settings:privacy",
            "javascript:alert(1)",
            "//example.com/path",
            "https://",
            "https://example.com/\r\nX-Injected: 1",
        ):
            with self.subTest(url=bad):
                self.assertEqual(self.module._safe_http_url(bad), "")

        self.agent.use_playwright = False
        self.agent.browser_executable_path = ""
        self.agent._discover_chrome_path = lambda: ""
        payload = self.root / "payload.bat"
        payload.write_text("@echo off\r\n")
        with patch.object(self.module.os, "startfile", create=True) as startfile:
            result = self.agent._execute_action("open_url", {"url": str(payload)})
        self.assertFalse(result["success"])
        self.assertIn("http", result["error"])
        startfile.assert_not_called()

    def test_launch_app_fallback_never_uses_cmd_shell(self):
        self.agent.require_approval = False
        self.agent._window_hint_for_app = lambda *a, **k: ""
        target = str(self.root / "benign.vbs")
        args = ["&", "echo", "PWNED>", str(self.root / "marker.txt"), "&", "rem", "two words"]
        with patch.object(self.module.subprocess, "Popen", side_effect=OSError("not a win32 app")) as popen, \
                patch.object(self.module.os, "startfile", create=True) as startfile:
            result = self.agent._launch_local_app(target, args=args)
        self.assertTrue(result["success"])
        self.assertTrue(result.get("fallback"))
        startfile.assert_called_once()
        called_target = startfile.call_args.args[0]
        self.assertEqual(called_target, target)
        arguments = startfile.call_args.kwargs.get("arguments", "")
        self.assertIn("&", arguments)
        self.assertIn('"two words"', arguments)  # Windows argv quoting, not raw cmd syntax
        # The first attempt is the direct CreateProcess list; no "cmd /c" fallback.
        for call in popen.call_args_list:
            self.assertNotIn("cmd", str(call.args[0]))

    def test_batch_launch_app_and_installer_use_quoted_cmdline(self):
        target = self.root / "benign script.cmd"
        target.write_text("@echo off\r\nexit /b 0\r\n", encoding="ascii")
        args = ["&", "echo", "PWNED>", str(self.root / "marker.txt"), "&", "rem", "two words"]
        self.agent._window_hint_for_app = lambda *a, **k: ""

        with patch.object(self.module.subprocess, "Popen") as popen:
            app_result = self.agent._launch_local_app(str(target), args=args)
        self.assertTrue(app_result["success"])
        app_cmdline = popen.call_args.args[0]
        self.assertIsInstance(app_cmdline, str)
        self.assertIn("cmd.exe", app_cmdline.lower())
        self.assertIn('/d /v:off /s /c "', app_cmdline)
        self.assertIn('"&"', app_cmdline)
        self.assertIn('"two words"', app_cmdline)

        with patch.object(self.module.subprocess, "Popen") as popen:
            installer_result = self.agent._launch_installer(str(target), args=args)
        self.assertTrue(installer_result["success"])
        self.assertEqual(popen.call_args.args[0], app_cmdline)

        # Characters cmd.exe cannot keep literal are rejected, not passed through.
        for dangerous in ('x"%PATH%"', "a&b%TEMP%", "line\nbreak"):
            with self.subTest(dangerous=dangerous), self.assertRaises(ValueError):
                self.module._batch_invocation(str(target), [dangerous])

    def test_research_fetch_blocks_non_public_hosts(self):
        self.assertEqual(self.module._safe_research_url("https://93.184.216.34/page"),
                         "https://93.184.216.34/page")
        for bad in (
            "http://127.0.0.1/admin",
            "http://localhost/admin",
            "http://10.1.2.3/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://[::1]/admin",
            "file:///C:/Windows/win.ini",
            "",
        ):
            with self.subTest(url=bad):
                self.assertEqual(self.module._safe_research_url(bad), "")

        no_call = Mock()
        self.agent._http = no_call
        fetched, errors = self.agent._research_fetch_sources([
            {"title": "loopback", "url": "http://127.0.0.1:9/secret", "snippet": ""}
        ])
        self.assertEqual(fetched, [])
        self.assertTrue(any("blocked" in err for err in errors))
        no_call.get.assert_not_called()

    def test_direct_scheduling_respects_kill_switch_and_approval_gate(self):
        kill_path = Path(self.agent._kill_switch.kill_path)
        kill_path.write_text("engaged")
        with patch.object(self.module.subprocess, "run") as run, \
                patch.object(self.agent, "_save_to_memory"):
            killed = self.agent.process_input("open calculator at 3pm")
        self.assertFalse(killed["success"])
        self.assertEqual(killed["message"], "Cancelled.")
        run.assert_not_called()

        kill_path.unlink()
        with patch.object(self.module.subprocess, "run") as run, \
                patch.object(self.agent, "_save_to_memory"):
            blocked = self.agent.process_input("open calculator at 3pm")
        self.assertFalse(blocked["success"])
        self.assertIn("manually", blocked["message"])
        run.assert_not_called()

        # Full autonomy still schedules when the approval gate is intentionally off.
        self.agent.require_approval = False
        with patch.object(self.module.subprocess, "run") as run:
            ok, _ = self.agent._schedule_task(self.module.datetime.now(), "open calculator")
        self.assertTrue(ok)
        run.assert_called_once()
        self.assertEqual(Path(run.call_args.args[0][0]).name.lower(), "schtasks.exe")

        # Quotes and cmd metacharacters in the scheduled command stay inside
        # the single quoted /TR argument.
        with patch.object(self.module.subprocess, "run") as run:
            ok, _ = self.agent._schedule_task(
                self.module.datetime.now() + self.module.timedelta(seconds=60),
                'echo "x & y"',
            )
        self.assertTrue(ok)
        argv = run.call_args.args[0]
        tr_value = argv[argv.index("/TR") + 1]
        self.assertIn('\\"x & y\\"', tr_value)

    def test_direct_call_and_system_setting_require_approval(self):
        from unittest.mock import Mock

        self.agent.require_approval = True
        self.agent._load_machine_state = lambda: {}
        self.agent._set_machine_state = lambda *a, **k: None
        self.agent._save_to_memory = lambda *a, **k: None
        self.agent.whatsapp_preferred_for_calls = False
        self.agent.telephony_enabled = True
        self.agent.telephony_provider = "twilio"
        self.agent.telephony_default_to = ""
        self.agent.telephony_from_number = "+15550000000"
        self.agent.telephony_status_callback = ""
        self.agent.telephony_voice = "alice"
        self.agent.telephony_language = "en-US"
        self.agent.twilio_account_sid = "ACtest"
        self.agent.twilio_auth_token = "test-token"
        self.agent._telephony_is_ready = lambda: True
        response = Mock(status_code=200, json=Mock(return_value={"sid": "CAtest"}))
        with patch.object(self.module.requests, "post", return_value=response) as post:
            blocked_call = self.agent.process_input("call +15551234567")
        self.assertFalse(blocked_call["success"])
        post.assert_not_called()

        theme = Mock(return_value={"success": True, "message": "Dark mode enabled"})
        self.agent._set_windows_theme = theme
        self.agent.support_topic = ""
        blocked_setting = self.agent.process_input("turn on dark mode")
        self.assertFalse(blocked_setting["success"])
        theme.assert_not_called()

        # With approval intentionally disabled the direct routes work as before.
        self.agent.require_approval = False
        with patch.object(self.module.requests, "post", return_value=response) as post:
            allowed_call = self.agent.process_input("call +15551234567")
        self.assertTrue(allowed_call["success"])
        post.assert_called_once()
        self.agent.support_topic = ""
        allowed_setting = self.agent.process_input("turn on dark mode")
        self.assertTrue(allowed_setting["success"])
        theme.assert_called_once()

        # A direct call honours the kill switch too.
        self.agent.require_approval = True
        bot = Mock(return_value={"success": True, "message": "started"})
        self.agent._start_phone_bot = bot
        with patch.object(self.module.subprocess, "run") as run:
            blocked_bot = self.agent._handle_call_command("start phone bot on 0.0.0.0")
        self.assertFalse(blocked_bot["success"])
        self.assertIn("manually", blocked_bot["message"])
        bot.assert_not_called()

        Path(self.agent._kill_switch.kill_path).write_text("engaged")
        with patch.object(self.module.requests, "post") as post:
            killed = self.agent.process_input("call +15551234567")
        self.assertFalse(killed["success"])
        self.assertEqual(killed["message"], "Cancelled.")
        post.assert_not_called()

    def test_process_control_elevation_escapes_image_in_powershell(self):
        self.agent.auto_elevate = True
        self.agent._set_machine_state = lambda *a, **k: None
        denied = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="ERROR: Access is denied.")
        for name, expected in (
            ("victim & echo PWNED> marker & rem x",
             "'victim & echo PWNED> marker & rem x.exe'"),
            ("victim' & echo PWNED> marker & rem x",
             "'victim'' & echo PWNED> marker & rem x.exe'"),
        ):
            with self.subTest(name=name):
                shell = Mock(return_value={"success": True, "output": "0"})
                self.agent._run_shell_command = shell
                with patch.object(self.module.subprocess, "run", return_value=denied):
                    result = self.agent._process_control("kill", name=name)
                self.assertTrue(shell.called)
                call = shell.call_args
                command = call.args[0]
                self.assertEqual(call.kwargs.get("shell_name"), "powershell")
                self.assertTrue(call.kwargs.get("elevate"))
                self.assertTrue(command.startswith("& "))
                self.assertIn(expected, command)
                self.assertTrue(result["auto_elevated"])


if __name__ == "__main__":
    unittest.main()
