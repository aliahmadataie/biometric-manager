"""Phase 5 logic. Every privileged, package and service operation is mocked."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from biometric_manager import authorization, face_settings as fs, health, logs, maintenance, privileged, reinstall, tools_dialog
from biometric_manager.setup_plan import FACE_VERSION, build_plan
from biometric_manager.face_management import validated_args
from biometric_manager.setup_plan import OPERATIONS
from biometric_manager.transfers import OperationError

CONFIG = """# kept comment
[device]
# path = "/dev/video9"
path = "/dev/video2"
[recognition]
# threshold = 0.80
execution_provider = "cpu"
[encryption]
method = "tpm"
[notification]
notify_on_failure = false
"""


class SettingsTests(unittest.TestCase):
    def test_validation_rejects_unsafe_or_unknown_values(self):
        for changes in ({"security.require_ir": "off"}, {"recognition.threshold": 0.5},
                        {"recognition.threshold": float("nan")}, {"recognition.timeout_secs": True},
                        {"daemon.idle_timeout_secs": 5}, {"device.path": "/dev/video0"},
                        {"recognition.execution_provider": "cuda"}, {}):
            with self.subTest(changes=changes), self.assertRaises(OperationError):
                fs.validate_changes(changes, cameras=("/dev/video2",))
        fs.validate_changes({"recognition.threshold": 0.85, "daemon.idle_timeout_secs": 0,
                             "device.path": "/dev/video2", "recognition.timeout_secs": None},
                            cameras=("/dev/video2",))

    def test_helper_argument_is_bounded(self):
        good = json.dumps({"recognition.timeout_secs": 8})
        self.assertEqual(validated_args("face-settings", (good,)), ({"recognition.timeout_secs": 8},))
        for bad in ("[]", "{", '{"storage.db_path": "/tmp/x"}', '{"device.path": ["a"]}', "x" * 3000):
            with self.subTest(bad=bad[:20]), self.assertRaises(OperationError):
                validated_args("face-settings", (bad,))

    def test_edit_keeps_comments_and_unrelated_values(self):
        text = fs.edit_toml(CONFIG, {"recognition.threshold": 0.85, "daemon.mode": "oneshot",
                                     "device.path": None})
        data = tomllib.loads(text)
        self.assertEqual(data["recognition"], {"threshold": 0.85, "execution_provider": "cpu"})
        self.assertEqual(data["daemon"]["mode"], "oneshot")
        self.assertNotIn("path", data["device"])
        self.assertIn("# kept comment", text)
        self.assertEqual(data["encryption"]["method"], "tpm")
        self.assertEqual(fs.current_values(data)["notification.notify_on_failure"], "off")

    def apply(self, restart, active=True, text=CONFIG):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text)
            path.chmod(0o644)
            error = None
            try:
                fs.apply({"recognition.timeout_secs": 9}, path, lambda: active, restart)
            except OperationError as exc:
                error = exc
            return path.read_text(), error

    def test_save_rolls_back_when_the_daemon_rejects_it(self):
        restart = Mock(side_effect=[OperationError("no start"), None])
        text, error = self.apply(restart)
        self.assertEqual(text, CONFIG)
        self.assertIn("restored", str(error))
        self.assertEqual(restart.call_count, 2)

    def test_save_restarts_only_a_running_daemon(self):
        for active, calls in ((True, 1), (False, 0)):
            restart = Mock()
            text, error = self.apply(restart, active)
            self.assertIsNone(error)
            self.assertEqual(tomllib.loads(text)["recognition"]["timeout_secs"], 9)
            self.assertEqual(restart.call_count, calls)

    def test_insecure_configuration_is_never_saved(self):
        insecure = CONFIG.replace('"tpm"', '"keyfile"')
        restart = Mock()
        text, error = self.apply(restart, text=insecure)
        self.assertEqual(text, insecure)
        self.assertIsNotNone(error)
        restart.assert_not_called()


HEALTHY = health.Facts(
    versions={"facelock": "0.3.0", "fprintd": "1", "libpam-fprintd": "1"}, face_active="active", face_bus=True,
    readers=1, cameras=("/dev/video2",), tpm=True, tpm_configured=True, face_profiles=1,
    face_pam=("sudo",), fingerprint_pam=True, password_pam=True, reboot=(), dpkg_issue=False)


class HealthTests(unittest.TestCase):
    def levels(self, facts):
        return {item.title: item.level for item in health.health(facts)}

    def test_healthy_and_unknown_are_distinct_from_failure(self):
        self.assertEqual(set(self.levels(HEALTHY).values()), {health.OK})
        self.assertEqual(health.troubleshoot(HEALTHY), ())
        self.assertNotIn(health.FAIL, self.levels(health.Facts()).values())
        self.assertEqual(health.troubleshoot(health.Facts()), ())

    def test_confirmed_failures_and_actions(self):
        facts = replace(HEALTHY, face_bus=False, readers=0, reader_hardware=("Broadcom (0a5c:5843)",),
                        models=(("arcface", "Partial download", 1, 2),), dpkg_issue=True,
                        helper_ready=False, password_pam=False,
                        logs={"face": ("camera /dev/video2: Device or resource busy",),
                              "fprint": ("device is already claimed",)})
        self.assertEqual(self.levels(facts)["FaceLock"], health.FAIL)
        problems = health.troubleshoot(facts)
        titles = {p.title for p in problems}
        for expected in ("D-Bus connectivity error", "Missing fingerprint driver", "Incomplete or corrupted model",
                         "Interrupted package transaction", "Authorization unavailable", "Camera busy",
                         "Fingerprint reader busy", "Inconsistent authentication configuration"):
            self.assertIn(expected, titles)
        for problem in problems:
            self.assertTrue(problem.cause and problem.evidence and problem.advice)
            self.assertIn(problem.action, {"", "setup", "face", "fingerprint", "settings"})

    def test_reboot_marker(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(health.read_reboot(root), ())
            (root / "reboot-required").touch()
            self.assertEqual(health.read_reboot(root), ("the system",))


class MaintenanceTests(unittest.TestCase):
    def test_removal_rejects_extra_packages(self):
        maintenance.check_removal("Remv facelock [0.3.0]\n", ("facelock",))
        for plan in ("Remv facelock [1]\nRemv ubuntu-desktop [1]\n", "Remv facelock [1]\nInst x (1)\n", ""):
            with self.subTest(plan=plan), self.assertRaises(OperationError):
                maintenance.check_removal(plan, ("facelock",))

    def test_removal_never_purges_and_requires_disabled_authentication(self):
        run = Mock(side_effect=["", "Remv facelock [1]\n", ""])
        maintenance.remove("remove-face", ("apt-get",), run, {"facelock"}, set(), False)
        for call in run.call_args_list:
            self.assertFalse({"purge", "--purge", "autoremove", "--auto-remove"} & set(call.args))
        for services, shared, operation, installed in (
                ({"sudo"}, False, "remove-face", {"facelock"}),
                (set(), True, "remove-fingerprint", {"fprintd"}),
                (set(), None, "remove-fingerprint", {"fprintd"})):
            run = Mock()
            with self.assertRaises(OperationError):
                maintenance.remove(operation, ("apt-get",), run, installed, services, shared)
            run.assert_not_called()

    def test_removal_that_would_take_a_driver_is_shown_as_blocked(self):
        plan = "Remv libfprint-2-tod1-broadcom [1]\nRemv libpam-fprintd [1]\nRemv fprintd [1]\n"
        result = Mock(returncode=0, stdout=plan)
        with patch("biometric_manager.services.query", return_value=result) as query:
            reason = tools_dialog.plan_blocker(("libpam-fprintd", "fprintd"))
        self.assertIn("libfprint-2-tod1-broadcom", reason)
        self.assertIn("--simulate", query.call_args.args)

    def test_version_status(self):
        self.assertIn("Reviewed", maintenance.version_status("1", "1", Mock()))
        self.assertIn("Newer", maintenance.version_status("2", "1", lambda a, b: True))
        self.assertIn("Older", maintenance.version_status("0", "1", lambda a, b: False))

    def test_every_operation_has_one_polkit_action(self):
        root = ET.parse(Path(__file__).parents[1] / "data/io.github.biometric_manager.policy")
        found = [node.text for node in root.iter("annotate")
                 if node.get("key") == "org.freedesktop.policykit.exec.argv1"]
        self.assertEqual(sorted(found), sorted(OPERATIONS))


class ReportTests(unittest.TestCase):
    def test_report_excludes_personal_and_secret_values(self):
        line = ("Dec  7 10:00:00 mylaptop facelock[1]: user=alice label='Alice glasses' token=abc123 "
                "embedding: 0.12,0.4 /home/alice/x alice@example.org 10.0.0.5 aa:bb:cc:dd:ee:ff " + "ab" * 32)
        text = logs.report("0.5.0", (health.Item("FaceLock", "ok", "Running"),), (), {"face": (line,)},
                           names=("alice", "mylaptop"))
        for secret in ("alice", "Alice", "mylaptop", "glasses", "abc123", "0.12", "10.0.0.5",
                       "aa:bb:cc", "ab" * 32, "example.org"):
            self.assertNotIn(secret, text)
        self.assertIn("FaceLock: ok", text)

    def test_log_search_is_case_insensitive(self):
        self.assertEqual(logs.filter_lines(("One ERROR", "two"), "error"), ("One ERROR",))


class ReinstallTests(unittest.TestCase):
    def tree(self, tmp, **override):
        root = Path(tmp)
        files = {reinstall.CONFIG: '[encryption]\nmethod = "tpm"\n', reinstall.SEALED: "key",
                 reinstall.DATABASE: "db", **override}
        for name, text in files.items():
            if text is None:
                continue
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            path.chmod(0o644 if name == reinstall.CONFIG else 0o600)
        for path in root.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        return root

    def check(self, version=FACE_VERSION, **override):
        import os
        with TemporaryDirectory() as tmp:
            root = self.tree(tmp, **override)
            before = reinstall.fingerprints(root)
            try:
                return reinstall.check(version, root, os.getuid())
            finally:
                self.assertEqual(reinstall.fingerprints(root), before)

    def test_compatible_data_is_reused_and_empty_is_fresh(self):
        self.assertEqual(self.check(), "reuse")
        self.assertEqual(self.check(version=""), "reuse")
        self.assertEqual(self.check(version="", **{reinstall.CONFIG: None, reinstall.SEALED: None,
                                                   reinstall.DATABASE: None}), "fresh")

    def test_incompatible_data_is_refused_and_kept(self):
        for kwargs in ({"version": "0.4.0"}, {reinstall.SEALED: None},
                       {reinstall.CONFIG: '[encryption]\nmethod = "keyfile"\n'},
                       {reinstall.CONFIG: '[encryption]\nmethod="tpm"\n[storage]\ndb_path="/x"\n'},
                       {"etc/systemd/system/facelock-daemon.service": "[Service]\n"},
                       {"etc/systemd/system/facelock-daemon.service.d/other.conf": "x"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(OperationError):
                self.check(**kwargs)

    def test_retained_data_does_not_block_the_install_plan(self):
        plan = build_plan("face", set(), True, "amd64", (), retained_data=True)
        self.assertEqual(plan.operation, "install-face")
        self.assertIn("kept", plan.steps[-1])

    def install(self, after):
        with TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.toml"
            config.write_text('[encryption]\nmethod = "tpm"\n')
            marker = Mock()
            with patch.object(privileged, "CONFIG", config), patch.object(privileged, "installed_names", return_value=set()), \
                    patch.object(privileged, "face_present", return_value=False), \
                    patch.object(privileged, "recorded_face_version", return_value=FACE_VERSION), \
                    patch.object(privileged.reinstall, "check", return_value="reuse"), \
                    patch.object(privileged.reinstall, "fingerprints", side_effect=[{"a": 1}, after]), \
                    patch.object(privileged, "fetch_face", return_value=Path("/x.deb")), \
                    patch.object(privileged, "apt_install"), patch.object(privileged, "verify_face_version"), \
                    patch.object(privileged, "prefetch") as prefetch, patch.object(privileged, "run") as run, \
                    patch.object(privileged, "write_marker", marker), patch.object(privileged, "stage"):
                privileged.install("face", "amd64")
            run.assert_not_called()
            prefetch.assert_called_once()
            return [call.args[0].split(":")[0] for call in marker.call_args_list]

    def test_reinstall_never_runs_setup_and_detects_changed_files(self):
        self.assertEqual(self.install({"a": 1}), ["reinstalling", "configured"])
        with self.assertRaises(OperationError):
            self.install({"a": 2})


class EligibilityTests(unittest.TestCase):
    def test_availability_is_not_eligibility(self):
        newer = lambda a, b: a > b
        available, eligible = maintenance.update_state("facelock", FACE_VERSION, "9", False, newer)
        self.assertIn("9", available)
        self.assertIn("no in-app upgrade", eligible)
        self.assertIn("Not eligible", maintenance.update_state("fprintd", "1", "2", False, newer)[1])
        self.assertIn("Software Updater", maintenance.update_state("fprintd", "1", "2", True, newer)[1])

    def test_gpu_provider_needs_both_trusted_root_libraries(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "libonnxruntime_providers_cuda.so").touch()
            self.assertEqual(fs.available_providers((root,)), ("cpu",))
            (root / "libonnxruntime.so").touch()
            self.assertEqual(fs.available_providers((root,)), ("cpu", "cuda"))


class HelperSettingsTests(unittest.TestCase):
    def save(self, health_check):
        with TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.toml"
            config.write_text(CONFIG)
            config.chmod(0o644)
            marker = Path(tmp) / "marker"
            marker.write_text("complete:" + hashlib.sha256(CONFIG.encode()).hexdigest())
            with patch.object(privileged, "CONFIG", config), patch.object(privileged, "MARKER", marker), \
                    patch.object(privileged, "detect", return_value=((), (), True)), \
                    patch.object(privileged, "unit", return_value={"ActiveState": "active"}), \
                    patch.object(privileged, "run") as run, patch.object(privileged, "event"), \
                    patch.object(privileged, "confirm_daemon_start", side_effect=health_check), \
                    patch.object(privileged, "write_marker") as write:
                try:
                    privileged.save_face_settings({"recognition.timeout_secs": 9})
                    failed = False
                except OperationError:
                    failed = True
            return config.read_text(), failed, run, write

    def test_failed_restart_restores_the_file_and_keeps_the_checkpoint(self):
        text, failed, run, write = self.save([OperationError("unhealthy"), None])
        self.assertTrue(failed)
        self.assertEqual(text, CONFIG)
        self.assertEqual(run.call_count, 2)
        write.assert_not_called()

    def test_successful_save_updates_the_completed_checkpoint(self):
        text, failed, run, write = self.save([None])
        self.assertFalse(failed)
        write.assert_called_once_with("complete:" + hashlib.sha256(text.encode()).hexdigest())


class AuthorizationTests(unittest.TestCase):
    def test_settings_and_removal_prompt_only_once(self):
        gate = authorization.PamRequest()
        dialog = Mock()
        with patch.object(tools_dialog, "pam_request", gate), patch.object(tools_dialog, "Adw") as adw:
            tools_dialog.ToolsDialog.authorized(dialog, "t", "d", "remove-face")
            tools_dialog.ToolsDialog.authorized(dialog, "t", "d", "remove-face")
            adw.AlertDialog.assert_called_once()
            response = adw.AlertDialog.return_value.connect.call_args.args[1]
            response(None, "cancel")
            self.assertIsNone(gate.token)
        with patch.object(tools_dialog, "pam_request", gate), patch.object(tools_dialog, "Thread") as thread:
            token = gate.reserve()
            tools_dialog.ToolsDialog.start(dialog, token, ("remove-face",))
            tools_dialog.ToolsDialog.start(dialog, token, ("remove-face",))
            thread.return_value.start.assert_called_once()
            tools_dialog.ToolsDialog.done(dialog, token, "ok")
            self.assertIsNone(gate.token)
            dialog.load.assert_called_once()

    def test_outcomes_are_distinct(self):
        messages = {tools_dialog.outcome(code, "helper detail") for code in (0, 1, 126, 127)}
        self.assertEqual(len(messages), 4)

    def test_unchanged_controls_request_nothing(self):
        dialog = Mock()
        dialog.controls = {"device.path": (lambda: "auto", "/dev/video2"),
                           "recognition.threads": (lambda: 4, 4)}
        self.assertEqual(tools_dialog.ToolsDialog.changed_values(dialog), {"device.path": None})


if __name__ == "__main__":
    unittest.main()
