"""Fresh and interrupted FaceLock setup states, daemon staleness and stock PAM symlink handling."""

import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from biometric_manager import privileged as helper

CAMERA = SimpleNamespace(supports_ir_setup=True)


def active(**extra):
    return {"ActiveState": "active", "MainPID": "42", **extra}


class FreshInstallTests(unittest.TestCase):
    """The package starts the daemon with its default configuration once models exist."""

    def configure(self, marker_text, tpm_after_setup, unit_state=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, marker = root / "config.toml", root / "setup"
            config.write_text("[encryption]\n")
            digest = helper.hashlib.sha256(config.read_bytes()).hexdigest()
            marker.write_text(marker_text.format(digest=digest) + "\n")
            written = []
            selected = {"tpm": False}

            def record(value):
                written.append(value)
                marker.write_text(value + "\n")

            def setup(*args, **kwargs):
                if args == helper.SETUP:
                    selected["tpm"] = tpm_after_setup

            with patch.object(helper, "CONFIG", config), patch.object(helper, "MARKER", marker), \
                    patch.object(helper, "verify_face_version"), patch.object(helper, "phase"), \
                    patch.object(helper, "stage"), patch.object(helper, "event"), \
                    patch.object(helper, "unit", return_value=unit_state or active()), \
                    patch.object(helper, "configured_with_tpm", side_effect=lambda: selected["tpm"]), \
                    patch.object(helper, "recoverable_configuration", return_value=True), \
                    patch.object(helper, "write_marker", side_effect=record), \
                    patch.object(helper, "detect", return_value=((), (CAMERA,), True)), \
                    patch.object(Path, "is_char_device", return_value=True), \
                    patch.object(helper, "prefetch"), patch.object(helper, "enable_daemon") as enable, \
                    patch.object(helper, "confirm_daemon_start") as confirm, \
                    patch.object(helper, "run", side_effect=setup) as command:
                try:
                    helper.configure()
                    error = None
                except helper.OperationError as exc:
                    error = exc
            return error, written, command, enable, confirm

    def test_running_default_daemon_does_not_end_setup_and_initial_configuration_runs(self):
        error, written, command, enable, confirm = self.configure("pending:{digest}", True)
        self.assertIsNone(error)
        command.assert_called_once()
        self.assertEqual(command.call_args.args, helper.SETUP)
        self.assertEqual(helper.SETUP[helper.SETUP.index("--encryption") + 1], "tpm")
        self.assertEqual(written[0][:12], "configuring:")
        self.assertTrue(written[1].startswith("configured:"))
        enable.assert_called_once()
        confirm.assert_not_called()

    def test_interrupted_configuration_with_a_running_default_daemon_resumes(self):
        error, written, command, enable, _ = self.configure("configuring:{digest}", True)
        self.assertIsNone(error)
        command.assert_called_once()
        enable.assert_called_once()

    def test_setup_that_does_not_yield_tpm_is_never_reported_as_success(self):
        error, written, command, enable, _ = self.configure("pending:{digest}", False)
        # The standard setup command still ran, but nothing marks setup ready without TPM.
        command.assert_called_once()
        self.assertTrue(all(not value.startswith(("ready:", "complete:")) for value in written))

    def test_a_finished_setup_whose_configuration_lost_tpm_is_reported_not_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            config, marker = Path(tmp) / "config.toml", Path(tmp) / "setup"
            config.write_text("[encryption]\n")
            digest = helper.hashlib.sha256(config.read_bytes()).hexdigest()
            marker.write_text(f"ready:{digest}\n")
            problem = helper.DaemonProblem("not TPM", False, "x")
            with patch.object(helper, "CONFIG", config), patch.object(helper, "MARKER", marker), \
                    patch.object(helper, "verify_face_version"), patch.object(helper, "phase"), \
                    patch.object(helper, "event"), patch.object(helper, "unit", return_value=active()), \
                    patch.object(helper, "configured_with_tpm", return_value=False), \
                    patch.object(helper, "daemon_predates_setup", return_value=False), \
                    patch.object(helper, "daemon_problem", return_value=problem), \
                    patch.object(helper, "write_marker") as write, patch.object(helper, "run") as command:
                with self.assertRaises(helper.OperationError):
                    helper.configure()
            write.assert_not_called()
            command.assert_not_called()

    def test_finish_requires_tpm_in_the_configuration(self):
        with patch.object(helper, "unit", return_value=active()), \
                patch.object(helper, "configured_with_tpm", return_value=False), \
                patch.object(helper, "confirm_daemon_start") as confirm, patch.object(helper, "event") as emit:
            self.assertFalse(helper.finish_running_daemon())
        confirm.assert_not_called()
        emit.assert_not_called()

    def test_diagnosis_with_a_running_default_daemon_explains_the_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "setup"
            marker.write_text("pending:abc\n")
            with patch.object(helper, "MARKER", marker), patch.object(helper, "verify_face_version"), \
                    patch.object(helper, "phase"), patch.object(helper, "unit", return_value=active()), \
                    patch.object(helper, "configured_with_tpm", return_value=False):
                with self.assertRaisesRegex(helper.OperationError, "has not run yet") as caught:
                    helper.diagnose_tpm()
            self.assertNotIn("could not be verified", str(caught.exception))

    def test_verification_message_names_the_actual_condition(self):
        with patch.object(helper, "unit", return_value=active()), \
                patch.object(helper, "configured_with_tpm", return_value=False):
            with self.assertRaisesRegex(helper.OperationError, "does not select TPM encryption"):
                helper.verify_daemon()


class StaleDaemonTests(unittest.TestCase):
    def predates(self, started_seconds_ago, file_age, state="active"):
        now = 1_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            sealed = Path(tmp) / "sealed"
            sealed.write_text("key")
            os.utime(sealed, (now - file_age, now - file_age))
            stamp = int((500.0 - started_seconds_ago) * 1_000_000)
            with patch.object(helper, "SETUP_OUTPUTS", (str(sealed), str(Path(tmp) / "missing"))), \
                    patch.object(helper.time, "time", return_value=now), \
                    patch.object(helper.time, "monotonic", return_value=500.0), \
                    patch.object(helper, "unit", return_value={
                        "ActiveState": state, "ActiveEnterTimestampMonotonic": str(stamp)}):
                return helper.daemon_predates_setup()

    def test_only_a_daemon_older_than_the_setup_output_is_stale(self):
        self.assertTrue(self.predates(started_seconds_ago=300, file_age=60))
        self.assertFalse(self.predates(started_seconds_ago=30, file_age=60))
        self.assertFalse(self.predates(started_seconds_ago=300, file_age=60, state="inactive"))

    def test_missing_setup_outputs_or_timestamp_never_restart(self):
        with patch.object(helper, "SETUP_OUTPUTS", ("/nonexistent/one",)), \
                patch.object(helper, "unit", return_value=active(ActiveEnterTimestampMonotonic="1")):
            self.assertFalse(helper.daemon_predates_setup())
        with patch.object(helper, "unit", return_value=active()):
            self.assertFalse(helper.daemon_predates_setup())

    def start(self, stale, restart_error=None):
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            if restart_error and "restart" in args:
                raise restart_error

        with patch.object(helper, "digest_config", return_value="d"), patch.object(helper, "phase"), \
                patch.object(helper, "stage"), patch.object(helper, "write_marker"), \
                patch.object(helper, "daemon_predates_setup", return_value=stale), \
                patch.object(helper, "verify_daemon") as verify, patch.object(helper, "run", side_effect=run):
            helper.start_daemon("configured:d")
        return calls, verify

    def test_a_daemon_started_before_setup_is_restarted_and_then_verified(self):
        calls, verify = self.start(True)
        self.assertEqual(calls, [(*helper.SYSTEMCTL, "restart", helper.FACE_UNIT)])
        verify.assert_called_once()

    def test_a_current_daemon_is_not_restarted(self):
        calls, verify = self.start(False)
        self.assertEqual(calls, [])
        verify.assert_called_once()

    def test_failed_restart_still_goes_through_verification(self):
        calls, verify = self.start(True, helper.OperationError("restart failed"))
        verify.assert_called_once()


class SmartcardLinkTests(unittest.TestCase):
    TARGET = "/etc/alternatives/gdm-smartcard"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.pam, self.state = root / "pam.d", root / "state"
        self.pam.mkdir()
        self.state.mkdir(mode=0o700)
        self.link = self.pam / "gdm-smartcard"
        for patcher in (patch.object(helper, "PAM_DIR", self.pam), patch.object(helper, "STATE", self.state),
                        patch.object(helper, "PARKED", self.state / "pam-symlinks"),
                        patch.object(helper.os, "getuid", return_value=0)):
            patcher.start()
            self.addCleanup(patcher.stop)
        # The test owns the directory but is not root.
        self.owner = patch.object(helper.stat, "S_ISDIR", wraps=helper.stat.S_ISDIR)

    def stock(self):
        self.link.symlink_to(self.TARGET)

    def patch_owner(self):
        info = self.state.lstat()
        real = Path.lstat
        fake = SimpleNamespace(st_mode=info.st_mode, st_uid=0)
        patcher = patch.object(Path, "lstat", lambda path: fake if path == self.state else real(path))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_stock_link_is_set_aside_and_restored(self):
        self.stock()
        self.patch_owner()
        with helper.stock_pam_symlinks_aside() as moved:
            self.assertEqual(moved, ("gdm-smartcard",))
            self.assertFalse(os.path.lexists(self.link))
        self.assertTrue(self.link.is_symlink())
        self.assertEqual(os.readlink(self.link), self.TARGET)

    def test_link_is_restored_when_removal_fails(self):
        self.stock()
        self.patch_owner()
        with self.assertRaises(RuntimeError):
            with helper.stock_pam_symlinks_aside():
                raise RuntimeError("apt failed")
        self.assertEqual(os.readlink(self.link), self.TARGET)

    def test_other_symlinks_and_regular_files_are_never_moved(self):
        self.link.symlink_to("/etc/elsewhere")
        (self.pam / "other").symlink_to("/etc/alternatives/other")
        with helper.stock_pam_symlinks_aside() as moved:
            self.assertEqual(moved, ())
            self.assertTrue(self.link.is_symlink())
            self.assertTrue((self.pam / "other").is_symlink())
        self.assertEqual(os.readlink(self.link), "/etc/elsewhere")

    def test_an_interrupted_removal_is_repaired_by_the_next_start(self):
        parked = self.state / "pam-symlinks"
        parked.mkdir(mode=0o700)
        (parked / "gdm-smartcard").symlink_to(self.TARGET)
        helper.restore_pam_symlinks()
        self.assertEqual(os.readlink(self.link), self.TARGET)
        self.assertFalse(os.path.lexists(parked / "gdm-smartcard"))

    def test_restore_never_overwrites_a_link_that_exists(self):
        parked = self.state / "pam-symlinks"
        parked.mkdir(mode=0o700)
        (parked / "gdm-smartcard").symlink_to(self.TARGET)
        self.link.write_text("replacement")
        with self.assertRaises(helper.OperationError):
            helper.restore_pam_symlinks()
        self.assertEqual(self.link.read_text(), "replacement")
        self.assertTrue((parked / "gdm-smartcard").is_symlink())

    def test_face_removal_runs_with_the_link_aside_and_other_removals_do_not_touch_it(self):
        self.stock()
        self.patch_owner()
        seen = []
        removal = lambda *args: seen.append(os.path.lexists(self.link))
        packages = [{"facelock"}, set()]
        with patch.object(helper, "installed_names", side_effect=lambda: packages.pop(0)), \
                patch("biometric_manager.face_management.pam_inventory", return_value=((), set())), \
                patch("biometric_manager.pam.inspect", return_value=SimpleNamespace(state="absent")), \
                patch("biometric_manager.maintenance.remove", side_effect=removal), \
                patch.object(helper, "phase"), patch.object(helper, "stage"):
            helper.remove_engine("remove-face")
        self.assertEqual(seen, [False])
        self.assertTrue(self.link.is_symlink())


if __name__ == "__main__":
    unittest.main()
