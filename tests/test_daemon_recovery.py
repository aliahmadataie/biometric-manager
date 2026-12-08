import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from biometric_manager import privileged as helper
from biometric_manager.recovery import HostSetup, SetupRecord, reconcile


DENIAL = "ERROR:tcti: Failed to open specified TCTI device file /dev/tpmrm0: Permission denied"
DEVICE = SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_uid=987, st_gid=987)
PROPS = {"FragmentPath": helper.UNIT_PATH, "User": "", "ActiveState": "activating",
         "InvocationID": "current", "Result": "exit-code", "SupplementaryGroups": ""}


def journals(*rows):
    return "\n".join(json.dumps({"_SYSTEMD_INVOCATION_ID": name, "MESSAGE": message})
                     for name, message in rows)


class DaemonTests(unittest.TestCase):
    def diagnose(self, logs, properties=PROPS, group=SimpleNamespace(gr_gid=987)):
        with patch.object(helper, "unit", return_value=properties), \
                patch.object(helper, "run", return_value=logs), \
                patch.object(helper, "configured_with_tpm", return_value=True), \
                patch.object(Path, "stat", return_value=DEVICE), \
                patch.object(helper.grp, "getgrnam", side_effect=[group]):
            return helper.daemon_problem()

    def test_latest_finished_invocation_provides_evidence_during_crash_loop(self):
        result = self.diagnose(journals(("previous", DENIAL), ("current", "Error in cpuinfo")))
        self.assertTrue(result.fix)
        recovered = reconcile(SetupRecord("configure-face", "Configuration", "failed"),
                              HostSetup(frozenset({"facelock"}), (), False, False, False,
                                        result.detail, result.fix))
        self.assertTrue(recovered.recommended)
        self.assertEqual(recovered.operation, "fix-tpm")

    def test_missing_group_and_existing_overrides_never_offer_fix(self):
        logs = journals(("previous", DENIAL))
        missing = self.diagnose(logs, group=KeyError("tss"))
        self.assertFalse(missing.fix)
        self.assertIn("does not exist", missing.detail)
        override = self.diagnose(logs, {**PROPS, "DropInPaths": "/etc/existing.conf"})
        self.assertFalse(override.fix)
        self.assertTrue(override.tpm_denied)

    def test_unrelated_latest_failure_does_not_inherit_stale_tpm_denial(self):
        result = self.diagnose(journals(("old", DENIAL), ("current", "Error: no camera found")))
        self.assertFalse(result.fix)
        self.assertIn("no camera found", result.detail)

    def test_startup_retries_only_start_and_records_failure_fingerprint(self):
        problem = helper.DaemonProblem("camera unavailable", False, "signature")
        with patch.object(helper, "digest_config", return_value="digest"), \
                patch.object(helper, "verify_daemon", side_effect=helper.OperationError("not active")), \
                patch.object(helper, "daemon_problem", return_value=problem), \
                patch.object(helper, "unit", return_value={"ActiveState": "failed"}), \
                patch.object(helper, "write_marker") as marker, patch.object(helper, "run") as run, \
                patch.object(helper, "phase"), patch.object(helper, "event"):
            with self.assertRaisesRegex(helper.OperationError, "camera unavailable"):
                helper.start_daemon("ready:digest")
            marker.assert_called_once_with("ready:digest:signature")
            run.assert_called_once_with(*helper.SYSTEMCTL, "start", helper.FACE_UNIT, timeout=120)
            run.reset_mock()
            with self.assertRaises(helper.OperationError):
                helper.start_daemon("ready:digest:signature")
            run.assert_not_called()

    def test_active_service_must_answer_dbus(self):
        with patch.object(helper, "unit", return_value={"ActiveState": "active", "MainPID": "42"}), \
                patch.object(helper, "facelock_owner_matches", return_value=True), \
                patch.object(helper, "configured_with_tpm", return_value=True), \
                patch.object(helper, "run", return_value='s "pong"') as dbus:
            helper.verify_daemon()
            self.assertIn("--auto-start=no", dbus.call_args.args)
            dbus.return_value = 's "unexpected"'
            with self.assertRaisesRegex(helper.OperationError, "unexpected"):
                helper.verify_daemon()

    def test_running_daemon_with_result_success_is_not_a_startup_failure(self):
        with patch.object(helper, "unit", return_value={"ActiveState": "active", "Result": "success"}), \
                patch.object(helper, "run") as command:
            result = helper.daemon_problem()
            self.assertFalse(result.fix)
            self.assertIn("is running", result.detail)
            self.assertNotIn("startup failed", result.detail)
            command.assert_not_called()

    def test_diagnosis_before_initial_configuration_explains_instead_of_blaming_tpm(self):
        cases = {"pending:digest": "has not run yet", "installing": "did not finish",
                 "configuring:digest": "did not finish", "": "does not use TPM encryption"}
        for checkpoint, expected in cases.items():
            with tempfile.TemporaryDirectory() as tmp:
                marker = Path(tmp) / "setup"
                if checkpoint:
                    marker.write_text(checkpoint + "\n")
                with patch.object(helper, "MARKER", marker), patch.object(helper, "verify_face_version"), \
                        patch.object(helper, "finish_running_daemon", return_value=False), \
                        patch.object(helper, "configured_with_tpm", return_value=False), \
                        patch.object(helper, "daemon_problem") as problem, patch.object(helper, "run") as command, \
                        patch.object(helper, "write_marker") as write, patch.object(helper, "phase"):
                    with self.assertRaisesRegex(helper.OperationError, expected) as caught:
                        helper.diagnose_tpm()
                    self.assertNotIn("is not configured for TPM", str(caught.exception))
                    problem.assert_not_called()
                    command.assert_not_called()
                    write.assert_not_called()
                    self.assertEqual(marker.read_text().strip() if checkpoint else "", checkpoint)

    def test_failed_diagnosis_does_not_block_fresh_tpm_configuration(self):
        camera = SimpleNamespace(supports_ir_setup=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, marker = root / "config.toml", root / "setup"
            config.write_text("[encryption]\n")
            digest = helper.hashlib.sha256(config.read_bytes()).hexdigest()
            marker.write_text("pending:" + digest + "\n")
            written = []

            def record(value):
                written.append(value)
                marker.write_text(value + "\n")

            with patch.object(helper, "CONFIG", config), patch.object(helper, "MARKER", marker), \
                    patch.object(helper, "verify_face_version"), patch.object(helper, "phase"), \
                    patch.object(helper, "finish_running_daemon", return_value=False), \
                    patch.object(helper, "configured_with_tpm", return_value=False), \
                    patch.object(helper, "write_marker", side_effect=record), \
                    patch.object(helper, "detect", return_value=((), (camera,), True)), \
                    patch.object(Path, "is_char_device", return_value=True), \
                    patch.object(helper, "prefetch"), patch.object(helper, "enable_daemon") as enable, \
                    patch.object(helper, "run") as command:
                with self.assertRaises(helper.OperationError):
                    helper.diagnose_tpm()
                self.assertEqual(marker.read_text().strip(), "pending:" + digest)
                helper.configure()
            command.assert_called_once()
            self.assertEqual(command.call_args.args, helper.SETUP)
            self.assertEqual(helper.SETUP[helper.SETUP.index("--encryption") + 1], "tpm")
            self.assertEqual(written[0], "configuring:" + digest)
            self.assertTrue(written[1].startswith("configured:"))
            enable.assert_called_once()

    def test_post_repair_actions_finish_without_mutating_the_service(self):
        for action in (helper.configure, helper.diagnose_tpm, helper.fix_tpm):
            with tempfile.TemporaryDirectory() as tmp:
                marker = Path(tmp) / "setup"
                marker.write_text("ready:digest:old-failure")
                with patch.object(helper, "MARKER", marker), \
                        patch.object(helper, "verify_face_version"), \
                        patch.object(helper, "unit", return_value={"ActiveState": "active", "MainPID": "42"}), \
                        patch.object(helper, "configured_with_tpm", return_value=True), \
                        patch.object(helper, "facelock_owner_matches", return_value=True), \
                        patch.object(helper, "run", return_value='s "pong"') as command, \
                        patch.object(helper, "digest_config", return_value="digest"), \
                        patch.object(helper, "phase"), patch.object(helper, "stage"), \
                        patch.object(helper, "event") as emit, patch.object(helper, "write_marker") as marker_write:
                    action()
                    command.assert_called_once()
                    self.assertIn("Ping", command.call_args.args)
                    marker_write.assert_called_once_with("complete:digest")
                    emit.assert_called_once_with("daemon-healthy")

    def test_authorized_fix_success_and_rollback_preserve_setup_files(self):
        for failure in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                drop = root / "override.conf"
                marker = root / "marker"
                marker.write_text("ready:digest")
                with patch.object(helper, "DROP_DIR", root), patch.object(helper, "DROP", drop), \
                        patch.object(helper, "MARKER", marker), patch.object(helper.os, "getuid", return_value=0), \
                        patch.object(helper, "verify_face_version"), patch.object(helper, "phase"), \
                        patch.object(helper, "finish_running_daemon", return_value=False), \
                        patch.object(helper, "unit", return_value={"ActiveState": "failed"}), \
                        patch.object(helper, "event"), patch.object(helper.time, "sleep"), \
                        patch.object(helper, "stage"), patch.object(helper, "run"), \
                        patch.object(helper, "digest_config", return_value="digest"), \
                        patch.object(helper, "write_marker") as write, \
                        patch.object(helper, "daemon_problem", return_value=helper.DaemonProblem("denied", True, "id")), \
                        patch.object(helper, "verify_daemon",
                                     side_effect=helper.OperationError("not healthy") if failure else None):
                    # Only substitute ownership for the private test directory.
                    info = root.lstat()
                    original_lstat = Path.lstat
                    with patch.object(Path, "lstat", autospec=True,
                                      side_effect=lambda path: SimpleNamespace(st_uid=0, st_mode=info.st_mode)
                                      if path == root else original_lstat(path)):
                        if failure:
                            with self.assertRaises(helper.OperationError):
                                helper.fix_tpm()
                            self.assertFalse(drop.exists())
                            write.assert_not_called()
                        else:
                            helper.fix_tpm()
                            self.assertEqual(drop.read_bytes(), helper.DROP_CONTENT)
                            write.assert_called_once_with("complete:digest")
