from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from biometric_manager import face_management as face
from biometric_manager.model import State
from biometric_manager.transfers import DownloadCancelled, OperationError


@contextmanager
def peer():
    yield ("connection", ":1.2")


class FaceManagementTests(unittest.TestCase):
    def test_strict_arguments_and_trusted_identity(self):
        for op, args in [("face-delete", ("4294967296",)), ("face-delete", ("-1",)),
                         ("face-list", ("other-user",)), ("face-enroll", ("Hi\nbye",)),
                         ("face-daemon", ("daemon-reload",)), ("face-pam", ("common-auth", "enable")),
                         ("face-pam", ("global", "rollback"))]:
            with self.assertRaises(OperationError):
                face.validated_args(op, args)
        self.assertEqual(face.validated_args("face-delete", ("4294967295",)), (4294967295,))
        for uid in (None, "0", "alice", "1\n2"):
            with self.assertRaises(OperationError):
                face.authorized_user(uid)
        with patch.object(face.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="localuser")):
            self.assertEqual(face.authorized_user("1000"), "localuser")

    def test_list_drops_rows_for_another_account(self):
        rows = [(1, "alice", "Main", 100, "model", "device", "secret-key-id"),
                (2, "bob", "Other", 100, "model", "device", "another")]
        with patch.object(face, "invoke", return_value=(rows,)):
            self.assertEqual(face.profiles(None, "alice"),
                             [{"id": 1, "label": "Main", "created": 100, "model": "model"}])

    def test_recognition_uses_documented_values(self):
        match = face.recognition(((True, 7, "Main", .81),), 1.25)
        self.assertEqual((match["id"], match["score"], match["duration"]), (7, .81, 1.25))
        self.assertIsNone(face.recognition(((False, -1, "", 0.0),), 2)["score"])
        self.assertFalse(face.recognition(((False, -4, "", .7),), 2)["matched"])
        with self.assertRaisesRegex(OperationError, "Camera busy"):
            face.recognition(((False, -2, "Camera busy", 0.0),), 1)

    def test_enrollment_cancellation_never_removes_previous_profile(self):
        with patch.object(face, "daemon", peer), patch.object(face, "capture_ready", return_value={}), \
                patch.object(face, "event"), patch.object(face, "invoke", side_effect=DownloadCancelled("cancel")) as call:
            with self.assertRaises(DownloadCancelled):
                face.profile_operation("face-enroll", ("new",), "alice")
            self.assertEqual([args.args[1] for args in call.call_args_list], ["Enroll"])

    def test_enrollment_reports_only_verified_new_profile(self):
        with patch.object(face, "daemon", peer), patch.object(face, "capture_ready", return_value={}), \
                patch.object(face, "profiles", return_value=[{"id": 7}]), \
                patch.object(face, "invoke", return_value=(7, 5)), patch.object(face, "event") as emit:
            face.profile_operation("face-enroll", ("new",), "alice")
            emit.assert_called_with("face-result", profiles=[{"id": 7}], enrolled=7, samples=5)

    def test_replacement_requires_exact_new_match(self):
        self.assertTrue(face.replacement_match({"matched": True, "id": 8}, 8))
        self.assertFalse(face.replacement_match({"matched": True, "id": 7}, 8))
        self.assertFalse(face.replacement_match({"matched": False, "id": 8}, 8))

    def test_delete_is_scoped_to_authorized_account(self):
        with patch.object(face, "daemon", peer), patch.object(face, "profiles", return_value=[{"id": 7}]), \
                patch.object(face, "invoke") as call:
            with self.assertRaisesRegex(OperationError, "not owned"):
                face.profile_operation("face-delete", (2,), "alice")
            call.assert_not_called()

    def test_pam_service_rollback_uses_upstream_backup_preservation(self):
        with patch.object(face.CONFIG.__class__, "read_text", return_value=""), \
                patch.object(face.pam, "inspect", return_value=SimpleNamespace(state=State.CONFIGURED)), \
                patch.object(face, "pam_inventory", side_effect=[({"sudo": {"action": "present"}}, {"sudo"}), ({}, set())]), \
                patch.object(face, "event"):
            commands = []
            face.pam_change("sudo", "rollback", "alice", lambda *args, **kw: commands.append(args))
            self.assertEqual(commands, [(face.CLI, "pam", "remove", "--service", "sudo", "--yes", "--keep-backup")])

    def test_pam_activation_requires_enrollment_and_refuses_unsafe_polkit(self):
        with patch.object(face.CONFIG.__class__, "read_text", return_value=""), \
                patch.object(face, "pam_inventory", return_value=({}, set())), patch.object(face, "daemon", peer), \
                patch.object(face, "capture_ready", return_value={}), patch.object(face, "profiles", return_value=[]):
            with self.assertRaisesRegex(OperationError, "Enroll"):
                face.pam_change("sudo", "enable", "alice", None)
            with self.assertRaisesRegex(OperationError, "allowlist"):
                face.pam_change("polkit-1", "enable", "alice", None)

    def test_daemon_startup_policy_does_not_change_pam(self):
        with patch.object(face, "system_state", return_value={"UnitFileState": "enabled"}), patch.object(face, "event"):
            commands = []
            face.manage_daemon("enable", lambda *args, **kw: commands.append(args))
            self.assertEqual(commands, [("/usr/bin/systemctl", "--system", "enable", "facelock-daemon.service")])
