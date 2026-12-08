from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gi.repository import GLib

from biometric_manager import broadcom, fingerprint as fp, fingerprint_pam as auth, privileged
from biometric_manager.compatibility import Reader
from biometric_manager.recovery import HostSetup, SetupRecord, reconcile
from biometric_manager.setup_plan import broadcom_plan
from biometric_manager.transfers import OperationError


def reader(methods=(), fingers=()):
    return fp.ReaderInfo("/net/reactivated/Fprint/Device/0", "Test reader", fingers, None,
                         "press", frozenset(methods))


class FingerprintTests(unittest.TestCase):
    def client(self, signals=()):
        client = fp.Client.__new__(fp.Client)
        client.owner = ":1.43"
        client.connection = Mock()
        callback = None

        def subscribe(*args):
            nonlocal callback
            callback = args[-1]
            return 7

        def call(_path, method, *_args):
            if method in {"EnrollStart", "VerifyStart"}:
                for status, done in signals:
                    callback(None, None, None, None, None, GLib.Variant("(sb)", (status, done)))
            return ()

        client.connection.signal_subscribe.side_effect = subscribe
        client.raw = Mock(return_value=(4,))
        client.call = Mock(side_effect=call)
        return client

    def test_enrollment_counts_actual_stages_and_releases(self):
        client = self.client((("enroll-retry-scan", False), ("enroll-stage-passed", False),
                              ("enroll-completed", True)))
        progress = Mock()
        result = client.capture(reader(), "Enroll", "right-index-finger", Event(), progress)
        self.assertEqual(result, "enroll-completed")
        self.assertEqual([call.args[1] for call in progress.call_args_list], [0, 0, 1, 4])
        self.assertEqual([row.args[1] for row in client.call.call_args_list],
                         ["Claim", "EnrollStart", "EnrollStop", "Release"])
        self.assertEqual(client.call.call_args_list[0].args[-1], ("",))

    def test_verify_no_match_is_a_real_outcome(self):
        client = self.client((("verify-no-match", True),))
        self.assertEqual(client.capture(reader(fingers=("left-thumb",)), "Verify", "left-thumb",
                                        Event(), Mock()), "verify-no-match")
        self.assertIn("VerifyStop", [row.args[1] for row in client.call.call_args_list])

    def test_cancel_and_timeout_release_claim(self):
        client = self.client()
        cancel = Event()
        cancel.set()
        with self.assertRaisesRegex(OperationError, "cancelled"):
            client.capture(reader(), "Enroll", "left-thumb", cancel, Mock())
        self.assertEqual([row.args[1] for row in client.call.call_args_list], ["Claim", "Release"])
        client.call.reset_mock()
        with self.assertRaisesRegex(OperationError, "timed out"):
            client.capture(reader(), "Enroll", "left-thumb", Event(), Mock(), seconds=0)
        self.assertEqual([row.args[1] for row in client.call.call_args_list],
                         ["Claim", "EnrollStart", "EnrollStop", "Release"])

    def test_busy_claim_is_not_released_and_disconnect_skips_stop(self):
        client = self.client()
        client.call.side_effect = OperationError("AlreadyInUse")
        with self.assertRaises(OperationError):
            client.capture(reader(), "Enroll", "left-thumb", Event(), Mock())
        self.assertEqual(client.call.call_count, 1)
        self.assertIn("busy", fp.error_text("AlreadyInUse"))
        client = self.client((("enroll-disconnected", True),))
        with self.assertRaisesRegex(OperationError, "disconnected"):
            client.capture(reader(), "Enroll", "left-thumb", Event(), Mock())
        self.assertNotIn("EnrollStop", [row.args[1] for row in client.call.call_args_list])

    def test_single_delete_never_falls_back_to_delete_all(self):
        client = self.client()
        with self.assertRaisesRegex(OperationError, "does not advertise"):
            client.remove(reader(methods=("DeleteEnrolledFingers2",)), "left-thumb")
        client.call.assert_not_called()
        enrolled = reader(methods=("DeleteEnrolledFinger",), fingers=("left-thumb",))
        client.reader = Mock(return_value=reader())
        client.remove(enrolled, "left-thumb")
        self.assertEqual([row.args[1] for row in client.call.call_args_list],
                         ["Claim", "DeleteEnrolledFinger", "Release"])

    def test_inventory_uses_advertised_methods_and_empty_account(self):
        client = self.client()
        client.raw.side_effect = [
            ({"name": "Test", "num-enroll-stages": -1, "scan-type": "swipe"},),
            ('<node><interface name="net.reactivated.Fprint.Device"><method name="DeleteEnrolledFinger"/></interface></node>',)]
        client.call.side_effect = None
        client.call.return_value = (["left-thumb"],)
        result = client.reader(reader().path)
        self.assertEqual(result.fingers, ("left-thumb",))
        self.assertIn("DeleteEnrolledFinger", result.methods)
        self.assertIsNone(result.stages)
        self.assertEqual(client.call.call_args.args[-1], ("",))


class DriverTests(unittest.TestCase):
    def test_exact_target_arch_and_recovery(self):
        hardware = (Reader(broadcom.USB_ID, "Broadcom", "Driver available", ""),)
        with patch.object(Path, "is_file", return_value=False):
            self.assertEqual(broadcom_plan(set(), True, "amd64", hardware).operation, "install-broadcom")
            self.assertTrue(broadcom_plan(set(), True, "arm64", hardware).blocked)
            self.assertIsNone(broadcom_plan(set(), True, "amd64", ()))
        saved = SetupRecord("install-broadcom", "Installation", "running")
        installed = HostSetup(frozenset({broadcom.PACKAGE}), (), False, False, False)
        self.assertIsNone(reconcile(saved, installed))

    def test_repo_key_and_archive_identity_are_pinned(self):
        with self.assertRaises(OperationError):
            privileged.verify_key("pub:\nfpr:::::::::WRONG", broadcom.FINGERPRINT)
        privileged.verify_key("pub:\nfpr:::::::::" + broadcom.FINGERPRINT, broadcom.FINGERPRINT)
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "wrong.deb"
            package.write_bytes(b"not signed package bytes")
            with patch.object(privileged, "run", return_value=f"Package: {broadcom.PACKAGE}\n"
                              f"Version: {broadcom.VERSION}\nArchitecture: amd64\n"):
                with self.assertRaisesRegex(OperationError, "digest"):
                    privileged.validate_broadcom(package)


class PamTests(unittest.TestCase):
    def test_preserve_password_facelock_and_non_auth_stacks(self):
        before = {name: b"# unchanged" for name in auth.MANAGED}
        before["common-auth"] = b"auth sufficient pam_facelock.so\nauth [success=1 default=ignore] pam_unix.so\n"
        after = dict(before)
        after["common-auth"] = after["common-auth"].replace(b"success=1", b"success=2") + b"auth sufficient pam_fprintd.so\n"
        self.assertTrue(auth.preserved(before, after))
        self.assertTrue(auth.fingerprint_rule(after["common-auth"]))
        after["common-auth"] = after["common-auth"].replace(b"pam_facelock.so", b"pam_deny.so")
        self.assertFalse(auth.preserved(before, after))

    def test_enable_and_rollback_use_only_ubuntu_profile(self):
        before = {name: b"# unchanged" for name in auth.MANAGED}
        before["common-auth"] = b"auth [success=1 default=ignore] pam_unix.so\n"
        after = dict(before)
        after["common-auth"] += b"auth sufficient pam_fprintd.so\n"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile"
            profile.write_bytes(b"Default: no\nAuth:\n pam_fprintd.so\n")
            original_lstat = Path.lstat
            mode = root.stat().st_mode
            with patch.object(auth, "PROFILE", profile), patch.object(auth, "STATE", root), \
                    patch.object(auth, "snapshot", side_effect=[before, after, after, before]), \
                    patch.object(auth, "has_profiles", return_value=True), patch.object(auth, "event"), \
                    patch.object(Path, "lstat", autospec=True, side_effect=lambda path: (
                        SimpleNamespace(st_mode=mode, st_uid=0) if path == root else original_lstat(path))):
                run = Mock()
                auth.update("enable", "alice", run)
                auth.update("rollback", "alice", run)
                self.assertEqual([row.args for row in run.call_args_list], [
                    ("/usr/sbin/pam-auth-update", "--enable", "fprintd"),
                    ("/usr/sbin/pam-auth-update", "--disable", "fprintd")])

    def test_failed_fingerprint_verification_rolls_back_before_retry(self):
        before = {name: b"# unchanged" for name in auth.MANAGED}
        before["common-auth"] = b"auth sufficient pam_facelock.so\nauth required pam_unix.so\n"
        unexpected = dict(before, **{"common-auth": b"auth sufficient pam_fprintd.so\n"})
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "profile"
            profile.write_bytes(b"Default: no\nAuth:\n pam_fprintd.so\n")
            with patch.object(auth, "PROFILE", profile), patch.object(auth, "STATE", root), \
                    patch.object(auth, "snapshot", side_effect=[before, unexpected, unexpected, before]), \
                    patch.object(auth, "has_profiles", return_value=True), patch.object(auth, "event"), \
                    patch.object(Path, "lstat", return_value=SimpleNamespace(
                        st_mode=root.stat().st_mode, st_uid=0)):
                run = Mock()
                with self.assertRaisesRegex(OperationError, "only the requested fingerprint profile"):
                    auth.update("enable", "alice", run)
                self.assertEqual([call.args[1] for call in run.call_args_list], ["--enable", "--disable"])
            self.assertFalse((root / "fingerprint-pam-pending.json").exists())
            self.assertFalse((root / "fingerprint-pam.json").exists())
