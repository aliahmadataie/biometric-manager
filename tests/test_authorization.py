"""Regression coverage for one-confirmation, one-authorization PAM changes."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from biometric_manager import authorization
from biometric_manager.face_dialog import FaceDialog
from biometric_manager.fingerprint_dialog import FingerprintDialog
from biometric_manager.model import Finding, State
from biometric_manager.setup_plan import Flow
from biometric_manager.transfers import PREFIX


class PamAuthorizationTests(unittest.TestCase):
    def test_duplicate_click_and_response_only_start_once(self):
        gate = authorization.PamRequest()
        dialog = Mock()
        dialog.pam_operation.side_effect = lambda operation, token: FingerprintDialog.pam_operation(
            dialog, operation, token)
        with patch("biometric_manager.fingerprint_dialog.pam_request", gate), patch(
                "biometric_manager.fingerprint_dialog.Thread") as thread:
            FingerprintDialog.pam_review(dialog, "enable")
            FingerprintDialog.pam_review(dialog, "enable")
            dialog.confirm.assert_called_once()
            apply = dialog.confirm.call_args.args[2]
            apply()
            token = gate.token
            apply()
            dialog.confirm.call_args.kwargs["cancelled"]()
            self.assertIs(gate.token, token)
            gate.release(token)
            apply()
            thread.return_value.start.assert_called_once()

    def test_duplicate_callbacks_start_one_face_or_fingerprint_operation(self):
        cases = (("face_dialog", lambda d: FaceDialog.run(d, "face-delete", "1")),
                 ("fingerprint_dialog", lambda d: FingerprintDialog.operate(d, Mock(), "delete", "left-thumb")))
        for module, call in cases:
            with self.subTest(module=module), patch(
                    f"biometric_manager.{module}.pam_request", authorization.PamRequest()), patch(
                    f"biometric_manager.{module}.Thread") as thread, patch(
                    f"biometric_manager.{module}.Adw"), patch(f"biometric_manager.{module}.Gtk"):
                dialog = Mock()
                call(dialog)
                call(dialog)
                thread.return_value.start.assert_called_once()

    def test_wizard_rejects_a_second_start(self):
        flow = Flow()
        flow.review("install-fingerprint")
        flow.start()
        with self.assertRaises(ValueError):
            flow.start()

    def test_cancelled_confirmation_releases_shared_gate(self):
        gate = authorization.PamRequest()
        token = gate.reserve()
        gate.cancel(token)
        self.assertFalse(gate.start(token))
        next_token = gate.reserve()
        self.assertIsNotNone(next_token)
        self.assertTrue(gate.start(next_token))
        gate.cancel(token)
        self.assertIs(gate.token, next_token)

    def test_programmatic_pam_status_refresh_never_requests_authorization(self):
        dialog = Mock()
        dialog.readers = ()
        dialog.feedback = "Authorization was cancelled."
        with patch("biometric_manager.fingerprint_dialog.packaged_helper", return_value=True):
            for state in (State.DISABLED, State.CONFIGURED):
                FingerprintDialog.dashboard(dialog, [], [], "", [], Finding("shared", state, ""), "")
        dialog.pam_review.assert_not_called()
        dialog.pam_operation.assert_not_called()

    def run_helper(self, code, lines):
        child = SimpleNamespace(stdout=iter(lines), wait=Mock(return_value=code))
        callback = Mock()
        with patch.object(authorization.subprocess, "Popen") as process:
            process.return_value.__enter__.return_value = child
            message = authorization.run_fingerprint_pam("enable", callback)
        process.assert_called_once()
        self.assertEqual(process.call_args.args[0][-2:], ("fingerprint-pam", "enable"))
        return message, callback

    def test_success_and_helper_failure_after_authorization(self):
        passed = PREFIX + '{"kind":"authorized"}\n'
        verified = PREFIX + '{"kind":"fingerprint-pam","detail":"Verified."}\n'
        message, callback = self.run_helper(0, [passed, passed, verified])
        self.assertEqual(message, "Verified.")
        callback.assert_called_once()
        message, callback = self.run_helper(1, [passed, "Operation stopped: reader unavailable.\n"])
        self.assertIn("authorization succeeded", message)
        self.assertIn("reader unavailable", message)
        callback.assert_called_once()

    def test_incorrect_password_or_denial_and_cancellation_have_no_retry(self):
        for code, expected in ((127, "denied"), (126, "cancelled")):
            with self.subTest(code=code):
                message, callback = self.run_helper(code, [])
                self.assertIn(expected, message)
                callback.assert_not_called()
