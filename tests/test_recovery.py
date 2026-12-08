import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from biometric_manager import face_models
from biometric_manager.privileged import recoverable_configuration
from biometric_manager.recovery import HostSetup, SetupJournal, SetupRecord, reconcile
from biometric_manager.transfers import DownloadCancelled, DownloadFailed


def host(packages=(), models=(), configured=False, busy=False, package_issue=False):
    return HostSetup(frozenset(packages), models, configured, busy, package_issue)


class RecoveryTests(unittest.TestCase):
    def test_restart_reconciles_installation_completed_while_gui_was_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "setup.json"
            SetupJournal(state).save(SetupRecord("install-face", "Installation", "running", ["APT started"]))
            record = SetupJournal(state).load()
            self.assertEqual(record.logs, ["APT started"])
            recovered = reconcile(record, host(["facelock"]))
            self.assertEqual(recovered.operation, "configure-face")
            self.assertIsNone(reconcile(record, host(["facelock"], configured=True)))

    def test_restart_promotes_stale_post_repair_failure_preserving_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = SetupJournal(Path(tmp) / "setup.json")
            failed = SetupRecord("diagnose-tpm", "Verification", "failed", ["systemd result: success"])
            journal.save(failed)
            healthy = host(["facelock"], configured=True)
            record = journal.complete_if_healthy(failed, healthy)
            self.assertEqual((record.status, record.stage), ("complete", "Verified daemon"))
            self.assertEqual(journal.load().logs, failed.logs)
            self.assertIsNone(reconcile(record, healthy))

    def test_stale_tpm_diagnosis_on_fresh_install_resumes_configuration(self):
        fresh = HostSetup(frozenset({"facelock"}), (), False, False, False, tpm_configured=False)
        for operation in ("diagnose-tpm", "fix-tpm"):
            for status in ("failed", "running", "paused"):
                recovered = reconcile(SetupRecord(operation, "Verification", status), fresh)
                self.assertEqual(recovered.operation, "configure-face", (operation, status))
        # An install that already selected TPM keeps its diagnosis checkpoint.
        configured = HostSetup(frozenset({"facelock"}), (), False, False, False, tpm_configured=True)
        self.assertEqual(reconcile(SetupRecord("diagnose-tpm", "Verification", "failed"), configured).operation,
                         "diagnose-tpm")

    def test_legacy_download_and_external_package_state(self):
        models = (("arcface_r50", "Partial download", 123, 456),)
        self.assertEqual(reconcile(SetupRecord(), host(["facelock"], models)).operation, "configure-face")
        record = SetupRecord("install-fingerprint", "Installation", "running")
        self.assertIsNone(reconcile(record, host(["fprintd", "libpam-fprintd"])))
        self.assertTrue(reconcile(record, host(busy=True)).blocked)
        self.assertTrue(reconcile(record, host(package_issue=True)).blocked)

    def test_partial_configuration_allows_approved_fields_and_preserves_user_changes(self):
        base = {"device": {}, "recognition": {}, "daemon": {}, "storage": {}, "security": {},
                "encryption": {}, "notification": {"notify_on_failure": False}, "audit": {}, "snapshots": {}}
        partial = {**base, "device": {"path": "/dev/video2"},
                   "recognition": {"detector_model": face_models.MODELS[0][1],
                                   "detector_sha256": face_models.MODELS[0][3]},
                   "encryption": {"method": "tpm"}}
        self.assertTrue(recoverable_configuration(json.loads(json.dumps(partial))))
        partial["security"] = {"require_ir": False}
        self.assertFalse(recoverable_configuration(json.loads(json.dumps(partial))))
        partial["security"] = {}
        partial["encryption"] = {"method": "none"}
        self.assertFalse(recoverable_configuration(json.loads(json.dumps(partial))))

    def test_owner_disconnect_stops_download_and_keeps_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            partial = Path(tmp) / "partial"
            payload = f"from pathlib import Path; import time; Path({str(partial)!r}).write_bytes(b'partial'); time.sleep(30)"
            script = f"""
import sys
from pathlib import Path
from biometric_manager import transfers
transfers.CLIENT_PIPE = True
item = transfers.Transfer("model", None, (Path({str(partial)!r}),))
try:
    transfers.download((sys.executable, "-c", {payload!r}),
                       transfers.Monitor((item,)), (item,), env={{}}, interval=0.03)
except transfers.DownloadCancelled:
    raise SystemExit(2)
raise SystemExit(1)
"""
            with subprocess.Popen((sys.executable, "-c", script), stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL) as helper:
                limit = time.monotonic() + 3
                while not partial.exists() and time.monotonic() < limit:
                    time.sleep(0.02)
                self.assertTrue(partial.exists())
                helper.stdin.close()
                self.assertEqual(helper.wait(timeout=4), 2)
            self.assertEqual(partial.read_bytes(), b"partial")

    def test_desktop_disconnect_does_not_interrupt_critical_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            finished = Path(tmp) / "finished"
            payload = ("import time; from pathlib import Path; print('started', flush=True); "
                       f"time.sleep(0.15); print('still running', flush=True); Path({str(finished)!r}).touch()")
            script = ("import sys; from biometric_manager.privileged import run; "
                      f"run(sys.executable, '-c', {payload!r}, timeout=None)")
            with subprocess.Popen((sys.executable, "-c", script), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True) as helper:
                self.assertEqual(helper.stdout.readline().strip(), "started")
                helper.stdout.close()
                helper.stdin.close()
                self.assertEqual(helper.wait(timeout=4), 0)
            self.assertTrue(finished.exists())


class ResumeTests(unittest.TestCase):
    def test_resume_imports_legacy_partial_and_never_removes_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            legacy = directory / "model.tmp"
            legacy.write_bytes(b"ab")
            legacy.chmod(0o600)
            item = face_models.Transfer("test", 6, ())
            content = b"abcdef"
            digest = hashlib.sha256(content).hexdigest()

            def interrupted(args, _monitor, active, **kwargs):
                self.assertIn("--continue-at", args)
                self.assertEqual(active[0].paths[0].read_bytes(), b"ab")
                active[0].paths[0].write_bytes(b"abcd")
                raise DownloadCancelled("closed")

            def resume(args, _monitor, active, **kwargs):
                self.assertIn("--continue-at", args)
                self.assertEqual(active[0].paths[0].read_bytes(), b"abcd")
                active[0].paths[0].write_bytes(content)

            with patch.object(face_models, "phase"), patch.object(face_models, "Monitor") as monitor:
                with patch.object(face_models, "download", side_effect=interrupted):
                    with self.assertRaises(DownloadCancelled):
                        face_models.fetch_model({}, directory, monitor.return_value, item,
                                                "model.onnx", 6, digest)
                with patch.object(face_models, "download", side_effect=resume):
                    face_models.fetch_model({}, directory, monitor.return_value, item,
                                            "model.onnx", 6, digest)
            self.assertEqual((directory / "model.onnx").read_bytes(), content)
            self.assertEqual(legacy.read_bytes(), b"ab")
            self.assertFalse((directory / ".biometric-manager-model.onnx.part").exists())

    def test_range_refusal_restarts_only_the_app_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            legacy = directory / "model.tmp"
            legacy.write_bytes(b"a")
            legacy.chmod(0o600)
            item = face_models.Transfer("test", 2, ())
            calls = []

            def fetch(args, monitor, active, **kwargs):
                calls.append(args)
                if "--continue-at" in args:
                    raise DownloadFailed("curl", 33)
                self.assertEqual(active[0].paths[0].stat().st_size, 0)
                active[0].paths[0].write_bytes(b"ab")

            with patch.object(face_models, "phase"), patch.object(face_models, "Monitor") as monitor, \
                    patch.object(face_models, "download", side_effect=fetch):
                face_models.fetch_model({}, directory, monitor.return_value, item,
                                        "model.onnx", 2, hashlib.sha256(b"ab").hexdigest())
            self.assertEqual(len(calls), 2)
            self.assertEqual(legacy.read_bytes(), b"a")
