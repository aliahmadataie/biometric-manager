import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from biometric_manager import face_models, privileged
from biometric_manager.transfers import (DownloadCancelled, Monitor, OperationError, Transfer,
                                         apt_transfers, download)


class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.file = self.directory / "archive.part"
        self.now = 10.0
        self.events = []

    def monitor(self, files):
        return Monitor(files, clock=lambda: self.now, emit=lambda kind, **data: self.events.append(data))

    def test_slow_growth_resets_inactivity_and_keeps_exact_totals(self):
        item = Transfer("model", 10, (self.file,))
        existing = Transfer("other", 20, ())
        monitor = self.monitor((item, existing))
        monitor.verified(existing, 20)
        self.file.write_bytes(b"a")
        self.now += 9
        self.assertEqual(monitor.sample((item,)), 0)
        self.assertEqual(self.events[-1]["bytes"], 21)
        self.assertEqual(self.events[-1]["total"], 30)
        self.assertAlmostEqual(self.events[-1]["speed"], 1 / 9)
        self.now += 9
        self.file.write_bytes(b"ab")
        self.assertEqual(monitor.sample((item,)), 0)
        self.assertEqual(self.events[-1]["status"], "receiving")

    def test_stall_and_unknown_total_have_no_estimated_rate(self):
        item = Transfer("model", None, (self.file,))
        monitor = self.monitor((item,))
        self.file.write_bytes(b"abc")
        self.now += 1
        monitor.sample((item,))
        self.now += 15
        self.assertEqual(monitor.sample((item,)), 15)
        last = self.events[-1]
        self.assertEqual((last["status"], last["bytes"], last["total"], last["speed"]),
                         ("stalled", 3, None, None))

    def test_apt_sizes_and_partial_archive_paths(self):
        output = """Reading package lists...
'https://example.org/pool/one.deb' first_1%3a2_amd64.deb 10 SHA512:abc
'https://example.org/pool/two.deb' second.deb 0 SHA256:def
"""
        items = apt_transfers(output, self.directory, partial=True)
        self.assertEqual([item.total for item in items], [10, None])
        self.assertIn(self.directory / "partial" / "first_1:2_amd64.deb", items[0].paths)

    def test_download_process_timeout_and_failure(self):
        item = Transfer("model", None, (self.file,))
        monitor = Monitor((item,), emit=lambda *args, **kwargs: None)
        def run(code):
            download((sys.executable, "-c", code), monitor, (item,), env={}, interval=0.01,
                     inactivity=0.15, cancel=lambda: None)
        with self.assertRaisesRegex(OperationError, "No download bytes"):
            run("import time; time.sleep(5)")
        with self.assertRaisesRegex(OperationError, "exit 3"):
            run("raise SystemExit(3)")

    def test_download_process_interruption_and_retry(self):
        item = Transfer("model", 4, (self.file,))
        monitor = Monitor((item,), emit=lambda *args, **kwargs: None)
        def cancel():
            if self.file.exists():
                raise DownloadCancelled("cancelled")
        child = (sys.executable, "-c",
                 f"import pathlib,time; pathlib.Path({str(self.file)!r}).write_bytes(b'a'); time.sleep(5)")
        with self.assertRaises(DownloadCancelled):
            download(child, monitor, (item,), env={}, interval=0.01, cancel=cancel)
        self.assertEqual(self.file.read_bytes(), b"a")
        self.file.unlink()
        child = (sys.executable, "-c", f"import pathlib; pathlib.Path({str(self.file)!r}).write_bytes(b'abcd')")
        download(child, monitor, (item,), env={}, interval=0.01, cancel=lambda: None)
        self.assertEqual(self.file.read_bytes(), b"abcd")

    def test_model_checksum_failure_keeps_previous_file_and_retry_reuses_verified_model(self):
        models = self.directory / "models"
        models.mkdir()
        pam = self.directory / "common-auth"
        profile = self.directory / "profile.db"
        pam.write_bytes(b"auth required pam_unix.so")
        profile.write_bytes(b"untouched biometric profile fixture")
        dest = models / "model.onnx"
        dest.write_bytes(b"previous")
        digest = hashlib.sha256(b"new").hexdigest()
        fixtures = (("model", dest.name, 3, digest),)

        def transfer(payload):
            def mock_download(args, monitor, active, **kwargs):
                active[0].paths[0].write_bytes(payload)
            return mock_download

        with patch.object(face_models, "MODELS", fixtures), patch.object(face_models, "AUTOMATIC_DOWNLOAD", True), \
                patch.object(face_models, "phase"), patch.object(face_models, "Monitor"), \
                patch.object(face_models, "check_cancel"):
            # Permit a private temporary destination owned by the unprivileged test user.
            with patch.object(Path, "lstat", return_value=type("Info", (), {"st_uid": 0, "st_mode": 0o40755})()):
                with patch.object(face_models, "download", side_effect=transfer(b"bad")):
                    with self.assertRaisesRegex(OperationError, "SHA-256"):
                        face_models.prefetch({}, models)
                self.assertEqual(dest.read_bytes(), b"previous")
                with patch.object(face_models, "download", side_effect=transfer(b"new")) as fetch:
                    face_models.prefetch({}, models)
                    face_models.prefetch({}, models)
                    fetch.assert_called_once()
        self.assertEqual(list(models.iterdir()), [dest])
        self.assertEqual(pam.read_bytes(), b"auth required pam_unix.so")
        # The public default never fetches a model.
        dest.write_bytes(b"old")
        with patch.object(face_models, "MODELS", fixtures), patch.object(face_models, "phase"), \
                patch.object(face_models, "Monitor"), patch.object(face_models, "download") as fetch, \
                patch.object(Path, "lstat", return_value=type("Info", (), {"st_uid": 0, "st_mode": 0o40755})()):
            with self.assertRaisesRegex(OperationError, "disabled"):
                face_models.prefetch({}, models)
        fetch.assert_not_called()
        self.assertEqual(profile.read_bytes(), b"untouched biometric profile fixture")

    def test_apt_download_finishes_before_noncancellable_install(self):
        summary = "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded."
        with patch.object(privileged, "run", side_effect=["", summary, ""]) as run, \
                patch.object(privileged, "apt_download") as fetch, patch.object(privileged, "check_cancel"), \
                patch.object(privileged, "phase"):
            privileged.apt_install(("fprintd",))
        self.assertIn("--download-only", fetch.call_args.args[1])
        self.assertIn("--no-download", run.call_args.args)
        self.assertIsNone(run.call_args.kwargs["timeout"])
