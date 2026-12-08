"""Face model import: helper-side installation, client-side checks and argument limits."""

import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from biometric_manager import face_models, model_import
from biometric_manager import privileged as helper
from biometric_manager.setup_plan import HELPER
from biometric_manager.transfers import OperationError

DETECTOR, EMBEDDER = b"detector-bytes", b"embedder-bytes-longer"


def sha(data):
    return hashlib.sha256(data).hexdigest()


FAKE = (("scrfd_2.5g", "scrfd_2.5g_bnkps.onnx", len(DETECTOR), sha(DETECTOR)),
        ("arcface_r50", "w600k_r50.onnx", len(EMBEDDER), sha(EMBEDDER)))
DETECTOR_NAME, EMBEDDER_NAME = FAKE[0][1], FAKE[1][1]


def stream(data):
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return read


class HelperImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        for patcher in (patch.object(face_models, "MODELS", FAKE), patch.object(face_models, "phase"),
                        patch.object(face_models, "check_model_directory")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_import(self, names, data):
        fd = stream(data)
        try:
            face_models.import_models(names, self.directory, fd)
        finally:
            os.close(fd)

    def names(self):
        return sorted(path.name for path in self.directory.iterdir())

    def test_installs_both_models_in_order_with_public_read_mode(self):
        self.run_import((DETECTOR_NAME, EMBEDDER_NAME), DETECTOR + EMBEDDER)
        self.assertEqual((self.directory / DETECTOR_NAME).read_bytes(), DETECTOR)
        self.assertEqual((self.directory / EMBEDDER_NAME).read_bytes(), EMBEDDER)
        self.assertEqual((self.directory / EMBEDDER_NAME).stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.names(), sorted((DETECTOR_NAME, EMBEDDER_NAME)))

    def test_a_single_model_can_be_imported(self):
        self.run_import((EMBEDDER_NAME,), EMBEDDER)
        self.assertEqual(self.names(), [EMBEDDER_NAME])

    def test_wrong_checksum_installs_nothing_and_keeps_the_existing_file(self):
        (self.directory / DETECTOR_NAME).write_bytes(b"older")
        with self.assertRaisesRegex(OperationError, "SHA-256"):
            self.run_import((DETECTOR_NAME,), b"X" * len(DETECTOR))
        self.assertEqual(self.names(), [DETECTOR_NAME])
        self.assertEqual((self.directory / DETECTOR_NAME).read_bytes(), b"older")

    def test_a_failed_second_file_leaves_no_partial_and_keeps_the_verified_first(self):
        with self.assertRaises(OperationError):
            self.run_import((DETECTOR_NAME, EMBEDDER_NAME), DETECTOR + b"Y" * len(EMBEDDER))
        self.assertEqual(self.names(), [DETECTOR_NAME])

    def test_early_end_of_the_stream_installs_nothing(self):
        with self.assertRaisesRegex(OperationError, "ended early"):
            self.run_import((EMBEDDER_NAME,), EMBEDDER[:-3])
        self.assertEqual(self.names(), [])

    def test_only_the_two_reviewed_names_are_accepted(self):
        for names in ((), ("other.onnx",), ("../w600k_r50.onnx",), (DETECTOR_NAME, DETECTOR_NAME),
                      (DETECTOR_NAME, EMBEDDER_NAME, "third.onnx")):
            with self.assertRaises(OperationError, msg=names):
                self.run_import(names, DETECTOR + EMBEDDER)
        self.assertEqual(self.names(), [])

    def test_symlinked_partial_or_destination_is_never_followed(self):
        outside = self.directory / "outside"
        outside.write_bytes(b"keep")
        link = self.directory / (".biometric-manager-" + DETECTOR_NAME + ".import")
        link.symlink_to(outside)
        with self.assertRaises(OperationError):
            self.run_import((DETECTOR_NAME,), DETECTOR)
        self.assertEqual(outside.read_bytes(), b"keep")
        link.unlink()
        (self.directory / DETECTOR_NAME).symlink_to(outside)
        self.run_import((DETECTOR_NAME,), DETECTOR)
        self.assertEqual(outside.read_bytes(), b"keep")
        self.assertFalse((self.directory / DETECTOR_NAME).is_symlink())

    def test_missing_models_report_the_filenames_to_the_desktop_without_downloading(self):
        with patch.object(face_models, "event") as emit, patch.object(face_models, "download") as download, \
                patch.object(face_models.Path, "lstat", create=True):
            with self.assertRaises(OperationError):
                face_models.prefetch({}, self.directory)
        emit.assert_called_once_with("models-required", missing=[DETECTOR_NAME, EMBEDDER_NAME])
        download.assert_not_called()


class ClientTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(model_import, "EXPECTED", {DETECTOR_NAME: (len(DETECTOR), sha(DETECTOR)),
                                                          EMBEDDER_NAME: (len(EMBEDDER), sha(EMBEDDER))})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def file(self, data, name="chosen.bin"):
        path = self.root / name
        path.write_bytes(data)
        return str(path)

    def test_candidate_must_match_size_and_sha256_regardless_of_its_name(self):
        self.assertTrue(model_import.check_candidate(self.file(DETECTOR, "anything.txt"), DETECTOR_NAME)[0])
        ok, message = model_import.check_candidate(self.file(b"short"), DETECTOR_NAME)
        self.assertFalse(ok)
        self.assertIn("Wrong size", message)
        ok, message = model_import.check_candidate(self.file(b"Z" * len(DETECTOR)), DETECTOR_NAME)
        self.assertFalse(ok)
        self.assertIn("SHA-256", message)
        # The detector file is not accepted in the embedder's slot.
        self.assertFalse(model_import.check_candidate(self.file(DETECTOR), EMBEDDER_NAME)[0])
        self.assertFalse(model_import.check_candidate(str(self.root), DETECTOR_NAME)[0])
        self.assertFalse(model_import.check_candidate(str(self.root / "missing"), DETECTOR_NAME)[0])

    def test_feed_sends_exactly_the_pinned_byte_count_and_closes_the_stream(self):
        seen, closed = [], []

        class Sink(io.BytesIO):
            def close(self):
                closed.append(self.getvalue())
                super().close()

        sink = Sink()
        path = self.file(DETECTOR + b"trailing data that must not be sent")
        model_import.feed(sink, [(path, len(DETECTOR))], lambda sent, total: seen.append((sent, total)), Event())
        self.assertEqual(closed, [DETECTOR])
        self.assertEqual(seen[-1], (len(DETECTOR), len(DETECTOR)))

    def test_cancel_and_a_broken_pipe_stop_sending_and_close(self):
        cancel = Event()
        cancel.set()
        sent = []

        class Sink(io.BytesIO):
            def close(self):
                sent.append(self.getvalue())
                super().close()

        model_import.feed(Sink(), [(self.file(DETECTOR), len(DETECTOR))], lambda *_: None, cancel)
        self.assertEqual(sent, [b""])

        class Broken(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError

        broken = Broken()
        model_import.feed(broken, [(self.file(DETECTOR), len(DETECTOR))], lambda *_: None, Event())
        self.assertTrue(broken.closed)

    def test_helper_command_carries_only_reviewed_filenames_never_a_user_path(self):
        argv = model_import.command(model_import.FILES)
        self.assertEqual(argv, ("/usr/bin/pkexec", "--disable-internal-agent", HELPER,
                                "import-face-models", "scrfd_2.5g_bnkps.onnx", "w600k_r50.onnx"))

    def test_license_notice_does_not_claim_a_grant_and_links_are_upstream_https(self):
        text = model_import.LICENSE_TEXT.lower()
        self.assertIn("does not give you a license", text)
        self.assertIn("non-commercial research", text)
        self.assertIn("does not download", text)
        self.assertNotIn("accept", text)
        for _, url in model_import.LINKS:
            self.assertRegex(url, r"^https://github\.com/(deepinsight|tyvsmith)/")


class OperationArgumentTests(unittest.TestCase):
    def main(self, *args):
        output = io.StringIO()
        with patch.object(sys, "argv", ["helper", "import-face-models", *args]), \
                patch("sys.stdout", output), patch.object(helper.os, "getuid", return_value=1000):
            helper.main()
        return output.getvalue()

    def test_helper_accepts_only_model_filenames_as_arguments(self):
        for good in (("w600k_r50.onnx",), ("scrfd_2.5g_bnkps.onnx", "w600k_r50.onnx")):
            self.assertIn("Polkit", self.main(*good))
        for bad in ((), ("/home/user/model.onnx",), ("../w600k_r50.onnx",), ("a b",)):
            self.assertIn("Unexpected setup arguments", self.main(*bad), bad)

    def test_the_operation_has_its_own_polkit_action(self):
        policy = (Path(__file__).parents[1] / "data/io.github.biometric_manager.policy").read_text()
        self.assertIn('io.github.biometric_manager.import-face-models', policy)
        self.assertIn("import-face-models", helper.OPERATIONS)


if __name__ == "__main__":
    unittest.main()
