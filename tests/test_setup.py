from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from biometric_manager import privileged as helper
from biometric_manager.compatibility import classify_camera, classify_readers
from biometric_manager.setup_plan import FACE_KEY, HELPER, OPERATIONS, Flow, Stage, build_plan


class CompatibilityTests(unittest.TestCase):
    def test_camera_evidence(self):
        self.assertEqual(classify_camera(("MJPG",), True), "Color-capable")
        self.assertEqual(classify_camera(("Y16 ",), True), "Unknown")
        self.assertEqual(classify_camera(("GREY",), True), "IR candidate")
        self.assertEqual(classify_camera((), False), "Non-capture")
        self.assertEqual(classify_camera((), None), "Unknown")

    def test_reader_uses_exact_usb_id(self):
        rows = classify_readers({"0a5c:5843": "", "0a5c:5834": "", "27c6:609c": "",
                                 "ffff:fffe": "Fingerprint reader"}, False)
        self.assertEqual({r.usb_id: r.status for r in rows},
                         {"0a5c:5843": "Driver available", "0a5c:5834": "Unsupported",
                          "27c6:609c": "Supported", "ffff:fffe": "Unknown"})
        self.assertEqual(classify_readers({"0a5c:5843": ""}, True)[0].status, "Unknown")


class PlanTests(unittest.TestCase):
    def test_fingerprint_plan_preserves_installed_package(self):
        readers = classify_readers({"27c6:609c": ""}, False)
        plan = build_plan("fingerprint", {"fprintd"}, True, "amd64", readers)
        self.assertEqual(plan.operation, "install-fingerprint")
        self.assertNotIn(" fprintd", plan.steps[0])
        self.assertIn("libpam-fprintd", plan.steps[0])

    def test_unsupported_and_existing_are_blocked(self):
        cv3 = classify_readers({"0a5c:5843": ""}, False)
        self.assertTrue(build_plan("fingerprint", set(), True, "amd64", cv3).blocked)
        present = build_plan("face", {"facelock"}, True, "amd64", (), existing_face=True)
        self.assertIn("preserved", present.blocked)
        self.assertTrue(build_plan("face", set(), True, "arm64", ()).blocked)
        self.assertTrue(build_plan("face", set(), False, "amd64", ()).blocked)
        self.assertEqual(build_plan("face", set(), True, "amd64", ()).operation, "install-face")

    def test_progress_requires_review_and_retry_returns_to_review(self):
        flow = Flow()
        with self.assertRaises(ValueError):
            flow.start()
        flow.review("install-face")
        flow.start()
        with self.assertRaises(ValueError):
            flow.review("configure-face")
        flow.finish(1)
        self.assertEqual(flow.stage, Stage.FAILED)
        flow.review("install-face")
        flow.start()
        flow.finish(0)
        self.assertEqual(flow.stage, Stage.CONFIGURATION)
        flow.review("configure-face")
        flow.start()
        flow.finish(0)
        self.assertEqual(flow.stage, Stage.COMPLETE)


class HelperTests(unittest.TestCase):
    def test_allowlist_and_policy_match(self):
        policy = ET.parse(Path(__file__).resolve().parents[1] / "data/io.github.biometric_manager.policy")
        seen = set()
        for action in policy.findall("action"):
            annotations = {node.attrib["key"]: node.text for node in action.findall("annotate")}
            self.assertEqual(annotations["org.freedesktop.policykit.exec.path"], HELPER)
            self.assertEqual(action.findtext("defaults/allow_active"), "auth_admin")
            self.assertEqual(action.findtext("defaults/allow_any"), "no")
            op = annotations["org.freedesktop.policykit.exec.argv1"]
            self.assertEqual(helper.operation([op]), op)
            seen.add(op)
        self.assertEqual(seen, OPERATIONS)
        for args in ([], ["install-face", "/tmp/package.deb"], ["--help"], ["/bin/sh"]):
            with self.assertRaises(helper.OperationError):
                helper.operation(args)

    def test_key_validation_refuses_other_keys_and_bundles(self):
        primary = "pub:\nfpr:::::::::" + FACE_KEY
        helper.verify_key(primary + "\nsub:\nfpr:::::::::SOMESUBKEY")
        for text in (primary + "BAD", primary + "\n" + primary, "fpr:::::::::" + FACE_KEY):
            with self.assertRaises(helper.OperationError):
                helper.verify_key(text)

    def test_package_identity_and_hash_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "test.deb"
            file.write_bytes(b"archive")
            for arch in ("arm64", "amd64"):
                fields = f"Package: facelock\nVersion: {helper.FACE_VERSION}\nArchitecture: {arch}\n"
                with patch.object(helper, "run", return_value=fields), self.assertRaises(helper.OperationError):
                    helper.validate_face_package(file)

    def test_apt_refuses_an_unsafe_or_unverified_plan(self):
        summary = "0 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.\n"
        helper.validate_simulation("Inst fprintd (1.94.5 Ubuntu:26.04 [amd64])\n" + summary)
        for plan in ("", "Remv libpam-runtime\n" + summary, "Inst libpam-runtime [1] (2)\n" + summary):
            with patch.object(helper, "run", side_effect=["", plan]) as run:
                with self.assertRaises(helper.OperationError):
                    helper.apt_install(("fprintd",))
                self.assertEqual(run.call_count, 2)

    def test_partial_transaction_and_install_failure(self):
        with patch.object(helper, "run", return_value="Package left unconfigured") as run:
            with self.assertRaisesRegex(helper.OperationError, "incomplete"):
                helper.apt_install(("fprintd",))
            run.assert_called_once()
        summary = "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n"
        with patch.object(helper, "run", side_effect=["", summary, helper.OperationError("apt failed")]):
            with self.assertRaisesRegex(helper.OperationError, "apt failed"):
                helper.apt_install(("fprintd",))

    def test_setup_has_explicit_no_enrollment_no_pam_and_tpm(self):
        self.assertIn("--no-pam", helper.SETUP)
        self.assertIn("--no-enroll", helper.SETUP)
        self.assertEqual(helper.SETUP[helper.SETUP.index("--encryption") + 1], "tpm")

    def test_tpm_override_requires_specific_current_evidence(self):
        props = {"FragmentPath": helper.UNIT_PATH, "User": "", "ActiveState": "failed"}
        device = SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_gid=119, st_uid=119)
        message = "Error opening /dev/tpmrm0: Permission denied"
        self.assertTrue(helper.tpm_permission_evidence(props, device, 119, message))
        self.assertFalse(helper.tpm_permission_evidence(props, device, 119, "Generic TPM failure"))
        self.assertFalse(helper.tpm_permission_evidence({**props, "SupplementaryGroups": "tss"},
                                                       device, 119, message))
        self.assertFalse(helper.tpm_permission_evidence({**props, "DropInPaths": "/etc/custom.conf"},
                                                       device, 119, message))
        device.st_uid = 0
        self.assertFalse(helper.tpm_permission_evidence(props, device, 119, message))
