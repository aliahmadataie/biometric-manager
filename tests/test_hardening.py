"""Release hardening regressions. Privileged operations are mocked."""

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from biometric_manager import __version__, face_management as face, fingerprint_pam, privileged
from biometric_manager.transfers import OperationError

ROOT = Path(__file__).parents[1]
APP_ID = "io.github.biometric_manager.BiometricManager"


class PamTimeoutTests(unittest.TestCase):
    def test_timed_out_command_is_rolled_back_even_after_a_partial_edit(self):
        active, calls = set(), []

        def run(*args, **kwargs):
            service, action = args[args.index("--service") + 1], args[2]
            calls.append((action, service))
            if action == "add":
                active.add(service)
                if service == "sudo":
                    raise subprocess.TimeoutExpired(args, 30)
            else:
                active.discard(service)

        rows = {name: {"action": "missing"} for name in face.SERVICES}
        with patch.object(face, "pam_inventory", side_effect=lambda: (rows, set(active))), \
                patch.object(face, "CONFIG") as config, patch.object(face, "daemon"), \
                patch.object(face, "capture_ready"), patch.object(face, "profiles", return_value=[1]), \
                patch.object(face.pam_layout, "analyze", return_value=face.pam_layout.Analysis("absent", upstream_safe=True)), \
                patch.object(face.pam, "inspect") as inspect, patch.object(face, "event"):
            config.read_text.return_value = ""
            inspect.return_value.state = face.State.DISABLED
            with self.assertRaisesRegex(OperationError, "restored"):
                face.pam_change("global", "enable", "alice", run)
        self.assertEqual(active, set())
        self.assertEqual(calls[-2:], [("remove", "sudo"), ("remove", "gdm-password")])


class RestartLoopTests(unittest.TestCase):
    def test_error_is_found_while_a_restart_attempt_reports_success(self):
        line = json.dumps({"_SYSTEMD_INVOCATION_ID": "a", "MESSAGE": "ERROR: open /dev/tpmrm0: Permission denied"})
        properties = {"ActiveState": "activating", "Result": "success", "NRestarts": "3"}
        with patch.object(privileged, "unit", return_value=properties), \
                patch.object(privileged, "run", return_value=line), \
                patch.object(privileged, "configured_with_tpm", return_value=True):
            self.assertTrue(privileged.daemon_problem().tpm_denied)
        with patch.object(privileged, "unit", return_value={**properties, "NRestarts": "0"}), \
                patch.object(privileged, "run") as run:
            self.assertFalse(privileged.daemon_problem().tpm_denied)
        run.assert_not_called()


class OwnOverrideTests(unittest.TestCase):
    def enable(self, drop_ins, content=privileged.DROP_CONTENT):
        with TemporaryDirectory() as tmp:
            drop = Path(tmp) / "60-biometric-manager-tss.conf"
            drop.write_bytes(content)
            properties = {"FragmentPath": privileged.UNIT_PATH, "DropInPaths": drop_ins.format(drop)}
            with patch.object(privileged, "DROP", drop), patch.object(privileged, "unit", return_value=properties), \
                    patch.object(privileged, "run") as run, patch.object(privileged, "write_marker"), \
                    patch.object(privileged, "start_daemon"), patch.object(privileged, "phase"):
                privileged.enable_daemon("digest")
            return [call.args[-2:] for call in run.call_args_list]

    def test_reviewed_override_does_not_block_enabling(self):
        self.assertEqual(self.enable("{}")[-1], ("enable", privileged.FACE_UNIT))

    def test_other_or_edited_overrides_keep_facelock_validation(self):
        for drop_ins, content in (("{} /etc/x.conf", privileged.DROP_CONTENT), ("{}", b"[Service]\n"), ("", b"")):
            with self.subTest(drop_ins=drop_ins):
                self.assertEqual(self.enable(drop_ins, content), [("setup", "--systemd")])


class StockPamOutputTests(unittest.TestCase):
    """common-auth as written by Ubuntu 26.04 pam-auth-update, captured in a VM."""

    BEFORE = (b"auth\t[success=1 default=ignore]\tpam_unix.so nullok\n"
              b"auth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n")
    AFTER = (b"auth\t[success=2 default=ignore]\tpam_fprintd.so max-tries=1 timeout=10 # debug\n"
             b"auth\t[success=1 default=ignore]\tpam_unix.so nullok try_first_pass\n"
             b"auth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n")

    def files(self, auth):
        return {name: auth if name == "common-auth" else b"" for name in fingerprint_pam.MANAGED}

    def test_stock_enable_is_accepted(self):
        self.assertTrue(fingerprint_pam.preserved(self.files(self.BEFORE), self.files(self.AFTER)))

    def test_other_password_rule_changes_are_still_rejected(self):
        for old, new in ((b"nullok try_first_pass", b"try_first_pass"), (b"try_first_pass", b"use_first_pass"),
                         (b"pam_deny.so", b"pam_permit.so")):
            with self.subTest(new=new):
                changed = self.AFTER.replace(old, new, 1)
                self.assertFalse(fingerprint_pam.preserved(self.files(self.BEFORE), self.files(changed)))


class ReleaseMetadataTests(unittest.TestCase):
    def test_metadata_agrees_on_identity_and_version(self):
        info = ET.parse(ROOT / f"data/{APP_ID}.metainfo.xml").getroot()
        self.assertEqual(info.findtext("id"), APP_ID)
        self.assertEqual(info.find("releases/release").get("version"), __version__)
        self.assertEqual(ET.parse(ROOT / f"data/{APP_ID}.svg").getroot().tag.split("}")[-1], "svg")
        self.assertIn(f"Icon={APP_ID}\n", (ROOT / f"data/{APP_ID}.desktop").read_text())
        changelog = (ROOT / "debian/changelog").read_text()
        self.assertTrue(changelog.startswith(f"biometric-manager ({__version__})"))

    def test_helper_lock_is_private(self):
        source = (ROOT / "biometric_manager/privileged.py").read_text()
        self.assertIn("os.fchmod(lock.fileno(), 0o600)", source)


if __name__ == "__main__":
    unittest.main()
