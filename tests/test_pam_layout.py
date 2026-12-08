"""FaceLock rule placement, migration and blocking, on temporary PAM trees only."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from biometric_manager import face_management as face, pam_layout
from biometric_manager.transfers import OperationError

COMMON = ("auth [success=2 default=ignore] pam_unix.so nullok\nauth [success=1 default=ignore] pam_sss.so\n"
          "auth requisite pam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n")
CHECKS = "auth requisite pam_nologin.so\nauth required pam_succeed_if.so user != root quiet_success\n"
GDM = "#%PAM-1.0\n" + CHECKS + "@include common-auth\nauth optional pam_gnome_keyring.so\n@include common-account\n"
SUDO = "session required pam_limits.so\n@include common-auth\n"
TOP = GDM.replace(CHECKS, pam_layout.LINE + CHECKS)


class LayoutTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name, text in (("common-auth", COMMON), ("common-account", "account required pam_unix.so\n"),
                           ("gdm-password", GDM), ("sudo", SUDO)):
            (self.root / name).write_text(text)
        for target, value in (("ROOT", self.root), ("BACKUPS", self.root / "backups")):
            patcher = patch.object(pam_layout, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def state(self, text, service="gdm-password"):
        (self.root / service).write_text(text)
        return pam_layout.analyze(service)

    def test_top_insertion_is_unsafe_only_where_checks_follow(self):
        self.assertEqual(self.state(TOP).state, "unsafe")
        self.assertFalse(self.state(GDM).upstream_safe)
        self.assertEqual(self.state(pam_layout.LINE + SUDO, "sudo").state, "safe")
        self.assertTrue(self.state(SUDO, "sudo").upstream_safe)

    def test_migration_moves_one_rule_below_checks_and_keeps_a_backup(self):
        (self.root / "gdm-password").write_text(TOP)
        with patch.object(face, "event"):
            face.migrate("gdm-password", {}, {"gdm-password"})
        text = (self.root / "gdm-password").read_text()
        self.assertEqual(text, GDM.replace("@include common-auth", pam_layout.LINE + "@include common-auth"))
        self.assertEqual([p.read_text() for p in (self.root / "backups").iterdir()], [TOP])
        self.assertEqual(pam_layout.analyze("gdm-password").state, "safe")
        with self.assertRaises(OperationError):
            face.migrate("gdm-password", {}, {"gdm-password"})

    def test_enable_never_uses_top_insertion_for_gdm(self):
        commands = []
        face.change_one("gdm-password", True, lambda *a, **k: commands.append(a))
        self.assertEqual(commands, [])
        self.assertEqual(pam_layout.analyze("gdm-password").state, "safe")

    def test_unrecognized_checks_block_activation(self):
        for text in (GDM + "auth required pam_group.so\n",
                     GDM.replace(CHECKS, "auth [success=1 default=ignore] pam_succeed_if.so uid > 0\n"),
                     GDM.replace("@include common-auth", "@include other")):
            self.assertEqual(self.state(text).state, "blocked", text)
        (self.root / "common-auth").write_text("auth required pam_faillock.so preauth\n" + COMMON)
        self.assertIn("pam_faillock.so", self.state(GDM).reason)
        with self.assertRaisesRegex(OperationError, "safely"):
            face.change_one("gdm-password", True, None)
        self.assertEqual((self.root / "gdm-password").read_text(), GDM)

    def test_failed_verification_restores_the_original(self):
        (self.root / "gdm-password").write_text(TOP)
        with patch.object(pam_layout, "analyze", return_value=pam_layout.Analysis("blocked")):
            with self.assertRaisesRegex(OperationError, "restored"):
                pam_layout.reposition("gdm-password")
        self.assertEqual((self.root / "gdm-password").read_text(), TOP)


if __name__ == "__main__":
    unittest.main()
