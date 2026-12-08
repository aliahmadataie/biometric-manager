import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from biometric_manager import apt_archives, broadcom, privileged
from biometric_manager.model import Finding, State
from biometric_manager.transfers import apt_archive_plan


class ArchiveRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.body = b"reviewed artifact"
        self.digest = hashlib.sha256(self.body).hexdigest()
        self.expected = self.root / "expected.deb"
        self.remote = f"'https://example.test/pool/package.deb' expected.deb {len(self.body)} SHA256:{self.digest}"

    def test_local_apt_reference_needs_no_cache_copy(self):
        source = self.root / "input with space.deb"
        source.write_bytes(self.body)
        cache = self.root / "cache"
        cache.mkdir()
        plan = f"'file:{source.as_uri().removeprefix('file://')}' expected.deb {len(self.body)}"
        with patch.object(privileged, "run", return_value=plan), patch.object(privileged, "phase"), \
                patch.object(privileged, "download") as download:
            result = privileged.apt_download(("apt-get",), ("--download-only", "install", str(source)),
                                             cache, partial=True)
        self.assertEqual(result, (source,))
        self.assertEqual(list(cache.iterdir()), [])
        download.assert_not_called()

    def test_alternate_remote_filename_is_selected_only_by_digest(self):
        other = self.root / "different-name.deb"
        other.write_bytes(self.body)
        archive = apt_archive_plan(self.remote, self.root)[0]
        self.assertEqual(apt_archives.resolve(archive, self.root, {}), other)

    def test_successful_apt_exit_with_missing_or_cleaned_archive_does_not_complete_download(self):
        def cleaned(*args, **kwargs):
            self.expected.write_bytes(self.body)
            self.expected.unlink()
        for fetch in (Mock(), cleaned):
            with patch.object(privileged, "run", return_value=self.remote), \
                    patch.object(privileged, "download", side_effect=fetch), \
                    patch.object(privileged, "check_cancel"), patch.object(privileged, "phase") as phase, \
                    patch.object(privileged, "Monitor") as monitor:
                with self.assertRaisesRegex(apt_archives.ArchiveError, "reported success.*missing"):
                    privileged.apt_download(("apt-get",), ("download", "package"), self.root)
                self.assertEqual([call.args[0] for call in phase.call_args_list], ["download"])
                monitor.return_value.verified.assert_not_called()

    def test_partial_and_checksum_mismatch_are_distinct(self):
        archive = apt_archive_plan(self.remote, self.root, partial=True)[0]
        partial = self.root / "partial"
        partial.mkdir()
        (partial / self.expected.name).write_bytes(self.body)
        with self.assertRaisesRegex(apt_archives.ArchiveError, "incomplete"):
            apt_archives.resolve(archive, self.root, {})
        self.expected.write_bytes(b"x" * len(self.body))
        with self.assertRaisesRegex(apt_archives.ArchiveError, "SHA-256 mismatch"):
            apt_archives.resolve(archive, self.root, {})

    def test_unapproved_or_changed_local_input_is_rejected(self):
        self.expected.write_bytes(self.body)
        approved = apt_archives.local_sources((str(self.expected),))
        plan = f"'file:{self.expected}' expected.deb {len(self.body)}"
        archive = apt_archive_plan(plan, self.root)[0]
        with self.assertRaisesRegex(apt_archives.ArchiveError, "not approved"):
            apt_archives.resolve(archive, self.root, {})
        self.expected.write_bytes(b"z" * len(self.body))
        with self.assertRaisesRegex(apt_archives.ArchiveError, "changed"):
            apt_archives.resolve(archive, self.root, approved)

    def test_completed_download_is_emitted_after_verify(self):
        self.expected.write_bytes(self.body)
        with patch.object(privileged, "run", return_value=self.remote), patch.object(privileged, "download"), \
                patch.object(privileged, "check_cancel"), patch.object(privileged, "phase") as phase, \
                patch.object(privileged, "Monitor") as monitor:
            self.assertEqual(privileged.apt_download(("apt-get",), ("download", "package"), self.root),
                             (self.expected,))
        self.assertEqual([call.args[0] for call in phase.call_args_list], ["download", "verification"])
        monitor.return_value.verified.assert_called_once()

    def test_verified_cache_survives_interrupted_install_and_is_reused(self):
        self.expected.write_bytes(self.body)
        with patch.object(broadcom, "SIZE", len(self.body)), patch.object(broadcom, "SHA256", self.digest), \
                patch.object(privileged, "validate_broadcom"), patch.object(privileged, "phase"), \
                patch.object(privileged, "fetch_broadcom", return_value=self.expected) as fetch:
            first = privileged.cache_broadcom(self.root, self.root / "staging")
            second = privileged.cache_broadcom(self.root, self.root / "retry")
        self.assertEqual(first, second)
        self.assertEqual(second.read_bytes(), self.body)
        fetch.assert_called_once()

    def test_already_installed_skips_acquisition(self):
        with patch("biometric_manager.hardware.usb_devices", return_value={broadcom.USB_ID: "CV3"}), \
                patch.object(privileged, "installed_names", return_value={broadcom.PACKAGE}), \
                patch.object(privileged, "verify_broadcom_reader") as verify, patch.object(privileged, "stage"), \
                patch.object(privileged, "cache_broadcom") as fetch:
            privileged.install_broadcom("amd64")
        fetch.assert_not_called()
        verify.assert_called_once()

    def test_unchanged_rejected_dependency_plan_blocks_repeat(self):
        state = (Finding("Reader list", State.UNKNOWN, ""),)
        with patch("biometric_manager.hardware.usb_devices", return_value={broadcom.USB_ID: "CV3"}), \
                patch("biometric_manager.services.bus_findings", return_value=state), \
                patch.object(Path, "is_file", return_value=False), \
                patch.object(privileged, "installed_names", return_value=set(privileged.FINGER_PACKAGES)), \
                patch.object(privileged, "broadcom_cache", return_value=self.root), \
                patch.object(privileged, "broadcom_preflight_stamp", return_value="unchanged"), \
                patch.object(privileged, "cache_broadcom", return_value=self.expected) as fetch, \
                patch.object(privileged, "apt_install", side_effect=privileged.PreflightError("Unsafe plan.")):
            with self.assertRaisesRegex(privileged.PreflightError, "Unsafe plan"):
                privileged.install_broadcom("amd64")
            with self.assertRaisesRegex(privileged.OperationError, "resolve the package"):
                privileged.install_broadcom("amd64")
        fetch.assert_called_once()
