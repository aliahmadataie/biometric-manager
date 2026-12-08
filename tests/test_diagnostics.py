from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from biometric_manager import compatibility, diagnostics, hardware, pam, services
from biometric_manager.model import Finding, State


class HardwareTests(unittest.TestCase):
    def test_tpm_distinguishes_missing_unknown_and_known_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(hardware.tpm(root).state, State.MISSING)
            (root / "tpm0").mkdir()
            self.assertEqual(hardware.tpm(root).state, State.UNKNOWN)
            version = root / "tpm0" / "tpm_version_major"
            for value, expected in (("1", State.UNSUPPORTED), ("2", State.DETECTED)):
                version.write_text(value)
                self.assertEqual(hardware.tpm(root).state, expected)

    def test_ir_candidates_require_capture_and_face_report_confirms_current_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "video2").mkdir()
            candidate = compatibility.video_inventory(root, lambda _: (True, ("GREY",)), report=set())
            self.assertEqual(diagnostics.camera_findings(candidate)[0].state, State.CANDIDATE)
            confirmed = compatibility.video_inventory(root, lambda _: (True, ("GREY",)), report={"/dev/video2"})
            self.assertTrue(confirmed[0].supports_ir_setup)
            self.assertEqual(diagnostics.camera_findings(confirmed)[0].state, State.DETECTED)
            metadata = compatibility.video_inventory(root, lambda _: (False, ()), report={"/dev/video2"})
            self.assertEqual(metadata[0].kind, "Non-capture")

    def test_facelock_camera_report_decodes_real_journal_format(self):
        message = b" INFO facelock_cli::commands::daemon: camera device \x1b[3mdevice\x1b[0m=/dev/video2 ir=true"
        self.assertEqual(services.reported_ir_paths(json.dumps({"MESSAGE": list(message)})), {"/dev/video2"})
        self.assertEqual(services.reported_ir_paths(json.dumps({"MESSAGE": message.decode().replace("true", "false")})), set())


class PamTests(unittest.TestCase):
    def test_local_overrides_vendor_and_resolves_only_auth_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vendor = root / "vendor"
            vendor.mkdir()
            (vendor / "gdm-password").write_text("auth required pam_fprintd.so\n")
            (root / "gdm-password").write_text(
                "# auth required pam_fprintd.so\n"
                "password required pam_fprintd.so\n"
                "@include shared\n"
            )
            (vendor / "shared").write_text("auth substack common-auth\n")
            (root / "common-auth").write_text(
                "-auth [success=1 default=ignore] /usr/lib/security/pam_facelock.so\n"
            )
            result = pam.inspect("gdm-password", (root, vendor))
            self.assertEqual(result.state, State.CONFIGURED)
            self.assertEqual(result.detail, "FaceLock")

    def test_cycle_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "login").write_text("auth include common-auth\n")
            (root / "common-auth").write_text("@include login\n")
            self.assertEqual(pam.inspect("login", (root,)).state, State.UNKNOWN)


class ServiceTests(unittest.TestCase):
    def test_missing_unit_is_distinct_from_inactive_unit(self):
        for load, expected in (("not-found", State.MISSING), ("loaded", State.INACTIVE)):
            rows = services.unit_findings(services.FPRINT_UNIT,
                                          f"LoadState={load}\nActiveState=inactive\nSubState=dead\n")
            self.assertEqual(rows[0].state, expected)

    def test_active_daemon_with_tss_group(self):
        rows = services.unit_findings(services.FACE_UNIT,
                                      "LoadState=loaded\nActiveState=active\n"
                                      "SupplementaryGroups=video tss\n")
        self.assertEqual([row.state for row in rows], [State.ACTIVE, State.CONFIGURED])

    def test_bundled_components_are_not_presented_as_packages(self):
        self.assertEqual(services.FACE_PACKAGES, ("facelock",))
        self.assertTrue(set(services.LEGACY_FACE_PACKAGES).isdisjoint(services.PACKAGES))

    def test_idle_fprintd_skips_device_call(self):
        with patch.object(services.Gio, "bus_get_sync"), \
                patch.object(services, "owner", return_value=Finding("bus", State.INACTIVE, "")), \
                patch.object(services, "bus_call") as call:
            self.assertEqual(services.bus_findings()[-1].state, State.UNKNOWN)
            call.assert_not_called()

    def test_running_fprintd_uses_read_only_no_activation_call(self):
        with patch.object(services.Gio, "bus_get_sync") as connect, \
                patch.object(services, "owner", return_value=Finding("bus", State.ACTIVE, "")):
            bus = connect.return_value
            bus.call_sync.return_value.unpack.return_value = (["/net/reactivated/Fprint/Device/0"],)
            result = services.bus_findings()[-1]
            self.assertEqual(result.state, State.DETECTED)
            args = bus.call_sync.call_args.args
            self.assertEqual(args[3], "GetDevices")
            self.assertEqual(args[6], services.Gio.DBusCallFlags.NO_AUTO_START)
