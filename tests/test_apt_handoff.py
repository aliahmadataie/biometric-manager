from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from biometric_manager import apt_archives, privileged


class AptHandoffTests(unittest.TestCase):
    def test_local_volatile_input_keeps_acquire_enabled_without_network_methods(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / "local-0.deb"
            command = privileged.install_command(("/usr/bin/apt-get", "--no-remove"), (str(archive),),
                                                 {archive: object()}, directory)
            self.assertNotIn("--no-download", command)
            self.assertEqual(command[-2:], ("install", str(archive)))
            self.assertIn(f"Dir::Bin::Methods={directory / 'local-methods'}", command)
            self.assertEqual({entry.name for entry in (directory / "local-methods").iterdir()},
                             {"file", "copy", "store"})

    def test_repository_only_install_retains_no_download(self):
        command = privileged.install_command(("apt-get",), ("fprintd",), {}, Path("/unused"))
        self.assertEqual(command, ("apt-get", "--no-download", "install", "fprintd"))

    def test_reject_relative_local_paths_and_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fprintd.deb"
            path.write_bytes(b"fixture")
            path.chmod(0o644)
            self.assertRaises(apt_archives.ArchiveError, privileged.inspect_install_archive, Path("driver.deb"))
            with patch.object(privileged, "run", side_effect=[
                "Package: fprintd\nVersion: 1.94.5-4\nArchitecture: arm64\n", "amd64\n",
            ]):
                with self.assertRaisesRegex(apt_archives.ArchiveError, "architecture"):
                    privileged.inspect_install_archive(path)
            path.chmod(0o666)
            with self.assertRaisesRegex(apt_archives.ArchiveError, "permissions"):
                privileged.inspect_install_archive(path)

    def test_rechecks_archive_and_sandbox_access_before_real_apt(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "approved.deb"
            identity = ({"Package": "fprintd"}, 7, "verified")
            source.write_bytes(b"fixture")
            trace = []

            def execute(*args, **kwargs):
                if "--audit" in args:
                    return ""
                if "--simulate" in args:
                    trace.append("simulate")
                    return "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded."
                if args[-2] == "install":
                    trace.append("install")
                    self.assertTrue(Path(args[-1]).is_absolute())
                    self.assertEqual(Path(args[-1]).read_bytes(), source.read_bytes())
                    self.assertNotIn("--no-download", args)
                    return ""
                raise AssertionError(args)

            def inspect(path):
                trace.append("verify")
                self.assertEqual(path.read_bytes(), source.read_bytes())
                return identity

            with patch.object(privileged, "run", side_effect=execute), \
                    patch.object(privileged, "inspect_install_archive", side_effect=inspect), \
                    patch.object(privileged, "verify_apt_access", side_effect=lambda *_: trace.append("sandbox")), \
                    patch.object(privileged, "apt_download", side_effect=lambda *a, **k: trace.append("fetch")), \
                    patch.object(privileged, "check_cancel"), patch.object(privileged, "stage"):
                privileged.apt_install((str(source),))
            self.assertEqual(trace, ["verify", "verify", "sandbox", "simulate", "fetch",
                                     "verify", "sandbox", "install"])

    def test_production_stream_preserves_exact_absolute_path_failure(self):
        message = ("E: Internal Error, Pathname to install is not absolute "
                   "'libfprint-2-tod1-broadcom_5.15.377-5.15.021.0-0ubuntu1~26.04.1~oem1_amd64.deb'")
        code = f"import sys; print({message!r}, file=sys.stderr); sys.exit(100)"
        with self.assertRaises(privileged.OperationError) as raised:
            privileged.run(sys.executable, "-c", code)
        self.assertIn(message, str(raised.exception))
