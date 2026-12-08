"""Keyring state is read passively and explained. The session bus is always mocked."""

from pathlib import Path
import unittest
from unittest.mock import Mock

from gi.repository import Gio, GLib

from biometric_manager import health, keyring


class KeyringTests(unittest.TestCase):
    def test_reads_only_the_locked_property_without_starting_the_service(self):
        bus = Mock()
        bus.call_sync.return_value = GLib.Variant("(v)", (GLib.Variant("b", True),))
        self.assertIs(keyring.locked(bus), True)
        args = bus.call_sync.call_args.args
        self.assertEqual(args[3], "Get")
        self.assertEqual(args[6], Gio.DBusCallFlags.NO_AUTO_START)
        bus.call_sync.assert_called_once()

    def test_unreachable_keyring_is_unknown(self):
        bus = Mock()
        bus.call_sync.side_effect = GLib.Error("no owner")
        self.assertIsNone(keyring.locked(bus))

    def test_warning_only_when_enabling_desktop_sign_in(self):
        for service in ("global", "gdm-password", "common-auth"):
            self.assertIn("keyring", keyring.warning(service, "enable"))
            self.assertEqual(keyring.warning(service, "disable"), "")
        self.assertEqual(keyring.warning("sudo", "enable"), "")

    def test_health_and_troubleshooting(self):
        def level(value):
            return next((i.level for i in health.health(health.Facts(keyring_locked=value))
                         if i.title == "Login keyring"), None)

        self.assertEqual([level(True), level(False), level(None)], [health.WARN, health.OK, None])
        titles = [p.title for p in health.troubleshoot(health.Facts(keyring_locked=True))]
        self.assertIn("Login keyring is locked", titles)
        self.assertNotIn("Login keyring is locked",
                         [p.title for p in health.troubleshoot(health.Facts(keyring_locked=False))])

    def test_application_never_asks_for_secrets_or_unlock(self):
        source = "".join(p.read_text() for p in Path(keyring.__file__).parent.glob("*.py"))
        for call in ('"Unlock"', "SearchItems", "GetSecret", "import Secret", "secret-tool"):
            self.assertNotIn(call, source)


if __name__ == "__main__":
    unittest.main()
