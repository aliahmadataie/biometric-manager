"""Read-only login keyring state and guidance.

Only the Locked property is read. Nothing here starts the keyring service, requests a secret,
asks to unlock or handles a password.
"""

from gi.repository import Gio, GLib

SERVICE = "org.freedesktop.secrets"
LOGIN = "/org/freedesktop/secrets/collection/login"

LIMITATION = ("Signing in with a face or fingerprint gives GNOME no password, so the login keyring stays locked "
              "and GNOME may ask for it. Sign in with your password to unlock it automatically.")
GUIDANCE = ("Enter your login password in GNOME's prompt once; the keyring then stays unlocked until you log out. "
            "If you cancel, applications can ask again. To unlock at sign-in, use your password or turn off "
            "biometric authentication for the GNOME login screen. Do not remove the keyring password.")


def locked(bus=None):
    """True or False for the login keyring, None when it cannot be read."""
    try:
        bus = bus or Gio.bus_get_sync(Gio.BusType.SESSION)
        reply = bus.call_sync(SERVICE, LOGIN, "org.freedesktop.DBus.Properties", "Get",
                              GLib.Variant("(ss)", ("org.freedesktop.Secret.Collection", "Locked")),
                              GLib.VariantType("(v)"), Gio.DBusCallFlags.NO_AUTO_START, 2000, None)
        value = reply.unpack()[0]
    except GLib.Error:
        return None
    return value if isinstance(value, bool) else None


def describe(value):
    return {True: "Locked", False: "Unlocked", None: "Unknown"}[value]


def warning(service, action):
    """Text to add to a confirmation that enables biometric sign-in to the desktop."""
    return f"\n\n{LIMITATION}" if action == "enable" and service in {"global", "gdm-password", "common-auth"} else ""
