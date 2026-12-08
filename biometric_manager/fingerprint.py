"""fprintd's own-user D-Bus operations. Fingerprint templates stay in fprintd."""

from contextlib import contextmanager, suppress
from dataclasses import dataclass
import time
from xml.etree import ElementTree

from gi.repository import Gio, GLib

from .services import FPRINT_BUS
from .transfers import OperationError

DEVICE = FPRINT_BUS + ".Device"
MANAGER = FPRINT_BUS + ".Manager"
MANAGER_PATH = "/net/reactivated/Fprint/Manager"
BUS = "org.freedesktop.DBus"
BUS_PATH = "/org/freedesktop/DBus"
FINGERS = tuple(f"{hand}-{finger}" for hand in ("left", "right")
                for finger in ("thumb", "index-finger", "middle-finger", "ring-finger", "little-finger"))

MESSAGES = {
    "enroll-stage-passed": "Scan accepted. Lift and touch the same finger again.",
    "enroll-retry-scan": "Lift your finger and try the scan again.",
    "enroll-swipe-too-short": "Swipe your finger more slowly across the reader.",
    "enroll-finger-not-centered": "Center your finger on the reader and try again.",
    "enroll-remove-and-retry": "Lift your finger completely before trying again.",
    "enroll-completed": "Fingerprint registered.",
    "verify-match": "Fingerprint matched.",
    "verify-no-match": "Fingerprint did not match.",
    "verify-retry-scan": "Lift your finger and try again.",
    "verify-swipe-too-short": "Swipe your finger more slowly.",
    "verify-finger-not-centered": "Center your finger on the reader.",
    "verify-remove-and-retry": "Lift your finger completely before trying again.",
    "enroll-duplicate": "This fingerprint is already registered.",
    "verify-disconnected": "The reader disconnected.",
    "enroll-disconnected": "The reader disconnected.",
}


def error_text(error):
    if "AlreadyInUse" in error or "ClaimDevice" in error:
        return "The reader is busy. Finish authentication or close the fingerprint panel in GNOME Settings, then retry."
    if any(code in error for code in ("NoSuchDevice", "UnknownObject", "Disconnected", "NameHasNoOwner")):
        return "The reader is unavailable or disconnected. Check the connection and rescan."
    if "PermissionDenied" in error or "AccessDenied" in error:
        return "fprintd did not authorize this action for the current desktop user."
    return error


@dataclass(frozen=True)
class ReaderInfo:
    path: str
    name: str
    fingers: tuple[str, ...]
    stages: int | None
    scan: str
    methods: frozenset[str]


class Client:
    def __init__(self, connection, activate=False):
        self.connection = connection
        self.owner = None
        if activate:
            self.raw(FPRINT_BUS, MANAGER_PATH, MANAGER, "GetDevices", auto=True)
        self.owner = self.raw(BUS, BUS_PATH, BUS, "GetNameOwner", "(s)", (FPRINT_BUS,))[0]
        if self.raw(BUS, BUS_PATH, BUS, "GetConnectionUnixUser", "(s)", (self.owner,))[0] != 0:
            raise OperationError("Untrusted fprintd system-bus owner.")

    def raw(self, destination, path, interface, method, signature=None, values=(), auto=False):
        args = GLib.Variant(signature, values) if signature else None
        result = self.connection.call_sync(destination, path, interface, method, args, None,
                                           Gio.DBusCallFlags.NONE if auto else Gio.DBusCallFlags.NO_AUTO_START,
                                           9000, None)
        return result.unpack()

    def call(self, path, method, signature=None, values=()):
        return self.raw(self.owner, path, DEVICE, method, signature, values)

    def readers(self, username=""):
        paths = self.raw(self.owner, MANAGER_PATH, MANAGER, "GetDevices")[0]
        return tuple(self.reader(path, username) for path in paths)

    def reader(self, path, username=""):
        props = self.raw(self.owner, path, "org.freedesktop.DBus.Properties",
                         "GetAll", "(s)", (DEVICE,))[0]
        xml = self.raw(self.owner, path, "org.freedesktop.DBus.Introspectable", "Introspect")[0]
        methods = frozenset(node.get("name") for node in ElementTree.fromstring(xml).findall(
            f"./interface[@name='{DEVICE}']/method"))
        try:
            fingers = self.call(path, "ListEnrolledFingers", "(s)", (username,))[0]
        except GLib.Error as exc:
            if "NoEnrolledPrints" not in exc.message:
                raise
            fingers = ()
        stages = props.get("num-enroll-stages")
        return ReaderInfo(path, props.get("name", "Fingerprint reader"), tuple(fingers),
                          stages if isinstance(stages, int) and stages > 0 else None,
                          props.get("scan-type", "press"), methods)

    @contextmanager
    def claim(self, reader):
        self.call(reader.path, "Claim", "(s)", ("",))
        try:
            yield
        finally:
            with suppress(GLib.Error):
                self.call(reader.path, "Release")

    def remove(self, reader, finger=None):
        method = "DeleteEnrolledFinger" if finger else "DeleteEnrolledFingers2"
        if finger and finger not in FINGERS:
            raise OperationError("Choose a valid finger.")
        if method not in reader.methods:
            raise OperationError("This fprintd device does not advertise the requested deletion API.")
        with self.claim(reader):
            self.call(reader.path, method, "(s)" if finger else None, (finger,) if finger else ())
        refreshed = self.reader(reader.path)
        if (finger and finger in refreshed.fingers) or (not finger and refreshed.fingers):
            raise OperationError("fprintd still reports the selected enrollment.")
        return refreshed

    def capture(self, reader, kind, finger, cancel, progress, seconds=90):
        if kind not in {"Enroll", "Verify"} or finger not in FINGERS:
            raise OperationError("Choose a valid fingerprint operation and finger.")
        if kind == "Enroll" and finger in reader.fingers:
            raise OperationError("This finger is already registered. Delete that individual enrollment explicitly before registering it again.")
        if kind == "Verify" and finger not in reader.fingers:
            raise OperationError("Register the selected finger before testing it.")
        context = GLib.MainContext.new()
        context.push_thread_default()
        signal = 0
        terminal = None
        count = 0
        stages = None

        def status(_connection, _sender, _path, _interface, _member, params):
            nonlocal terminal, count
            result, done = params.unpack()
            if result == "enroll-stage-passed":
                count += 1
            if result == "enroll-completed" and stages:
                count = stages
            progress(MESSAGES.get(result, result), count, stages)
            if done:
                terminal = result

        try:
            signal = self.connection.signal_subscribe(
                self.owner, DEVICE, kind + "Status", reader.path, None,
                Gio.DBusSignalFlags.NONE, status)
            with self.claim(reader):
                if cancel.is_set():
                    raise OperationError("Fingerprint capture cancelled.")
                if kind == "Enroll":
                    with suppress(GLib.Error):
                        raw = self.raw(self.owner, reader.path, "org.freedesktop.DBus.Properties",
                                       "Get", "(ss)", (DEVICE, "num-enroll-stages"))[0]
                        stages = raw if isinstance(raw, int) and raw > 0 else None
                progress("Swipe your finger across the reader." if reader.scan == "swipe" else
                         "Touch the reader with the selected finger.", 0, stages)
                self.call(reader.path, kind + "Start", "(s)", (finger,))
                try:
                    deadline = time.monotonic() + seconds
                    check_owner_at = time.monotonic() + 1
                    while terminal is None:
                        while context.pending():
                            context.iteration(False)
                        if terminal is not None:
                            break
                        if cancel.wait(0.08):
                            raise OperationError("Fingerprint capture cancelled.")
                        if time.monotonic() >= deadline:
                            raise OperationError("Fingerprint capture timed out. Lift your finger and retry.")
                        if time.monotonic() >= check_owner_at:
                            check_owner_at = time.monotonic() + 1
                            if self.connection.is_closed() or not self.raw(
                                BUS, BUS_PATH, BUS, "NameHasOwner", "(s)", (self.owner,))[0]:
                                raise OperationError("The fingerprint daemon disconnected.")
                finally:
                    with suppress(GLib.Error):
                        if terminal not in {"enroll-disconnected", "verify-disconnected"}:
                            self.call(reader.path, kind + "Stop")
            accepted = {"Enroll": {"enroll-completed"}, "Verify": {"verify-match", "verify-no-match"}}
            if terminal not in accepted[kind]:
                raise OperationError(MESSAGES.get(terminal, f"fprintd ended capture: {terminal}"))
            return terminal
        finally:
            if signal:
                self.connection.signal_unsubscribe(signal)
            context.pop_thread_default()


@contextmanager
def connect(activate=False):
    conn = None
    try:
        addr = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, None)
        flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        conn = Gio.DBusConnection.new_for_address_sync(addr, flags, None, None)
        yield Client(conn, activate)
    except GLib.Error as exc:
        raise OperationError(error_text(exc.message)) from exc
    finally:
        if conn:
            with suppress(GLib.Error):
                conn.close_sync(None)


def has_profiles(username):
    with connect(activate=True) as client:
        return any(reader.fingers for reader in client.readers(username))
