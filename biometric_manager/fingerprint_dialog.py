"""Libadwaita fingerprint dashboard and fprintd capture controls."""

from pathlib import Path
from threading import Event, Thread

from gi.repository import Adw, GLib, Gtk

from . import broadcom, keyring, pam, reader_status
from .panel import Panel
from .authorization import pam_request, run_fingerprint_pam
from .compatibility import classify_readers
from .fingerprint import FINGERS, MESSAGES, connect
from .hardware import usb_devices
from .model import State
from .services import packages
from .setup_plan import HELPER, packaged_helper
from .transfers import OperationError


def finger_label(finger):
    return finger.replace("-finger", "").replace("-", " ").capitalize()


class FingerprintDialog(Panel):
    def __init__(self, changed, setup):
        super().__init__()
        self.changed, self.setup = changed, setup
        self.readers = ()
        self.feedback = ""

    def refresh(self, activate=False):
        self.screen("Fingerprint")
        self.text("Checking the reader and PAM configuration…")
        Thread(target=self.scan, args=(activate, self.view), daemon=True).start()

    def scan(self, activate, view):
        hardware, inventory, error = (), (), ""
        try:
            hardware = classify_readers(usb_devices(Path("/sys/bus/usb/devices")), broadcom.PLUGIN.is_file())
        except OSError:
            pass
        try:
            with connect(activate=activate) as client:
                inventory = client.readers()
            if activate:
                reader_status.save(inventory)
            bus = "fprintd replied on the system bus."
        except (ValueError, OperationError) as exc:
            bus = ("Reader check did not complete." if activate else
                   "Idle / On demand" if reader_status.activatable() else "fprintd did not reply.")
            error = str(exc) if activate else ""
        drivers = packages(("fprintd", "libfprint-2-tod1", broadcom.PACKAGE))
        profile = pam.inspect("common-auth", module_labels={"pam_fprintd.so": "Fingerprint"})
        gdm = pam.inspect("gdm-fingerprint", module_labels={"pam_fprintd.so": "Fingerprint"})
        GLib.idle_add(self.deliver, view, self.dashboard, hardware, inventory, bus, drivers, profile, error, gdm)

    def dashboard(self, hardware, inventory, bus, drivers, profile, error, gdm=None):
        self.screen("Fingerprint")
        self.on_dashboard = True
        self.readers = inventory
        if self.feedback or error:
            self.section("Last result")
            for message in (self.feedback, error):
                if message:
                    self.entry(message)
        self.feedback = ""
        self.section("Reader", "Checking wakes fprintd and asks it for readers. It does not scan a finger.")
        for row in hardware:
            self.entry(row.name, f"USB {row.usb_id} · {row.detail}", "unknown" if not inventory else "ok")
        self.entry("Live status", bus if not inventory else f"{len(inventory)} reader(s) replied",
                   "ok" if inventory else "idle" if bus == "Idle / On demand" else "unknown",
                   "Check reader", lambda: self.refresh(True), style=None if inventory else "suggested-action")
        self.entry("Last verified", reader_status.describe(reader_status.load()))
        if inventory:
            self.section("Your fingers", "Enroll, test or delete.")
            for reader in inventory:
                self.entry(reader.name, f"{len(reader.fingers)} registered", None, "Manage fingers",
                           lambda selected=reader: self.hands(selected), style="suggested-action")
        enabled = profile.state == State.CONFIGURED
        self.section("Sign in with your fingerprint", "The shared profile affects sudo and other services "
                     "that use common-auth. GNOME's login screen has its own stack.")
        self.entry("Shared profile", profile.state.value, "ok" if enabled else "idle",
                   "Disable" if enabled else "Enable",
                   lambda: self.pam_review("disable" if enabled else "enable"),
                   packaged_helper() and profile.state in {State.CONFIGURED, State.DISABLED})
        if gdm:
            self.entry("GNOME login screen stack", gdm.state.value)
        self.entry("Undo the last shared profile change", "", None, "Roll back",
                   lambda: self.pam_review("rollback"), packaged_helper())
        self.section("Setup")
        self.entry("Drivers and packages", "Install fingerprint support or the Broadcom driver.", None,
                   "Open setup", self.open_setup)

    def open_setup(self):
        GLib.idle_add(self.setup)

    def hands(self, reader):
        self.screen(reader.name)
        self.text("Choose a finger. Each left and right hand shows its five enrollment slots.")
        grid = Gtk.Grid(column_spacing=8, row_spacing=8, column_homogeneous=True)
        self.body.append(grid)
        for hand, side in enumerate(("left", "right")):
            grid.attach(Gtk.Label(label=side.capitalize() + " hand", xalign=0), 0, hand * 2, 5, 1)
            fingers = FINGERS[hand * 5:hand * 5 + 5]
            for column, finger in enumerate(fingers[::-1] if side == "left" else fingers):
                name = finger_label(finger).split(" ", 1)[1].capitalize()
                state = "Registered" if finger in reader.fingers else "Not registered"
                btn = Gtk.Button(label=f"{name}\n{state}", tooltip_text=f"{finger_label(finger)} — {state}")
                btn.add_css_class("success" if finger in reader.fingers else "flat")
                btn.connect("clicked", lambda _, choice=finger: self.choose(reader, choice))
                grid.attach(btn, column, hand * 2 + 1, 1, 1)
        if reader.fingers and "DeleteEnrolledFingers2" in reader.methods:
            self.button("Delete all fingerprints on this reader", lambda: self.confirm(
                "Delete all your fingerprints on this reader?",
                "This removes every enrollment for your account on the selected reader.",
                lambda: self.operate(reader, "clear", None), True))
        self.button("Back", self.refresh)

    def choose(self, reader, finger):
        self.screen(finger_label(finger))
        if finger in reader.fingers:
            self.text("Registered")
            self.button("Test fingerprint", lambda: self.operate(reader, "Verify", finger))
            if "DeleteEnrolledFinger" in reader.methods:
                self.button("Delete this fingerprint", lambda: self.confirm(
                    "Delete this fingerprint?", "Only the selected finger is removed. You can enroll it again afterward.",
                    lambda: self.operate(reader, "delete", finger), True))
            else:
                self.text("This reader does not advertise individual deletion.")
        else:
            self.text("Not registered")
            self.button("Enroll fingerprint", lambda: self.operate(reader, "Enroll", finger))
        self.button("Back to hands", lambda: self.hands(reader))

    def confirm(self, title, detail, action, destructive=False, cancelled=lambda: None):
        dialog = Adw.AlertDialog(heading=title, body=detail)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Continue")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        if destructive:
            dialog.set_response_appearance("apply", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect("response", lambda _, response: action() if response == "apply" else cancelled())
        dialog.present(self)

    def operate(self, reader, operation, finger):
        token = pam_request.claim()
        if token is None:
            return
        self.screen("Fingerprint operation")
        self.set_can_close(False)
        self.status = self.text("Waiting for fprintd and any desktop authorization prompt…")
        self.bar = Gtk.ProgressBar(show_text=True, visible=False)
        self.body.append(self.bar)
        cancel = Event()
        if operation in {"Enroll", "Verify"}:
            self.button("Cancel capture", lambda: (cancel.set(), self.status.set_text("Stopping capture…")))

        def worker():
            refreshed = None
            try:
                with connect(activate=True) as client:
                    current = next((item for item in client.readers()
                                    if item.path == reader.path and item.name == reader.name), None)
                    if current is None:
                        raise OperationError("The selected reader disconnected. Check available readers again.")
                    if operation in {"Enroll", "Verify"}:
                        result = client.capture(current, operation, finger, cancel,
                                                lambda *args: GLib.idle_add(self.progress, *args))
                        message = MESSAGES.get(result, result)
                        refreshed = client.reader(current.path)
                        if operation == "Enroll" and finger not in refreshed.fingers:
                            raise OperationError("fprintd completed enrollment but did not list the selected finger.")
                    else:
                        refreshed = client.remove(current, finger if operation == "delete" else None)
                        message = "Fingerprint enrollment removed." if finger else "Fingerprints removed from this reader."
            except (OperationError, ValueError, OSError) as exc:
                message = str(exc)
            GLib.idle_add(self.finished, message, refreshed, reader, operation, finger, token)
        Thread(target=worker, daemon=True).start()

    def progress(self, text, count, stages):
        self.status.set_text(text)
        if stages:
            self.bar.set_visible(True)
            self.bar.set_fraction(min(count / stages, 1))
            self.bar.set_text(f"{count} / {stages} accepted stages")
        elif count:
            self.bar.set_visible(True)
            self.bar.pulse()
            self.bar.set_text(f"{count} accepted stages")

    def finished(self, message, reader, old, operation, finger, token=None):
        pam_request.release(token)
        self.set_can_close(True)
        if reader and operation in {"Enroll", "delete", "clear"}:
            # fprintd just reported the registered fingers. Record them before the overview refreshes.
            reader_status.update(reader)
        self.changed()
        self.screen("Fingerprint result")
        self.text(message)
        self.overlay.add_toast(Adw.Toast(title=message[:105]))
        if reader:
            self.button("Back to hands", lambda: self.hands(reader))
        if operation in {"Enroll", "Verify"} and (not reader or operation == "Verify"):
            self.button("Retry capture", lambda: self.operate(reader or old, operation, finger))
        self.button("Refresh reader", lambda: self.refresh(True))
        self.button("Done", self.refresh)

    def pam_review(self, operation):
        token = pam_request.reserve()
        if token is None:
            self.overlay.add_toast(Adw.Toast(title="An authentication change is already in progress."))
            return
        self.confirm("Change shared fingerprint authentication?",
                     "The Ubuntu fingerprint PAM profile affects services that use common-auth. Password and "
                     "FaceLock rules are preserved. The last verified change can be rolled back."
                     + keyring.warning("common-auth", operation),
                     lambda: self.pam_operation(operation, token),
                     cancelled=lambda: pam_request.cancel(token))

    def pam_operation(self, operation, token):
        if not pam_request.start(token):
            return
        self.screen("Shared fingerprint authentication")
        self.set_can_close(False)
        status = self.text("Waiting for administrator authorization…")

        def worker():
            message = run_fingerprint_pam(operation, lambda: GLib.idle_add(
                status.set_text, "Authorized. Checking and applying the shared fingerprint profile…"))
            GLib.idle_add(self.pam_finished, token, message)

        Thread(target=worker, daemon=True).start()

    def pam_finished(self, token, message):
        self.set_can_close(True)
        self.changed()
        self.feedback = message
        self.refresh()
        pam_request.release(token)
