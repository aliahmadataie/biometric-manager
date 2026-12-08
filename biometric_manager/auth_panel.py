"""Authentication page: effective PAM state with the existing authorized operations."""

from threading import Thread

from gi.repository import Adw, GLib

from . import keyring, pam_layout
from .authorization import pam_request, run_fingerprint_pam
from .face_dialog import LABELS
from .face_management import SERVICES, pam_inventory
from .health import pam_state
from .panel import Panel
from .setup_plan import packaged_helper
from .tools_dialog import run_operation


def state_text(value):
    return {True: ("ok", "Enabled"), False: ("idle", "Disabled"), None: ("unknown", "Unknown")}[value]


class AuthPanel(Panel):
    def __init__(self, changed):
        super().__init__()
        self.changed = changed
        self.feedback = ""

    def refresh(self):
        self.screen("Authentication")
        self.text("Reading the effective PAM configuration…")
        Thread(target=self.read, args=(self.view,), daemon=True).start()

    def read(self, view):
        effective = {name: pam_state(name, "pam_facelock.so") for name in SERVICES}
        try:
            direct = pam_inventory()[1]
        except Exception:
            direct = None
        GLib.idle_add(self.deliver, view, self.dashboard, pam_state("common-auth", "pam_unix.so"),
                      pam_state("common-auth", "pam_fprintd.so"),
                      pam_state("gdm-fingerprint", "pam_fprintd.so"), effective, direct, keyring.locked())

    def dashboard(self, password, shared, gdm, face, direct, locked=None):
        self.screen("Authentication")
        self.on_dashboard = True
        helper = packaged_helper()
        if self.feedback:
            self.section("Last change")
            self.entry(self.feedback)
            self.feedback = ""
        self.section("Password", "Always kept. Biometric changes never remove it.")
        level, status = state_text(password)
        self.entry("Password sign-in", status, "failure" if password is False else level)

        self.section("Login keyring", keyring.LIMITATION)
        self.entry("Current state", keyring.describe(locked) + (f". {keyring.GUIDANCE}" if locked else ""),
                   {True: "warning", False: "ok", None: "unknown"}[locked])

        self.section("Shared fingerprint sign-in", "Ubuntu's common-auth profile. It affects sudo and other "
                     "services that include it. It does not edit GNOME's own fingerprint stack.")
        level, status = state_text(shared)
        self.entry("Shared profile (common-auth)", status, level,
                   "Disable" if shared else "Enable",
                   lambda: self.fingerprint("disable" if shared else "enable"),
                   helper and shared is not None)
        self.entry("Undo the last shared profile change", "Restores the previously verified state.", None,
                   "Roll back", lambda: self.fingerprint("rollback"), helper)

        self.section("GNOME login screen fingerprint", "Managed by GNOME and GDM, shown here read-only. Turn "
                     "fingerprint login on or off in GNOME Settings, under Users.")
        level, status = {True: ("ok", "Fingerprint rule present"), False: ("idle", "No fingerprint rule"),
                         None: ("unknown", "Unknown")}[gdm]
        self.entry("gdm-fingerprint stack", status, level)

        self.section("Face recognition", "Each service is separate. Rules inherited from shared stacks need "
                     "an administrator.")
        for service in SERVICES:
            level, status = state_text(face[service])
            owned = direct is not None and service in direct
            if face[service] and not owned:
                status = "Enabled through an inherited or unverified rule"
            if service == "polkit-1" and not owned:
                self.entry(LABELS[service], status + " · Activation is not supported", level)
                continue
            layout = pam_layout.analyze(service)
            if face[service] and layout.state in {"unsafe", "blocked"}:
                level, status = "failure", f"Unsafe: {layout.reason}"
                if layout.state == "unsafe":
                    self.entry(f"Repair {LABELS[service]}", "Moves the rule below the mandatory checks and "
                               "keeps a backup.", "failure", "Repair",
                               lambda s=service: self.face(s, "migrate"), helper, style="suggested-action")
            elif not face[service] and layout.state == "blocked":
                status = f"Blocked: {layout.reason}"
            self.entry(LABELS[service], status, level, "Disable" if owned else "Enable",
                       lambda s=service, a="disable" if owned else "enable": self.face(s, a),
                       helper and direct is not None and (owned or face[service] is False and layout.state != "blocked"))
            if owned:
                self.entry(f"Undo the {LABELS[service]} change", "", None, "Roll back",
                           lambda s=service: self.face(s, "rollback"), helper)

    def fingerprint(self, action):
        self.review("Change shared fingerprint authentication?",
                    "Affects services that use common-auth. Password and face rules are preserved."
                    + keyring.warning("common-auth", action),
                    lambda: run_fingerprint_pam(action, lambda: None))

    def face(self, service, action):
        self.review("Change FaceLock authentication?",
                    f"{action.capitalize()} the FaceLock rule for {LABELS[service]}. Password and "
                    "fingerprint rules are preserved." + keyring.warning(service, action),
                    lambda: run_operation("face-pam", service, action)[1])

    def review(self, title, detail, operation):
        token = pam_request.reserve()
        if token is None:
            self.overlay.add_toast(Adw.Toast(title="An authentication change is already in progress."))
            return
        dialog = Adw.AlertDialog(heading=title, body=detail)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Continue")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
        dialog.connect("response", lambda _, answer: self.start(token, operation) if answer == "apply"
                       else pam_request.cancel(token))
        dialog.present(self)

    def start(self, token, operation):
        if not pam_request.start(token):
            return
        self.set_can_close(False)
        self.screen("Authentication")
        self.text("Waiting for administrator authorization and verification…")
        self.body.append(Adw.Spinner(height_request=32))

        def worker():
            GLib.idle_add(self.done, token, operation())

        Thread(target=worker, daemon=True).start()

    def done(self, token, message):
        pam_request.release(token)
        self.set_can_close(True)
        self.feedback = message
        self.changed()
        self.refresh()
