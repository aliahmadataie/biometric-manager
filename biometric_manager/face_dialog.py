"""Native FaceLock management panel. FaceLock owns capture and all biometric data."""

from datetime import datetime
import json
from pathlib import Path
import subprocess
from threading import Event, Thread

from gi.repository import Adw, GLib, Gtk

from . import pam
from . import keyring, pam_layout
from .authorization import pam_request
from .panel import Panel
from . import face_profiles
from .face_management import (SERVICES, checked_config, local_count, pam_inventory,
                              replacement_match, system_state)
from .services import face_ir_report, facelock_owner_matches
from .setup_plan import HELPER, packaged_helper
from .transfers import PREFIX

LABELS = {"gdm-password": "GNOME login and lock screen", "sudo": "Terminal (sudo)",
          "polkit-1": "Polkit prompts (experimental)"}



class FaceDialog(Panel):
    def __init__(self, changed, setup):
        super().__init__()
        self.changed = changed
        self.setup = setup
        self.profiles = None
        self.replacement = None
        self.result = None

    def refresh(self):
        self.screen("Face recognition")
        self.text("Checking the daemon, camera and authentication settings…")
        Thread(target=self.read_dashboard, args=(self.view,), daemon=True).start()

    def read_dashboard(self, view):
        state, rows, active, ir, problem = {}, {}, set(), set(), ""
        ready = False
        installed = Path("/usr/bin/facelock").is_file()
        if installed:
            try:
                state = system_state()
                ready = state.get("ActiveState") == "active" and facelock_owner_matches(state.get("MainPID"))
                rows, active = pam_inventory()
                ir = face_ir_report()
                checked_config()
            except Exception as exc:
                problem = str(exc)
        inherited = {name for name in SERVICES if pam.inspect(
            name, module_labels={"pam_facelock.so": "FaceLock"}).state.value == "Configured"}
        GLib.idle_add(self.deliver, view, self.dashboard, installed, state, ready, rows, active, inherited, ir,
                      local_count(), problem)

    def dashboard(self, installed, state, ready, rows, active, inherited, ir, count, problem):
        self.screen("Face recognition")
        self.on_dashboard = True
        if not installed:
            self.section("Not set up")
            self.entry("FaceLock is not installed", "Setup checks your camera and TPM first.", "warning",
                       "Set up", self.open_setup, style="suggested-action")
            return
        helper = packaged_helper()
        usable = ready and helper and not problem
        self.section("Status")
        self.entry("Daemon", "Running" if ready else state.get("ActiveState", "unknown").capitalize(),
                   "ok" if ready else "warning")
        self.entry("Infrared camera", ", ".join(sorted(ir)) if ir else "Not confirmed by the daemon",
                   "ok" if ir else "unknown")
        self.entry("TPM and anti-spoofing protection", problem or "Configured",
                   "warning" if problem else "ok")
        if count is None:
            self.entry("Enrolled faces", "Unknown. It is not zero until FaceLock reports so. Load reads your "
                       "profiles after authorization.", "unknown", "Load", lambda: self.run("face-list"),
                       ready and helper)
        else:
            self.entry("Enrolled faces", str(count), "ok" if count else "warning")
        if not ready:
            self.entry("Start the daemon to manage faces", "", "warning", "Start",
                       lambda: self.daemon_review("start"), helper)
        self.section("Your face")
        self.entry("Enroll a face", "Adds a new profile.", None, "Enroll", self.enrollment, usable,
                   style="suggested-action")
        self.entry("Test recognition", "One camera capture.", None, "Test", self.test_review, usable)
        self.entry("Profiles", "Listing needs authorization.", None, "Load", lambda: self.run("face-list"),
                   ready and helper)
        if self.profiles is not None:
            if not self.profiles:
                self.entry("No face profiles are registered.")
            for profile in self.profiles:
                try:
                    date = datetime.fromtimestamp(profile["created"]).strftime("%Y-%m-%d")
                except (ValueError, OSError, OverflowError):
                    date = "Date unknown"
                row = self.expander(f"Profile #{profile['id']}")
                self.entry(profile["label"], f"{date} · {profile['model']}", parent=row)
                self.entry("Replace this profile", "", None, "Replace",
                           lambda p=profile: self.enrollment(p["id"]), usable, parent=row)
                self.entry("Delete this profile", "", None, "Delete", lambda p=profile: self.delete(p["id"]),
                           ready and helper, parent=row, style="destructive-action")
            if self.profiles:
                self.entry("Delete all profiles", "", None, "Delete all…", self.clear_review, ready and helper,
                           style="destructive-action")
        current = active | inherited
        self.section("Sign in with your face", "Password sign-in always remains.")
        self.entry("GNOME and sudo", "Enabled" if current else "Disabled" if rows else "Unknown",
                   "ok" if current else "idle", "Disable all" if current else "Enable",
                   lambda: self.pam_review("global", "disable" if current else "enable"),
                   helper and bool(rows) and (bool(current) or ready and not problem))
        for service in ("gdm-password", "sudo"):
            if service in current and pam_layout.analyze(service).state == "unsafe":
                self.entry(f"Unsafe rule: {LABELS[service]}", "A face match skips mandatory checks.", "failure",
                           "Repair", lambda s=service: self.pam_review(s, "migrate"), helper,
                           style="suggested-action")
        services = self.expander("Individual services")
        for service in SERVICES:
            enabled = service in current
            status = "Enabled" if enabled else "Disabled" if service in rows else "Unknown"
            if service in inherited and service not in active:
                self.entry(LABELS[service], "Inherited rule. Ask an administrator to review it.",
                           parent=services)
            elif enabled or (service != "polkit-1" and rows.get(service, {}).get("action") in
                             {"missing", "vendor-only"}):
                self.entry(LABELS[service], status, None, "Disable" if enabled else "Enable",
                           lambda s=service, e=enabled: self.pam_review(s, "disable" if e else "enable"),
                           helper and (enabled or ready and not problem), parent=services)
                if enabled:
                    self.entry(f"Undo the {LABELS[service]} rule", "", None, "Roll back",
                               lambda s=service: self.pam_review(s, "rollback"), helper, parent=services)
            else:
                self.entry(LABELS[service], status + (" · Activation is not supported"
                           if service == "polkit-1" else ""), parent=services)
        self.section("Service")
        controls = self.expander("Daemon controls")
        for action in ("start", "stop", "restart", "enable", "disable", "logs"):
            title = {"enable": "Enable automatic startup", "disable": "Disable automatic startup",
                     "logs": "View service logs"}.get(action, action.capitalize() + " daemon")
            self.entry(title, "", None, "Run", lambda a=action: self.daemon_review(a), helper, parent=controls)
        self.entry("Diagnose daemon or TPM access", "", None, "Open", self.open_setup)

    def open_setup(self):
        GLib.idle_add(self.setup)

    def confirm(self, title, detail, action, destructive=False, cancelled=lambda: None):
        dialog = Adw.AlertDialog(heading=title, body=detail)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Continue")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        if destructive:
            dialog.set_response_appearance("apply", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect("response", lambda _, answer: action() if answer == "apply" else cancelled())
        dialog.present(self)

    def enrollment(self, old=None):
        self.screen("Enroll a face")
        self.text("Use even lighting. Center your face in front of the IR camera, look directly at it, and hold still.")
        if old is not None:
            self.text(f"Profile #{old} remains registered until the new profile is verified and you approve removal.")
        entry = Gtk.Entry(placeholder_text="Profile label", max_length=64)
        label = self.text("Profile label")
        label.set_text_with_mnemonic("_Profile label")
        label.set_mnemonic_widget(entry)
        self.body.append(entry)
        self.button("Authorize enrollment", lambda: self.start_enrollment(entry, old))
        self.button("Back", self.refresh)

    def start_enrollment(self, entry, old):
        label = entry.get_text().strip()
        if not label:
            self.overlay.add_toast(Adw.Toast(title="Enter a profile label."))
            return
        self.replacement = (old, None) if old is not None else None
        self.run("face-enroll", label)

    def test_review(self):
        self.confirm("Test recognition?", "FaceLock will start one camera capture. Look directly at the IR camera.",
                     lambda: self.run("face-test"))

    def delete(self, number):
        self.confirm(f"Delete profile #{number}?", "This permanently removes the selected face profile.",
                     lambda: self.run("face-delete", str(number)), True)

    def clear_review(self):
        self.screen("Delete all my face profiles")
        self.text("This permanently removes every registered face for your account. Type DELETE ALL to continue.")
        entry = Gtk.Entry(placeholder_text="DELETE ALL")
        self.body.append(entry)
        btn = self.button("Confirm deletion", lambda: self.confirm(
            "Delete every profile?", "All of your FaceLock profiles will be permanently removed.",
            lambda: self.run("face-clear"), True), False)
        entry.connect("changed", lambda *_: btn.set_sensitive(entry.get_text() == "DELETE ALL"))
        self.button("Back", self.refresh)

    def pam_review(self, service, action):
        token = pam_request.reserve()
        if token is None:
            self.overlay.add_toast(Adw.Toast(title="An authentication change is already in progress."))
            return
        target = LABELS.get(service, "the supported PAM services")
        self.confirm("Change FaceLock authentication?", f"{action.capitalize()} the FaceLock rule for {target}. "
                     "Existing password and fingerprint rules are preserved." + keyring.warning(service, action),
                     lambda: self.run("face-pam", service, action, token=token),
                     cancelled=lambda: pam_request.cancel(token))

    def daemon_review(self, action):
        if action == "logs":
            self.run("face-daemon", action)
        else:
            self.confirm("Change the FaceLock daemon?", f"Requested action: {action}. "
                         "Service state and automatic startup are separate from PAM authentication.",
                         lambda: self.run("face-daemon", action))

    def run(self, operation, *args, token=None):
        if operation == "face-pam":
            if not pam_request.start(token):
                return
        elif (token := pam_request.claim()) is None:
            return
        self.screen("FaceLock operation")
        self.set_can_close(False)
        self.status = self.text("Waiting for administrator authorization…")
        self.body.append(Adw.Spinner())
        cancel = Event()
        started = self.button("Cancel capture", lambda: (cancel.set(), self.status.set_text("Cancelling capture…")))
        started.set_visible(False)

        def worker():
            code, result, detail = 1, None, ""
            try:
                with subprocess.Popen(("/usr/bin/pkexec", "--disable-internal-agent", HELPER, operation, *args),
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, errors="replace") as child:
                    def watch():
                        cancel.wait()
                        try:
                            child.stdin.write("cancel\n")
                            child.stdin.flush()
                        except (OSError, ValueError):
                            pass
                    Thread(target=watch, daemon=True).start()
                    try:
                        for line in child.stdout:
                            if line.startswith(PREFIX):
                                data = json.loads(line[len(PREFIX):])
                                if data["kind"] == "face-result":
                                    result = data
                                elif data["kind"] == "face-capture":
                                    GLib.idle_add(self.show_capture, data["detail"], started)
                                elif data["kind"] == "stage":
                                    GLib.idle_add(self.status.set_text, data["detail"])
                            elif line.strip():
                                detail = line.strip()[:4000]
                        code = child.wait()
                    finally:
                        cancel.set()
            except (OSError, ValueError) as exc:
                detail = str(exc)
            GLib.idle_add(self.finished, operation, code, result, detail, token)
        Thread(target=worker, daemon=True).start()

    def show_capture(self, detail, cancel):
        self.status.set_text(detail)
        cancel.set_visible(True)

    def finished(self, operation, code, result, detail, token=None):
        pam_request.release(token)
        self.set_can_close(True)
        if result and isinstance(result.get("profiles"), list):
            # The daemon just verified this list. Remember it before any page refreshes.
            face_profiles.save(len(result["profiles"]))
        self.changed()
        if code or result is None:
            self.profiles = result.get("profiles") if result else None
            self.screen({2: "Capture cancelled", 126: "Authorization cancelled",
                         127: "Authorization denied"}.get(code, "Operation could not complete"))
            self.text("Nothing was changed." if code == 126 else
                      detail or "FaceLock did not return a result. Refresh the dashboard and try again.")
            if operation == "face-test":
                self.button("Retry recognition", self.test_review)
            if operation in {"face-enroll", "face-clear", "face-delete"} and self.profiles is not None:
                self.text(f"Registered profiles · {len(self.profiles)}")
        else:
            self.screen("FaceLock operation complete")
            self.overlay.add_toast(Adw.Toast(title="FaceLock operation verified"))
            if "profiles" in result:
                self.profiles = result["profiles"]
                self.text(f"Registered profiles · {len(self.profiles)}")
            if "enrolled" in result:
                self.text(f"Profile #{result['enrolled']} enrolled · {result['samples']} samples")
                if self.replacement:
                    self.replacement = (self.replacement[0], result["enrolled"])
                    self.button("Verify new profile", self.test_review)
            if "recognition" in result:
                check = result["recognition"]
                self.text("Match" if check["matched"] else "No match")
                if check["id"] is not None:
                    self.text(f"Profile #{check['id']}")
                if check["score"] is not None:
                    self.text(f"Similarity · {check['score']:.4f}")
                self.text(f"Request duration · {check['duration']:.2f} s")
                if check["detail"] and not check["matched"]:
                    self.text(check["detail"])
                if self.replacement and self.replacement[1] is not None:
                    old, new = self.replacement
                    if replacement_match(check, new):
                        self.button(f"Delete previous profile #{old}", lambda: self.delete(old))
                    else:
                        self.text(f"The test did not match profile #{new}. Profile #{old} was retained.")
                self.button("Retry recognition", self.test_review)
            if "logs" in result:
                self.text(result["logs"] or "No recent daemon logs.")
        self.button("Back to dashboard", self.refresh)
        self.button("Done", self.refresh)
