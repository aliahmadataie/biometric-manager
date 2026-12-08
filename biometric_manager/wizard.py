"""Native graphical setup, with all host work off the GTK thread."""

import json
import os
import subprocess
import time
from threading import Event, Thread

from gi.repository import Adw, GLib, Gtk, Pango

from .compatibility import detect, target_platform
from .model import State
from .services import bus_findings
from . import model_import
from .recovery import (SetupJournal, SetupRecord, inspect_host, model_inventory, recent_apt_log, reconcile,
                       tpm_configured)
from .transfers import PREFIX
from .reinstall import has_enrollment_data
from .setup_plan import (HELPER, Flow, Stage, broadcom_plan, build_plan, face_present, installed_names,
                         packaged_helper)


STAGES = {
    "authorization": "Authorization",
    "preparation": "Preparation",
    "download": "Downloading",
    "verification": "Verification",
    "installation": "Installation",
    "configuration": "Configuration",
}


def byte_text(value):
    return GLib.format_size_full(int(value), GLib.FormatSizeFlags.IEC_UNITS)


def run_helper(operation, log, cancel):
    with subprocess.Popen(("/usr/bin/pkexec", "--disable-internal-agent", HELPER, operation),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace",
                          start_new_session=True) as child:
        sent = False
        for line in child.stdout:
            log(line.rstrip())
            if cancel.is_set() and not sent:
                try:
                    child.stdin.write("cancel\n")
                    child.stdin.flush()
                except BrokenPipeError:
                    pass
                sent = True
        return child.wait()


class SetupWizard(Adw.Dialog):
    def __init__(self, on_changed, engine=None):
        super().__init__(title="Biometric setup", content_width=650, content_height=680)
        self.on_changed = on_changed
        self.engine = engine
        self.flow = Flow()
        self.retained = False
        self.log_lines = []
        self.plan_text = ""
        self.journal = SetupJournal()
        self.record = self.journal.load()
        self.last_save = 0.0
        self.models_required = False
        self.model_choice = {}
        self.model_notice = ""
        self.model_inventory = ()
        self.model_view = None
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        self.overlay = Adw.ToastOverlay()
        self.scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.overlay.set_child(self.scroll)
        toolbar.set_content(self.overlay)
        self.set_child(toolbar)
        self.scan()

    def scan(self, check_recovery=True):
        self.flow = Flow()
        self.show("Checking setup state", "Checking package transactions, installed engines, and available hardware.")
        self.body.append(Adw.Spinner())
        Thread(target=self.scan_worker, args=(check_recovery,), daemon=True).start()

    def scan_worker(self, check_recovery):
        try:
            if check_recovery:
                host = inspect_host()
                self.record = self.journal.complete_if_healthy(self.record, host)
                recovery = reconcile(self.record, host)
                if recovery:
                    GLib.idle_add(self.show_recovery, recovery, host.models, recent_apt_log())
                    return
                if host.configured and self.engine != "fingerprint":
                    GLib.idle_add(self.show_healthy_face)
                    return
            readers, cameras, tpm2 = detect()
            platform_ok, architecture = target_platform()
            installed = installed_names()
            working = (len(readers) == 1 and readers[0].usb_id == "0a5c:5843" and
                       readers[0].status == "Unknown" and bus_findings()[-1].state == State.DETECTED)
            face = face_present(installed)
        except Exception as exc:
            GLib.idle_add(self.scan_failed, str(exc))
        else:
            GLib.idle_add(self.selection, readers, cameras, tpm2, platform_ok, architecture,
                          installed, face, working)

    def show(self, title, description):
        root = self.scroll.get_root()
        focused = root.get_focus() if root is not None else None
        if focused is not None and focused.is_ancestor(self.scroll):
            root.set_focus(None)
        self.body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14,
                            margin_start=20, margin_end=20, margin_top=16, margin_bottom=20)
        self.scroll.set_child(self.body)
        self.scroll.get_vadjustment().set_value(0)
        heading = Gtk.Label(label=title, xalign=0, wrap=True)
        heading.add_css_class("title-1")
        self.body.append(heading)
        self.paragraph(description)

    def paragraph(self, text):
        label = Gtk.Label(label=text, xalign=0, wrap=True, selectable=True)
        self.body.append(label)
        return label

    def button(self, text, callback, primary=False):
        button = Gtk.Button(label=text, halign=Gtk.Align.START)
        if primary:
            button.add_css_class("suggested-action")
        button.connect("clicked", lambda *_: callback())
        self.body.append(button)
        return button

    def scan_failed(self, error):
        self.show("Hardware detection failed", error)
        self.button("Retry", self.scan)

    def save_record(self):
        try:
            self.journal.save(self.record)
        except OSError:
            self.overlay.add_toast(Adw.Toast(title="Setup state could not be saved."))
        self.last_save = time.monotonic()

    def show_healthy_face(self):
        self.show("FaceLock setup complete",
                  "FaceLock is running, owns its system D-Bus name, and has verified models and TPM encryption configured.")
        self.button("View Installation Logs", lambda: self.recovery_logs([]))
        self.button("Other Setup Options", lambda: self.scan(False))

    def show_recovery(self, recovery, models, apt_log):
        self.show("Setup recovery", recovery.detail)
        for name, status, count, total in models:
            self.paragraph(f"{name} · {status} · {byte_text(count)} / {byte_text(total)}")
        if recovery.recommended:
            self.button("Apply Recommended Fix", self.review_tpm_fix, primary=True)
        elif recovery.operation and not recovery.blocked:
            self.button("Resume Setup", lambda: self.review_recovery(recovery), primary=True)
            if self.record.status == "failed":
                self.button("Retry Failed Step", lambda: self.review_recovery(recovery))
            self.button("Cancel Setup Safely", lambda: self.pause_recovery(recovery))
        self.button("View Installation Logs", lambda: self.recovery_logs(apt_log))
        self.button("Check Again", self.scan)
        if not recovery.blocked:
            self.button("Other Setup Options", lambda: self.scan(False))

    def review_tpm_fix(self):
        self.review("fix-tpm", "Add SupplementaryGroups=tss to the FaceLock service only, reload systemd, "
                    "restart the daemon, and verify its D-Bus response. The new override is removed if verification fails.")

    def review_recovery(self, recovery):
        if recovery.operation == "configure-face":
            self.configure_review()
        elif recovery.operation == "install-broadcom":
            self.scan(False)
        else:
            self.review(recovery.operation, "Retry the package step. The helper will check installed packages "
                        "and reject unfinished or unsafe transactions before making changes.")

    def pause_recovery(self, recovery):
        self.record.operation = recovery.operation
        self.record.status = "paused"
        self.save_record()
        self.show("Setup paused", "No changes are running. Verified components and partial downloads are retained.")
        self.button("Resume Setup", lambda: self.review_recovery(recovery), primary=True)
        self.button("Back to recovery", self.scan)

    def recovery_logs(self, apt_log):
        self.show("Installation logs", "Saved wizard output and relevant APT history.")
        self.log_lines = self.record.logs + apt_log
        if not self.log_lines:
            self.paragraph("No setup output or matching APT history was available.")
        self.add_log(expanded=True)
        self.button("Back to recovery", self.scan)

    def selection(self, readers, cameras, tpm2, platform_ok, architecture, installed, existing, working):
        self.flow.stage = Stage.SELECTION
        self.show("Compatibility and software selection",
                  f"Package architecture: {architecture} · TPM 2.0: {'detected' if tpm2 else 'unavailable'}")
        for reader in readers:
            state = "Exposed by fprintd" if working else reader.status
            self.paragraph(f"{reader.name} · {reader.usb_id} · {state}\n{reader.detail}")
        if not readers:
            self.paragraph("Fingerprint compatibility is unknown. No identifiable USB reader was found.")
        for camera in cameras:
            formats = ", ".join(camera.formats) or "formats unavailable"
            self.paragraph(f"{camera.path} · {camera.kind} · {formats}\n{camera.name}")
        if not cameras:
            self.paragraph("V4L2 capture capability could not be established.")
        if self.engine != "fingerprint" and (not tpm2 or not any(c.supports_ir_setup for c in cameras)):
            self.paragraph("FaceLock initial configuration requires an IR candidate and TPM 2.0.")
        if not packaged_helper():
            self.paragraph("Install the Biometric Manager Debian package to authorize setup operations.")
        for engine, name in (("face", "FaceLock"), ("fingerprint", "Fingerprint")):
            if self.engine and engine != self.engine:
                continue
            self.retained = has_enrollment_data()
            plan = build_plan(engine, installed, platform_ok, architecture, readers, existing, working, self.retained)
            if plan.blocked:
                self.paragraph(name + " · " + plan.blocked)
            else:
                button = self.button("Install " + name, lambda p=plan: self.review(
                    p.operation, "\n\n".join(p.steps)), primary=True)
                button.set_sensitive(packaged_helper())
        if self.engine != "face":
            driver = broadcom_plan(installed, platform_ok, architecture, readers, working)
            if driver and driver.blocked:
                self.paragraph("Broadcom ControlVault 3 · " + driver.blocked)
            elif driver:
                self.button("Install Broadcom driver", lambda: self.review(
                    driver.operation, "\n\n".join(driver.steps)), primary=True).set_sensitive(packaged_helper())
        if existing and self.engine != "fingerprint":
            self.paragraph("Initial configuration is available for an unchanged, fresh wizard installation.")
            button = self.button("Configure FaceLock", self.configure_review)
            button.set_sensitive(packaged_helper())
            if tpm_configured():
                button = self.button("Diagnose FaceLock TPM access", lambda: self.review(
                    "diagnose-tpm", "Read the current daemon invocation and check /dev/tpmrm0 permissions."))
                button.set_sensitive(packaged_helper())
        self.button("Detect hardware again", self.scan)

    def configure_review(self):
        if self.retained:
            self.review("configure-face", "Enable and start the FaceLock daemon with the retained configuration, "
                        "profiles and TPM key.")
            return
        self.check_models(self.after_model_check)

    def after_model_check(self, inventory):
        if all(row[1] == "Verified" for row in inventory):
            self.review_configuration()
        else:
            self.models_screen(inventory)

    def review_configuration(self):
        self.review("configure-face", "Verify the installed face models, select TPM encryption, and enable and start "
                    "the FaceLock daemon. This requires an IR candidate and TPM 2.0.")

    def check_models(self, then):
        self.show("Checking face models", "Verifying any installed model files.")
        self.body.append(Adw.Spinner())

        def work():
            try:
                inventory = model_inventory()
            except Exception as exc:
                GLib.idle_add(self.scan_failed, str(exc))
                return
            GLib.idle_add(then, inventory)

        Thread(target=work, daemon=True).start()

    def models_screen(self, inventory):
        self.model_inventory = inventory
        self.model_view = view = object()
        self.show("Face Recognition Models Required",
                  "FaceLock needs two recognition model files before it can be configured. Add them here; "
                  "they are installed into FaceLock's model directory after administrator authorization.")
        if self.model_notice:
            self.paragraph(self.model_notice)
            self.model_notice = ""
        self.paragraph(model_import.LICENSE_TEXT)
        for label, url in model_import.LINKS:
            self.body.append(Gtk.LinkButton(uri=url, label=label, halign=Gtk.Align.START))
        status = {name: state for name, state, _, _ in inventory}
        names = {filename: name for name, filename, _, _ in model_import.MODELS}
        for filename in model_import.FILES:
            self.model_row(filename, status.get(names[filename], "Unknown"))
        selected = [(f, c[0]) for f in model_import.FILES
                    if status.get(names[f]) != "Verified" and (c := self.model_choice.get(f)) and c[1]]
        installed = all(row[1] == "Verified" for row in inventory)
        self.button("Install selected models", lambda: self.start_import(selected),
                    primary=bool(selected)).set_sensitive(bool(selected) and packaged_helper())
        self.button("Continue Setup", self.review_configuration, primary=installed).set_sensitive(installed)
        self.paragraph("Face setup is optional. You can skip it and use fingerprint authentication.")
        self.button("Skip face setup", self.skip_face)
        self.button("Back to setup", self.scan)

    def model_row(self, filename, state):
        size, digest = model_import.EXPECTED[filename]
        title = Gtk.Label(label=filename, xalign=0, selectable=True)
        title.add_css_class("heading")
        self.body.append(title)
        self.paragraph(model_import.DESCRIPTIONS[filename] + f" ({byte_text(size)})")
        choice = self.model_choice.get(filename)
        if state == "Verified":
            text = "Installed · SHA-256 verified"
        elif choice and choice[1] is None:
            text = f"Checking {os.path.basename(choice[0])}…"
        elif choice and choice[1]:
            text = f"Ready to install · {os.path.basename(choice[0])} · {choice[2]}"
        elif choice:
            text = f"Selected file rejected · {os.path.basename(choice[0])} · {choice[2]}"
        else:
            text = {"Missing": "Missing", "Partial download": "Missing · an incomplete file will be replaced",
                    "Unverified file": "Present but does not match the expected file · choose the correct file to replace it",
                    }.get(state, "Status unknown")
        self.paragraph("Status · " + text)
        sha = Gtk.Label(label="Expected SHA-256 · " + digest, xalign=0, wrap=True, selectable=True,
                        wrap_mode=Pango.WrapMode.CHAR)
        sha.add_css_class("monospace")
        sha.add_css_class("dim-label")
        self.body.append(sha)
        if state != "Verified":
            self.button("Choose a different file…" if choice else "Choose file…",
                        lambda f=filename: self.choose_model(f))

    def choose_model(self, filename):
        chooser = Gtk.FileDialog(title="Choose " + filename)
        chooser.open(self.get_root(), None, lambda c, r: self.model_chosen(filename, c, r))

    def model_chosen(self, filename, chooser, result):
        try:
            path = chooser.open_finish(result).get_path()
        except GLib.Error:
            return
        if not path:
            self.model_choice[filename] = ("(unavailable)", False, "Choose a file stored on this computer.")
            return self.models_screen(self.model_inventory)
        self.model_choice[filename] = (path, None, "")
        self.models_screen(self.model_inventory)
        view = self.model_view

        def work():
            ok, message = model_import.check_candidate(path, filename)
            GLib.idle_add(self.model_checked, view, filename, path, ok, message)

        Thread(target=work, daemon=True).start()

    def model_checked(self, view, filename, path, ok, message):
        if self.model_choice.get(filename, (None,))[0] != path:
            return
        self.model_choice[filename] = (path, ok, message)
        if self.model_view is view:
            self.models_screen(self.model_inventory)

    def start_import(self, selected):
        self.set_can_close(False)
        self.log_lines = []
        self.import_cancel = Event()
        self.show("Installing face models", "Approve the desktop authorization prompt to continue. "
                  "The helper checks each file's size and SHA-256 again before installing it.")
        self.import_status = self.paragraph("Waiting for authorization…")
        self.import_bar = Gtk.ProgressBar(show_text=True)
        self.body.append(self.import_bar)
        self.button("Cancel", lambda: self.import_cancel.set())
        self.add_log()
        Thread(target=self.import_worker, args=(selected, self.import_cancel), daemon=True).start()

    def import_worker(self, selected, cancel):
        def progress(sent, total):
            GLib.idle_add(self.import_progress, sent, total)

        try:
            code = model_import.run_import(selected, lambda line: GLib.idle_add(self.import_output, line),
                                           cancel, progress)
        except OSError as exc:
            GLib.idle_add(self.import_output, str(exc))
            code = 1
        GLib.idle_add(self.import_finished, code, cancel.is_set())

    def import_progress(self, sent, total):
        self.import_bar.set_fraction(sent / total)
        self.import_bar.set_text(f"{byte_text(sent)} of {byte_text(total)}")

    def import_output(self, line):
        detail = model_import.stage_detail(line)
        if detail:
            self.import_status.set_text(detail)
        elif line.startswith(PREFIX):
            return
        else:
            self.log_lines.append(line[:4000])
            buffer = self.log_view.get_buffer()
            buffer.insert(buffer.get_end_iter(), line[:4000] + "\n")

    def import_finished(self, code, cancelled):
        self.set_can_close(True)
        if code == 0:
            self.model_notice = "The selected models were installed and verified."
        elif code in {126, 127}:
            self.model_notice = ("Administrator authorization was not granted. No model was installed." if code == 126
                                 else "Administrator authorization was denied. No model was installed.")
        elif cancelled:
            self.model_notice = "Installation was cancelled. A model is installed only after it fully verifies."
        else:
            last = next((line for line in reversed(self.log_lines) if line.strip()), "")
            self.model_notice = "The models were not installed. " + last
        self.check_models(self.models_screen)

    def skip_face(self):
        self.record = SetupRecord("configure-face", "Face setup skipped", "complete", self.record.logs)
        self.save_record()
        self.show("Face setup skipped", "FaceLock stays installed but unconfigured, and face sign-in is not set up. "
                  "Your password and fingerprint sign-in are unchanged. You can add the models and finish "
                  "face setup later from Setup.")
        self.button("Continue with fingerprint setup", self.fingerprint_only, primary=True)
        self.button("Back to face models", self.configure_review)

    def fingerprint_only(self):
        self.engine = "fingerprint"
        self.scan(False)

    def review(self, operation, details):
        self.flow.review(operation)
        self.plan_text = details
        self.show("Review setup plan", details)
        self.paragraph("The wizard does not enroll biometrics or select an authentication profile. "
                       "Your desktop will ask for administrator authorization.")
        self.button("Authorize and continue", self.start, primary=True).set_sensitive(packaged_helper())
        self.button("Cancel", self.scan)

    def start(self):
        self.flow.start()
        self.daemon_failure = None
        self.models_required = False
        self.daemon_healthy = False
        previous = self.record
        continuing_face = previous.operation == "install-face" and self.flow.operation == "configure-face"
        self.log_lines = previous.logs[-250:] if (previous.operation == self.flow.operation or continuing_face) else []
        if self.log_lines:
            self.log_lines.append("— New setup attempt —")
        self.record = SetupRecord(self.flow.operation, "Authorization", "running", self.log_lines)
        self.save_record()
        self.completed_steps = []
        self.last_step = None
        self.cancel_download = Event()
        self.set_can_close(False)
        self.show("Operation in progress", "Setup status and progress")
        self.step_label = self.paragraph("")
        self.elapsed_label = self.paragraph("Elapsed · 0 s")
        self.started_at = time.monotonic()
        GLib.timeout_add_seconds(1, self.show_elapsed, self.started_at)
        self.progress_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=7, visible=False)
        self.body.append(self.progress_box)
        self.progress_bar = Gtk.ProgressBar(show_text=True)
        self.progress_box.append(self.progress_bar)
        self.transfer_status = Gtk.Label(wrap=True, xalign=0)
        self.progress_box.append(self.transfer_status)
        self.transfer_files = Gtk.Label(wrap=True, xalign=0)
        self.progress_box.append(self.transfer_files)
        self.cancel_button = self.button("Cancel Setup Safely", self.cancel_transfer)
        self.update_step("authorization", "Approve the desktop authorization prompt to continue.")
        self.add_log()
        Thread(target=self.worker, args=(self.flow.operation, self.cancel_download), daemon=True).start()

    def show_elapsed(self, started):
        if self.flow.stage != Stage.PROGRESS or started != self.started_at:
            return GLib.SOURCE_REMOVE
        minutes, seconds = divmod(int(time.monotonic() - started), 60)
        elapsed = f"{minutes} min {seconds} s" if minutes else f"{seconds} s"
        self.elapsed_label.set_text("Elapsed · " + elapsed)
        return GLib.SOURCE_CONTINUE

    def update_step(self, name, detail):
        if name not in STAGES:
            return
        if self.last_step and self.last_step != name and self.last_step not in self.completed_steps:
            self.completed_steps.append(self.last_step)
        if name == "download" and self.last_step != name and name in self.completed_steps:
            self.completed_steps.remove(name)
        self.last_step = name
        if self.record.stage != STAGES[name]:
            self.record.stage = STAGES[name]
            self.save_record()
        completed = [STAGES[step] for step in self.completed_steps if step != name]
        history = "Completed · " + ", ".join(completed) + "\n" if completed else ""
        self.step_label.set_text(f"{history}{STAGES[name]} · {detail}")
        self.cancel_button.set_visible(name == "download")
        if name in {"installation", "configuration"}:
            self.step_label.set_text(self.step_label.get_text() + "\nCancellation is unavailable while this step runs.")
        self.cancel_button.set_sensitive(not self.cancel_download.is_set())

    def cancel_transfer(self):
        self.cancel_download.set()
        self.cancel_button.set_sensitive(False)
        self.transfer_status.set_text("Stopping the download safely…")

    def update_progress(self, data):
        self.progress_box.set_visible(True)
        size, total = data["bytes"], data["total"]
        if total and size <= total:
            percentage = size / total
            self.progress_bar.set_fraction(percentage)
            self.progress_bar.set_text(f"{percentage:.0%} · {byte_text(size)} of {byte_text(total)}")
        else:
            self.progress_bar.pulse()
            self.progress_bar.set_text(byte_text(size) + " · total unavailable")
        current = data.get("current")
        status = {
            "connecting": "Connecting or waiting for the first bytes",
            "receiving": "Receiving data",
            "waiting": "Waiting for more data",
            "stalled": "No new bytes received",
            "verifying": "Checking archive size and SHA-256",
            "verified": "Transfer verified",
        }.get(data["status"], "")
        detail = [current, status]
        if data["status"] == "connecting":
            detail.append(f"{data['idle']} s waiting for data")
        elif data["status"] != "verified":
            detail.append(f"{data['idle']} s since last data")
        speed = data.get("speed")
        if speed:
            detail.append(byte_text(speed) + "/s")
            if total and size < total:
                seconds = max(1, round((total - size) / speed))
                minutes, seconds = divmod(seconds, 60)
                detail.append(f"≈ {minutes} min {seconds} s remaining" if minutes else f"≈ {seconds} s remaining")
        if not self.cancel_download.is_set():
            self.transfer_status.set_text(" · ".join(part for part in detail if part))
        rows = []
        for item in data["files"]:
            amount = byte_text(item["bytes"])
            if item["total"] and item["bytes"] <= item["total"]:
                amount += f" / {byte_text(item['total'])} ({item['bytes'] / item['total']:.1%})"
            state = {"complete": "Verified", "transferred": "Awaiting verification",
                     "current": "Downloading", "pending": "Pending"}.get(item["status"], "")
            rows.append(f"{item['name']} · {amount} · {state}")
        self.transfer_files.set_text("\n".join(rows))

    def add_log(self, expanded=False):
        expander = Gtk.Expander(label="Operation log", expanded=expanded)
        self.log_view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                                     wrap_mode=Gtk.WrapMode.WORD_CHAR)
        scroll = Gtk.ScrolledWindow(min_content_height=160, max_content_height=260,
                                    propagate_natural_height=True)
        scroll.set_child(self.log_view)
        self.log_scroll = scroll
        expander.set_child(scroll)
        self.body.append(expander)
        buffer = self.log_view.get_buffer()
        if self.log_lines:
            buffer.set_text("\n".join(self.log_lines) + "\n")
            if not expanded:
                self.log_view.scroll_to_iter(buffer.get_end_iter(), 0.0, False, 0.0, 0.0)

    def worker(self, operation, cancel):
        try:
            code = run_helper(operation, lambda line: GLib.idle_add(self.handle_output, line), cancel)
        except OSError as exc:
            GLib.idle_add(self.log, str(exc))
            code = 1
        GLib.idle_add(self.finished, code)

    def handle_output(self, line):
        if line.startswith(PREFIX):
            try:
                data = json.loads(line[len(PREFIX):])
                if data["kind"] == "stage":
                    self.update_step(data["name"], data["detail"])
                    return
                if data["kind"] == "daemon-healthy":
                    self.daemon_healthy = True
                    return
                if data["kind"] == "models-required":
                    self.models_required = True
                    return
                if data["kind"] == "daemon-problem":
                    self.daemon_failure = (data["detail"], data["recommended"])
                    self.log(data["detail"])
                    return
                if data["kind"] == "progress":
                    self.update_progress(data)
                    return
            except (KeyError, TypeError, ValueError):
                pass
        self.log(line)

    def log(self, line):
        line = line[:4000]
        self.log_lines.append(line)
        self.record.logs = self.log_lines
        if time.monotonic() - self.last_save >= 2:
            self.save_record()
        buffer = self.log_view.get_buffer()
        adjustment = self.log_scroll.get_vadjustment()
        following = adjustment.get_value() + adjustment.get_page_size() >= adjustment.get_upper() - 24
        if len(self.log_lines) > 300:
            self.log_lines.pop(0)
            buffer.delete(buffer.get_start_iter(), buffer.get_iter_at_line(1).iter)
        buffer.insert(buffer.get_end_iter(), line + "\n")
        if following:
            self.log_view.scroll_to_iter(buffer.get_end_iter(), 0.0, False, 0.0, 0.0)

    def finished(self, code):
        self.flow.finish(code)
        self.record.status = ("paused" if code == 2 else "failed" if code else
                              "awaiting-configuration" if self.flow.stage == Stage.CONFIGURATION else "complete")
        self.record.logs = self.log_lines
        self.save_record()
        self.set_can_close(True)
        self.on_changed()
        if code and self.models_required and not self.daemon_failure:
            self.model_notice = "Setup stopped because the face recognition models are not installed yet."
            self.check_models(self.models_screen)
            return
        if code and self.daemon_failure:
            detail, recommended = self.daemon_failure
            self.show("FaceLock daemon recovery", detail)
            if recommended:
                self.button("Apply Recommended Fix", self.review_tpm_fix, primary=True)
            if self.flow.operation == "configure-face":
                self.button("Retry", lambda: self.review(self.flow.operation, self.plan_text))
            self.button("Check Again", self.scan)
        elif code:
            title = {2: "Download cancelled", 126: "Authorization cancelled", 127: "Authorization denied"}.get(code, "Operation stopped")
            detail = ("Authorization was not granted." if code in {126, 127} else
                      "See the operation log. Retry will recheck package and configuration state. "
                      "Resolve any reported package-manager error before retrying.")
            if code == 2:
                detail = "Retry to download missing files. Verified downloads and models are reused. Face models are not downloaded."
            self.show(title, detail)
            if self.log_lines and code not in {126, 127}:
                self.paragraph(self.log_lines[-1])
            self.button("Retry", lambda: self.review(self.flow.operation, self.plan_text), primary=True)
            if self.flow.operation == "configure-face" and tpm_configured():
                self.button("Diagnose FaceLock TPM access", lambda: self.review(
                    "diagnose-tpm", "Read the current daemon invocation and check /dev/tpmrm0 permissions."))
        elif self.flow.stage == Stage.CONFIGURATION:
            self.show("Initial configuration", "FaceLock installation was verified." +
                      (" Retained profiles and keys were kept." if self.retained else ""))
            self.button("Configure FaceLock", self.configure_review, primary=True)
        elif self.daemon_healthy:
            self.show("FaceLock setup complete", "FaceLock is running with TPM encryption and answered its D-Bus health check.")
        elif self.flow.operation == "diagnose-tpm":
            self.show("TPM permission issue verified",
                      "The current daemon invocation was denied access to /dev/tpmrm0.")
            self.button("Apply Recommended Fix", self.review_tpm_fix, primary=True)
        elif self.flow.operation == "install-broadcom":
            self.show("Broadcom driver installed", self.log_lines[-1] if self.log_lines else
                      "Open fingerprint management and check the reader.")
        else:
            self.show("Verification complete", "The helper verified the requested operation. "
                      "Enrollment and authentication activation are outside this setup.")
        completed = self.completed_steps.copy()
        if not code and self.last_step and self.last_step not in completed:
            completed.append(self.last_step)
        if completed:
            self.paragraph("Completed · " + ", ".join(STAGES[step] for step in completed))
        self.add_log()
        self.button("Back to setup", self.scan)
        self.overlay.add_toast(Adw.Toast(title="Operation stopped" if code else "Operation verified"))
