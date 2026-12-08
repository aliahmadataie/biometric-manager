"""Advanced settings, health, troubleshooting, maintenance and log views."""

import json
import subprocess
from threading import Thread
import tomllib

from gi.repository import Adw, Gio, GLib, Gtk

from . import __version__, face_settings, health, logs, maintenance
from .authorization import pam_request
from .setup_plan import HELPER, packaged_helper
from .transfers import PREFIX, OperationError

ICONS = {health.OK: ("emblem-ok-symbolic", "success"), health.WARN: ("dialog-warning-symbolic", "warning"),
         health.FAIL: ("dialog-error-symbolic", "error"), health.UNKNOWN: ("dialog-question-symbolic", "dim-label")}
TITLES = {"settings": "Advanced FaceLock settings", "health": "System health", "repair": "Troubleshooting",
          "maintenance": "Software maintenance", "logs": "Diagnostic logs"}
ACTION_LABELS = {"setup": "Open setup and recovery", "face": "Open FaceLock management",
                 "fingerprint": "Open fingerprint management", "settings": "Open advanced settings"}


def run_operation(*args):
    """Run one fixed helper operation and describe its outcome."""
    detail = ""
    try:
        with subprocess.Popen(("/usr/bin/pkexec", "--disable-internal-agent", HELPER, *args),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace") as child:
            for line in child.stdout:
                if not line.startswith(PREFIX) and line.strip():
                    detail = line.strip()[:2000]
            code = child.wait()
    except OSError as exc:
        code, detail = 1, str(exc)
    return code, outcome(code, detail)


def outcome(code, detail):
    if code == 0:
        return "The change was applied and verified."
    if code == 126:
        return "Administrator authorization was cancelled. Nothing was changed."
    if code == 127:
        return "Administrator authorization was denied or unavailable."
    return detail or "The operation did not complete."


def read_maintenance():
    from . import services
    from .model import State
    from .recovery import model_inventory
    from .face_management import SERVICES
    from .health import pam_state

    versions = {r.title: r.detail for r in services.packages() if r.state == State.INSTALLED}

    def newer(a, b):
        return services.query("/usr/bin/dpkg", "--compare-versions", a, "gt", b).returncode == 0

    rows = []
    for name in services.PACKAGES:
        if name in versions or name in maintenance.REVIEWED:
            installed = versions.get(name, "")
            rows.append((name, installed, *maintenance.update_state(name, installed, *candidate(name), newer)))
    models = model_inventory() if "facelock" in versions else ()
    face = {name for name in SERVICES if pam_state(name, "pam_facelock.so")}
    blockers = {
        "remove-face": maintenance.removal_blockers("remove-face", face, False),
        "remove-fingerprint": maintenance.removal_blockers(
            "remove-fingerprint", set(), pam_state("common-auth", "pam_fprintd.so")),
    }
    for operation in blockers:
        targets = tuple(name for name in maintenance.REMOVAL[operation] if name in versions)
        if targets and not blockers[operation]:
            blockers[operation] = plan_blocker(targets)
    return rows, models, versions, blockers


def plan_blocker(targets):
    """Simulate removal without privileges so a refused plan is shown before any password prompt."""
    from .services import query

    try:
        result = query(*maintenance.removal_command(("/usr/bin/apt-get",), targets, True))
        if result.returncode:
            return "APT could not simulate the removal."
        maintenance.check_removal(result.stdout, targets)
    except (OSError, subprocess.SubprocessError):
        return "APT could not simulate the removal."
    except OperationError as exc:
        return str(exc)
    return ""


def candidate(name):
    """(version, from_ubuntu) from the local signature-checked APT index. Nothing is downloaded."""
    try:
        import apt
        found = apt.Cache()[name].candidate
        if not found:
            return "", False
        origins = [o for o in found.origins if o.archive != "now"]
        return found.version, bool(origins) and all(o.trusted and o.origin == "Ubuntu" for o in origins)
    except (ImportError, KeyError, OSError, SystemError):
        return "", False


class ToolsDialog(Adw.Dialog):
    def __init__(self, view, changed, open_target):
        super().__init__(title=TITLES[view], content_width=760, content_height=700)
        self.view, self.changed, self.open_target = view, changed, open_target
        self.feedback = ""
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self.reload_button = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Reload")
        self.reload_button.connect("clicked", lambda *_: self.load())
        header.pack_start(self.reload_button)
        toolbar.add_top_bar(header)
        self.result = Adw.Banner(use_markup=False, button_label="Dismiss")
        self.result.connect("button-clicked", lambda banner: banner.set_revealed(False))
        toolbar.add_top_bar(self.result)
        self.overlay = Adw.ToastOverlay()
        toolbar.set_content(self.overlay)
        self.set_child(toolbar)
        self.load()

    # Layout helpers
    def page(self):
        page = Adw.PreferencesPage()
        self.overlay.set_child(page)
        return page

    def group(self, page, title="", description=""):
        group = Adw.PreferencesGroup(title=title, description=GLib.markup_escape_text(description))
        page.add(group)
        return group

    def row(self, group, title, subtitle="", level=None):
        row = Adw.ActionRow(use_markup=False, subtitle_selectable=True)
        row.set_title(title)
        row.set_subtitle(subtitle)
        if level:
            name, style = ICONS[level]
            icon = Gtk.Image(icon_name=name, tooltip_text=health.LEVEL_LABELS[level])
            icon.add_css_class(style)
            row.add_prefix(icon)
            label = Gtk.Label(label=health.LEVEL_LABELS[level])
            label.add_css_class(style)
            row.add_suffix(label)
        group.add(row)
        return row

    def action(self, group, label, callback, enabled=True, style=None):
        button = Gtk.Button(label=label, sensitive=enabled, halign=Gtk.Align.START, margin_top=8)
        if style:
            button.add_css_class(style)
        button.connect("clicked", lambda *_: callback())
        group.add(button)
        return button

    def busy(self, text):
        status = Adw.StatusPage(title=text)
        status.set_child(Adw.Spinner(width_request=32, height_request=32))
        self.overlay.set_child(status)

    def load(self):
        self.busy("Checking this computer…")
        self.reload_button.set_sensitive(False)
        view = self.view

        def worker():
            try:
                if view == "settings":
                    data = self.read_settings()
                elif view == "maintenance":
                    data = read_maintenance()
                elif view == "logs":
                    data = logs.collect_logs()
                else:
                    data = health.collect_facts()
            except Exception as exc:  # A failed check is reported, never repaired.
                GLib.idle_add(self.failed, str(exc))
                return
            GLib.idle_add(self.show_data, view, data)

        Thread(target=worker, daemon=True).start()

    def failed(self, message):
        self.reload_button.set_sensitive(True)
        self.overlay.set_child(Adw.StatusPage(icon_name="dialog-error-symbolic", title="Could not load",
                                              description=GLib.markup_escape_text(message[:500])))

    def show_data(self, view, data):
        self.reload_button.set_sensitive(True)
        getattr(self, "show_" + view)(data)
        if self.feedback:
            self.result.set_title(self.feedback[:300])
            self.result.set_revealed(True)
            self.feedback = ""

    # Settings
    def read_settings(self):
        from .compatibility import video_inventory

        with open("/etc/facelock/config.toml", "rb") as file:
            config = tomllib.load(file)
        cameras = tuple(c.path for c in video_inventory() if c.supports_ir_setup)
        return config, cameras, face_settings.available_providers()

    def show_settings(self, data):
        config, cameras, providers = data
        values = face_settings.current_values(config)
        page = self.page()
        secure = face_settings.secure(config)
        protection = self.group(page, "Protections")
        self.row(protection, "TPM encryption, infrared requirement and anti-spoofing",
                 "Always enforced. This app cannot turn them off." if secure else
                 "The current configuration does not meet these requirements. Saving is unavailable.",
                 health.OK if secure else health.FAIL)
        group = self.group(page, "Settings", "Saving asks for authorization, restarts a running daemon and "
                           "restores the previous file if the daemon does not come back.")
        self.controls = {}
        for item in face_settings.SETTINGS:
            value = values[item.key]
            subtitle = f"{item.help} Recommended: {item.default}."
            if item.kind in {"float", "int"}:
                digits = 2 if item.kind == "float" else 0
                step = 0.01 if digits else 1
                row = Adw.SpinRow.new_with_range(item.low, item.high, step)
                row.set_digits(digits)
                valid = type(value) in {int, float} and item.low <= value <= item.high
                row.set_value(value if valid else item.default)
                if not valid:
                    subtitle += f" Current file value {value} is outside the supported range."
                initial = round(row.get_value(), digits)
                read = (lambda r=row, d=digits: round(r.get_value(), d) if d else int(r.get_value()))
            else:
                choices = (("auto", *cameras) if item.kind == "camera" else
                           providers if item.kind == "provider" else item.choices)
                if value not in choices:
                    choices = (*choices, str(value))
                row = Adw.ComboRow(model=Gtk.StringList.new(list(choices)))
                row.set_selected(choices.index(value))
                initial = value
                read = lambda r=row, c=choices: c[r.get_selected()]
            row.set_title(item.title)
            row.set_subtitle(GLib.markup_escape_text(subtitle))
            group.add(row)
            self.controls[item.key] = (read, initial)
        buttons = self.group(page)
        usable = secure and packaged_helper()
        self.action(buttons, "Save changes", self.review_settings, usable, "suggested-action")
        self.action(buttons, "Reset all to defaults", self.review_reset, usable)

    def changed_values(self):
        changes = {}
        for key, (read, initial) in self.controls.items():
            value = read()
            if value != initial:
                changes[key] = None if key == "device.path" and value == "auto" else value
        return changes

    def review_settings(self):
        changes = self.changed_values()
        if not changes:
            self.overlay.add_toast(Adw.Toast(title="No settings were changed."))
            return
        summary = "\n".join(f"{face_settings.BY_KEY[k].title}: {'automatic' if v is None else v}"
                            for k, v in changes.items())
        if "device.path" in changes:
            summary += "\n\nFace profiles are bound to the camera used at enrollment."
        self.authorized("Save FaceLock settings?", summary, "face-settings", json.dumps(changes))

    def review_reset(self):
        # Keep the selected camera: removing it could unbind enrolled profiles.
        changes = {item.key: None for item in face_settings.SETTINGS if item.key != "device.path"}
        self.authorized("Reset FaceLock settings to defaults?",
                        "Security settings, models and the selected camera are kept.",
                        "face-settings", json.dumps(changes))

    def authorized(self, title, detail, *args, destructive=False):
        """One confirmation, one authorization, using the shared request gate."""
        token = pam_request.reserve()
        if token is None:
            self.overlay.add_toast(Adw.Toast(title="Another change is already in progress."))
            return
        dialog = Adw.AlertDialog(heading=title, body=detail)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("apply", "Continue")
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.set_response_appearance("apply", Adw.ResponseAppearance.DESTRUCTIVE if destructive
                                       else Adw.ResponseAppearance.SUGGESTED)
        dialog.connect("response", lambda _, answer: self.start(token, args) if answer == "apply"
                       else pam_request.cancel(token))
        dialog.present(self)

    def start(self, token, args):
        if not pam_request.start(token):
            return
        self.set_can_close(False)
        self.reload_button.set_sensitive(False)
        self.result.set_revealed(False)
        self.busy("Waiting for authorization and verification…")

        def worker():
            _, message = run_operation(*args)
            GLib.idle_add(self.done, token, message)

        Thread(target=worker, daemon=True).start()

    def done(self, token, message):
        pam_request.release(token)
        self.set_can_close(True)
        self.feedback = message
        self.changed()
        self.load()

    # Health and repair
    def show_health(self, facts):
        page = self.page()
        items = health.health(facts)
        group = self.group(page, "Health", "Unknown means there is not enough evidence, not that something failed.")
        for item in items:
            self.row(group, item.title, item.detail, item.level)
        buttons = self.group(page)
        self.action(buttons, "Open troubleshooting", lambda: self.switch("repair"))

    def show_repair(self, facts):
        problems = health.troubleshoot(facts)
        if not problems:
            status = Adw.StatusPage(icon_name="emblem-ok-symbolic", title="No recognized problems",
                                    description="Checks cover only what can be read without changing the system.")
            self.overlay.set_child(status)
            return
        page = self.page()
        for problem in problems:
            group = self.group(page, problem.title)
            self.row(group, "Cause", problem.cause)
            self.row(group, "Evidence", logs.sanitize(problem.evidence))
            self.row(group, "Recommended action", problem.advice)
            if problem.action:
                self.action(group, ACTION_LABELS[problem.action], lambda a=problem.action: self.switch(a))

    def switch(self, target):
        self.close()
        GLib.idle_add(lambda: self.open_target(target) and False)

    # Maintenance
    def show_maintenance(self, data):
        rows, models, versions, blockers = data
        page = self.page()
        group = self.group(page, "Engines and drivers", "FaceLock and the Broadcom driver are installed only at "
                           "reviewed versions. A newer release needs a Biometric Manager update.")
        for name, version, availability, eligibility in rows:
            self.row(group, name, f"{version or 'Not installed'}\nUpdate availability: {availability}\n"
                     f"Update eligibility: {eligibility}")
        if models:
            group = self.group(page, "Model integrity", "Sizes and SHA-256 digests of installed models.")
            for name, status, _, _ in models:
                self.row(group, name, status, health.OK if status == "Verified" else
                         health.UNKNOWN if status == "Unknown" else health.FAIL)
        group = self.group(page, "Repair")
        self.action(group, "Open setup and recovery", lambda: self.switch("setup"))
        group = self.group(page, "Remove an engine", "Profiles, enrollments, configuration and shared "
                           "libraries are kept.")
        for operation, label, package in (("remove-face", "Remove FaceLock…", "facelock"),
                                          ("remove-fingerprint", "Remove fingerprint support…", "fprintd")):
            if package not in versions:
                continue
            blocked = blockers[operation]
            if blocked:
                self.row(group, label.rstrip("…"), blocked, health.WARN)
            self.action(group, label, lambda o=operation, t=label: self.authorized(
                t.rstrip("…") + "?", maintenance.removal_review(o), o, destructive=True),
                not blocked and packaged_helper(), "destructive-action")

    # Logs
    def show_logs(self, data):
        self.log_data = data
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=12, margin_bottom=12,
                      margin_start=12, margin_end=12)
        bar = Gtk.Box(spacing=8)
        self.keys = tuple(data)
        names = [logs.SOURCES.get(key, ("APT errors",))[0] for key in self.keys]
        self.source = Gtk.DropDown.new_from_strings(names)
        self.search = Gtk.SearchEntry(placeholder_text="Search messages", hexpand=True)
        bar.append(self.source)
        bar.append(self.search)
        box.append(bar)
        self.text = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        scroll.set_child(self.text)
        box.append(scroll)
        buttons = Gtk.Box(spacing=8)
        for label, callback in (("Copy shown messages", self.copy_logs), ("Export sanitized report…", self.export)):
            button = Gtk.Button(label=label)
            button.connect("clicked", lambda _, action=callback: action())
            buttons.append(button)
        box.append(buttons)
        self.overlay.set_child(box)
        self.source.connect("notify::selected", lambda *_: self.filter_logs())
        self.search.connect("search-changed", lambda *_: self.filter_logs())
        self.filter_logs()

    def shown_logs(self):
        rows = self.log_data[self.keys[self.source.get_selected()]]
        return "\n".join(logs.filter_lines(rows, self.search.get_text()))

    def filter_logs(self):
        self.text.get_buffer().set_text(self.shown_logs() or
                                        "No readable messages. Your account may not have journal access.")

    def copy_logs(self):
        self.get_clipboard().set(logs.sanitize(self.shown_logs()))
        self.overlay.add_toast(Adw.Toast(title="Sanitized messages copied."))

    def export(self):
        chooser = Gtk.FileDialog(initial_name="biometric-manager-report.txt")
        chooser.save(self.get_root(), None, self.export_chosen)

    def export_chosen(self, chooser, result):
        try:
            target = chooser.save_finish(result)
        except GLib.Error:
            return

        def worker():
            try:
                facts = health.collect_facts()
                text = logs.report(__version__, health.health(facts), health.troubleshoot(facts), facts.logs)
                target.replace_contents(text.encode(), None, False, Gio.FileCreateFlags.PRIVATE, None)
                message = "Report saved. Review it before sharing."
            except Exception as exc:
                message = f"Could not save the report: {exc}"
            GLib.idle_add(lambda: self.overlay.add_toast(
                Adw.Toast(title=message[:120], use_markup=False)) and False)

        Thread(target=worker, daemon=True).start()
