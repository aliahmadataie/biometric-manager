"""Libadwaita interface. Device discovery runs outside the GTK thread."""

import logging
from threading import Thread

from gi.repository import Adw, Gio, GLib, GObject, Gtk

from . import __version__, dashboard, health, reader_status
from .auth_panel import AuthPanel
from .diagnostics import collect
from .face_dialog import FaceDialog
from .fingerprint_dialog import FingerprintDialog
from .panel import column, details_group, plain_row, scrolled, status_icon, LEVELS
from .recovery import SetupJournal, inspect_host, reconcile
from .tools_dialog import ToolsDialog
from .wizard import SetupWizard

APP_ID = "io.github.biometric_manager.BiometricManager"
# key: (title, sidebar icon)
PAGES = {
    "overview": ("Overview", "view-grid-symbolic"),
    "face": ("Face Recognition", "avatar-default-symbolic"),
    "fingerprint": ("Fingerprint", "auth-fingerprint-symbolic"),
    "authentication": ("Authentication", "system-lock-screen-symbolic"),
    "settings": ("Settings", "preferences-system-symbolic"),
    "diagnostics": ("Diagnostics", "utilities-system-monitor-symbolic"),
}
PANELS = ("face", "fingerprint", "authentication")


def nav_row(title, subtitle, action):
    row = plain_row(title, subtitle)
    row.set_activatable(True)
    row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
    row.connect("activated", lambda *_: action())
    return row


def group_of(title, *rows, description=""):
    group = Adw.PreferencesGroup(title=title, description=description)
    for row in rows:
        group.add(row)
    return group


class Window(Adw.ApplicationWindow):
    def __init__(self, application):
        super().__init__(application=application, title="Biometric Manager",
                         default_width=1040, default_height=730)
        self.set_size_request(400, 360)
        self.refresh_again = False
        self.stack = Adw.ViewStack()
        self.split = Adw.OverlaySplitView(max_sidebar_width=250, min_sidebar_width=220)
        self.toasts = Adw.ToastOverlay(child=self.split)
        self.set_content(self.toasts)

        sidebar = Adw.ToolbarView()
        sidebar_bar = Adw.HeaderBar(show_end_title_buttons=False)
        sidebar_bar.set_title_widget(Adw.WindowTitle(title="Biometric Manager"))
        sidebar.add_top_bar(sidebar_bar)
        self.navigation = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.navigation.add_css_class("navigation-sidebar")
        for title, icon in PAGES.values():
            line = Gtk.Box(spacing=12, margin_top=9, margin_bottom=9, margin_start=6, margin_end=6)
            line.append(Gtk.Image(icon_name=icon))
            line.append(Gtk.Label(label=title, xalign=0))
            self.navigation.append(Gtk.ListBoxRow(child=line))
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, child=self.navigation)
        sidebar.set_content(scroll)
        self.split.set_sidebar(sidebar)

        content = Adw.ToolbarView()
        header = Adw.HeaderBar()
        self.page_title = Adw.WindowTitle()
        header.set_title_widget(self.page_title)
        menu = Gtk.ToggleButton(icon_name="sidebar-show-symbolic", tooltip_text="Show navigation",
                                visible=False)
        self.split.bind_property("show-sidebar", menu, "active",
                                 GObject.BindingFlags.BIDIRECTIONAL | GObject.BindingFlags.SYNC_CREATE)
        header.pack_start(menu)
        primary = Gio.Menu()
        primary.append("Set Up…", "win.setup")
        primary.append("About Biometric Manager", "win.about")
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=primary,
                                       tooltip_text="Main menu", primary=True))
        header.pack_end(Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh status",
                                   action_name="win.refresh"))
        setup = Gtk.Button(label="Set Up", tooltip_text="Open biometric setup")
        setup.connect("clicked", self.open_setup)
        header.pack_end(setup)
        self.spinner = Adw.Spinner(visible=False, tooltip_text="Checking this computer")
        header.pack_end(self.spinner)
        content.add_top_bar(header)
        self.error = Adw.Banner(title="Status could not be refreshed.")
        content.add_top_bar(self.error)
        self.recovery_banner = Adw.Banner(title="Setup needs attention.", button_label="Open Setup Recovery")
        self.recovery_banner.connect("button-clicked", self.open_setup)
        content.add_top_bar(self.recovery_banner)
        content.set_content(self.stack)
        self.split.set_content(content)

        compact = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 700sp"))
        compact.add_setter(self.split, "collapsed", True)
        compact.add_setter(self.split, "show-sidebar", False)
        compact.add_setter(menu, "visible", True)
        compact.add_setter(setup, "visible", False)
        compact.add_setter(sidebar_bar, "show-start-title-buttons", False)
        compact.add_setter(header, "show-start-title-buttons", True)
        self.add_breakpoint(compact)

        self.panels = {"face": FaceDialog(self.setup_changed, self.open_setup),
                       "fingerprint": FingerprintDialog(self.setup_changed, self.open_setup),
                       "authentication": AuthPanel(self.setup_changed)}
        self.overview = column(24)
        self.diagnostics = column(24)
        self.diagnostic_details = Adw.Bin()
        for key in PAGES:
            if key in self.panels:
                child = self.panels[key]
            elif key == "overview":
                child = scrolled(self.overview, 1100)
            elif key == "settings":
                child = scrolled(self.build_settings(), 800)
            else:
                child = scrolled(self.diagnostics)
            self.stack.add_named(child, key)
        self.diagnostics.append(group_of(
            "Tools", nav_row("System health", "Every check with its evidence", lambda: self.open_target("health")),
            nav_row("Troubleshooting", "Recognized problems with safe next steps", lambda: self.open_target("repair")),
            nav_row("Logs and report", "Search, copy and export sanitized messages", lambda: self.open_target("logs"))))
        self.diagnostics.append(self.diagnostic_details)
        loading = Adw.StatusPage(title="Checking this computer…")
        loading.set_child(Adw.Spinner(height_request=32))
        self.overview.append(loading)

        self.add_actions(application)
        self.connect("close-request", self.on_close)
        self.navigation.connect("row-selected", self.select_page)
        self.navigation.select_row(self.navigation.get_row_at_index(0))
        self.refresh()
        self.check_recovery()

    def build_settings(self):
        box = column(24)
        box.append(group_of(
            "Everyday",
            nav_row("Face recognition settings", "Sensitivity, timeout and notifications",
                    lambda: self.open_target("settings")),
            plain_row("Appearance", "Follows the system light or dark preference.")))
        box.append(group_of(
            "Advanced",
            nav_row("Camera, acceleration and daemon", "Technical FaceLock options, same protected editor",
                    lambda: self.open_target("settings")),
            nav_row("Software maintenance", "Versions, model integrity, repair and removal",
                    lambda: self.open_target("maintenance"))))
        box.append(group_of(
            "About", plain_row("Version", __version__),
            plain_row("Privacy", "Checks run locally. No biometric data is collected or sent.")))
        return box

    def add_actions(self, application):
        def add(name, callback, accels):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", callback)
            self.add_action(action)
            application.set_accels_for_action("win." + name, accels)
            return action

        self.refresh_action = add("refresh", self.refresh, ["<Control>r"])
        add("about", self.show_about, ["F1"])
        add("setup", self.open_setup, [])
        for index, key in enumerate(PAGES):
            add("page-" + key, lambda *_, i=index: self.navigation.select_row(
                self.navigation.get_row_at_index(i)), [f"<Alt>{index + 1}"])
        add("close-window", lambda *_: self.close(), ["<Control>q", "<Control>w"])

    def on_close(self, *_args):
        if any(panel.busy for panel in self.panels.values()):
            self.toasts.add_toast(Adw.Toast(title="Wait for the current operation to finish."))
            return True
        return False

    def check_recovery(self):
        def worker():
            try:
                journal = SetupJournal()
                record = journal.load()
                host = inspect_host()
                pending = reconcile(journal.complete_if_healthy(record, host), host)
            except (OSError, ValueError):
                logging.exception("Setup recovery check failed")
                return
            GLib.idle_add(self.recovery_banner.set_revealed, pending is not None)
        Thread(target=worker, daemon=True).start()

    def setup_changed(self):
        self.refresh()
        self.check_recovery()

    def select_page(self, _navigation, row):
        if row is None:
            return
        key = tuple(PAGES)[row.get_index()]
        self.stack.set_visible_child_name(key)
        self.page_title.set_title(PAGES[key][0])
        panel = self.panels.get(key)
        if panel and (not panel.loaded or panel.on_dashboard and not panel.busy):
            panel.refresh()
        if self.split.get_collapsed():
            self.split.set_show_sidebar(False)

    def go(self, page):
        self.activate_action("win.page-" + page, None)

    def open_setup(self, *_args):
        page = self.stack.get_visible_child_name()
        SetupWizard(self.setup_changed, page if page in {"face", "fingerprint"} else None).present(self)

    def open_target(self, target):
        if target == "setup":
            SetupWizard(self.setup_changed, None).present(self)
        elif target in PANELS:
            self.go(target)
        else:
            ToolsDialog(target, self.setup_changed, self.open_target).present(self)

    def show_about(self, *_args):
        Adw.AboutDialog(application_name="Biometric Manager", application_icon=APP_ID,
                        version=__version__, developer_name="Ali Ahmad Ataie", website="https://ataie.dev",
                        issue_url="mailto:hello@ataie.dev",
                        license_type=Gtk.License.GPL_3_0_ONLY,
                        comments="Local setup and diagnostics for face and fingerprint authentication. "
                                 "No telemetry.").present(self)

    def refresh(self, *_args):
        if not self.refresh_action.get_enabled():
            # A collection started before this change is still running. Its result may predate the
            # change, so it is discarded and collected again.
            self.refresh_again = True
        else:
            self.start_collect()
        visible = self.panels.get(self.stack.get_visible_child_name())
        if visible and visible.on_dashboard and not visible.busy:
            visible.refresh()

    def start_collect(self):
        self.refresh_action.set_enabled(False)
        self.spinner.set_visible(True)
        self.error.set_revealed(False)
        Thread(target=self.collect_in_background, daemon=True).start()

    def collect_in_background(self):
        try:
            snapshot = collect()
            snapshot["facts"] = health.collect_facts(quick=True)
        except Exception:
            logging.exception("Status refresh failed")
            snapshot = None
        GLib.idle_add(self.render_snapshot, snapshot)

    def render_snapshot(self, snapshot):
        if self.refresh_again:
            self.refresh_again = False
            self.start_collect()
            return GLib.SOURCE_REMOVE
        self.spinner.set_visible(False)
        self.refresh_action.set_enabled(True)
        if snapshot is None:
            self.error.set_revealed(True)
            return GLib.SOURCE_REMOVE
        self.render_overview(snapshot.pop("facts"))
        self.panels["face"].set_details(snapshot["face"])
        self.panels["fingerprint"].set_details(snapshot["fingerprint"])
        self.panels["authentication"].set_details(snapshot["authentication"][1:])
        self.diagnostic_details.set_child(details_group(
            (*snapshot["diagnostics"], *snapshot["authentication"])))
        return GLib.SOURCE_REMOVE

    def render_overview(self, facts):
        while child := self.overview.get_first_child():
            self.overview.remove(child)
        level, text = dashboard.summary(health.health(facts))
        banner = nav_row(text, "Open system health for the evidence", lambda: self.open_target("health"))
        banner.add_prefix(status_icon(level))
        self.overview.append(group_of("System health", banner))
        grid = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, homogeneous=True, column_spacing=12,
                           row_spacing=12, min_children_per_line=1, max_children_per_line=2, valign=Gtk.Align.START)
        for card in dashboard.cards(facts, reader_status.load()):
            grid.append(self.card(card))
        self.overview.append(grid)

    def card(self, card):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=18, margin_bottom=18,
                      margin_start=18, margin_end=18)
        title = Gtk.Box(spacing=10)
        title.append(Gtk.Image(icon_name=card.icon, pixel_size=24))
        title.append(Gtk.Label(label=card.title, xalign=0, css_classes=["heading"]))
        box.append(title)
        status = Gtk.Box(spacing=8)
        status.append(status_icon(card.level))
        status.append(Gtk.Label(label=card.status, xalign=0, wrap=True,
                                css_classes=["title-3", LEVELS[card.level][1]]))
        box.append(status)
        box.append(Gtk.Label(label=card.detail, xalign=0, wrap=True, vexpand=True, valign=Gtk.Align.START,
                             max_width_chars=34, css_classes=["dim-label"]))
        label = {"face": "Manage face", "fingerprint": "Manage fingerprints",
                 "tpm": "View details", "password": "View authentication"}[card.key]
        button = Gtk.Button(label=label, halign=Gtk.Align.START)
        button.connect("clicked", lambda *_: self.go(card.page))
        box.append(button)
        frame = Gtk.Box(css_classes=["card"])
        box.set_hexpand(True)
        frame.append(box)
        return frame


class Application(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)

    def do_activate(self):
        window = self.get_active_window() or Window(self)
        window.present()
