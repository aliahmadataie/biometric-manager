"""Embedded management page: one scrolling, width-limited column with native rows."""

from gi.repository import Adw, GLib, Gtk

LEVELS = {"ok": ("emblem-ok-symbolic", "success"), "warning": ("dialog-warning-symbolic", "warning"),
          "failure": ("dialog-error-symbolic", "error"), "unknown": ("dialog-question-symbolic", "dim-label"),
          "idle": ("media-playback-pause-symbolic", "dim-label")}


def status_icon(level):
    name, style = LEVELS[level]
    icon = Gtk.Image(icon_name=name)
    icon.add_css_class(style)
    return icon


def column(spacing=18):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing, margin_top=18, margin_bottom=18,
                   margin_start=12, margin_end=12)


def scrolled(child, width=900):
    scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
    scroll.set_child(Adw.Clamp(maximum_size=width, tightening_threshold=600, child=child))
    return scroll


def plain_row(title, subtitle=""):
    row = Adw.ActionRow(use_markup=False)
    row.set_title(title)
    row.set_subtitle(subtitle)
    return row


def details_group(sections):
    """Collapsed technical details built from diagnostic findings."""
    group = Adw.PreferencesGroup(title="Technical details")
    for title, findings in sections:
        expander = Adw.ExpanderRow(title=GLib.markup_escape_text(title))
        for finding in findings:
            row = plain_row(finding.title, finding.detail)
            row.set_subtitle_selectable(True)
            row.add_suffix(Gtk.Label(label=finding.state.value, css_classes=["dim-label"]))
            expander.add_row(row)
        group.add(expander)
    return group


class Panel(Adw.Bin):
    def __init__(self):
        super().__init__()
        self.busy = False
        self.loaded = False
        self.view = 0
        self.section_group = None
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.holder = Adw.Bin()
        self.details_holder = Adw.Bin(margin_start=12, margin_end=12, margin_bottom=18)
        outer.append(self.holder)
        outer.append(self.details_holder)
        self.on_dashboard = False
        self.scroll = scrolled(outer)
        self.overlay = Adw.ToastOverlay(child=self.scroll)
        self.set_child(self.overlay)

    @property
    def on_dashboard(self):
        return self._on_dashboard

    @on_dashboard.setter
    def on_dashboard(self, value):
        """Technical details belong to the main view, not to capture or result screens."""
        self._on_dashboard = value
        self.details_holder.set_visible(value)

    def set_can_close(self, value):
        """The window refuses to close while an operation is running."""
        self.busy = not value

    def set_details(self, sections):
        self.details_holder.set_child(details_group(sections))

    def screen(self, title):
        root = self.scroll.get_root()
        focus = root.get_focus() if root else None
        if focus and focus.is_ancestor(self.scroll):
            root.set_focus(None)
        self.loaded, self.on_dashboard, self.section_group = True, False, None
        self.view += 1
        self.body = column(12)
        self.holder.set_child(self.body)
        self.scroll.get_vadjustment().set_value(0)
        self.text(title).add_css_class("title-2")

    def deliver(self, view, callback, *args):
        """Show a background result only if nothing replaced the screen that asked for it."""
        if view == self.view:
            callback(*args)
        return GLib.SOURCE_REMOVE

    def text(self, value):
        label = Gtk.Label(label=value, xalign=0, wrap=True, selectable=True)
        self.body.append(label)
        return label

    def button(self, label, action, enabled=True):
        button = Gtk.Button(label=label, sensitive=enabled, halign=Gtk.Align.START)
        button.connect("clicked", lambda *_: action())
        self.body.append(button)
        return button

    def section(self, title, description=""):
        self.section_group = Adw.PreferencesGroup(title=title,
                                                  description=GLib.markup_escape_text(description))
        self.body.append(self.section_group)
        return self.section_group

    def expander(self, title):
        row = Adw.ExpanderRow(title=title)
        self.section_group.add(row)
        return row

    def entry(self, title, subtitle="", level=None, label=None, action=None, enabled=True,
              parent=None, style=None):
        row = plain_row(title, subtitle)
        if level:
            row.add_prefix(status_icon(level))
        if label:
            button = Gtk.Button(label=label, sensitive=enabled, valign=Gtk.Align.CENTER)
            if style:
                button.add_css_class(style)
            button.connect("clicked", lambda *_: action())
            row.add_suffix(button)
            row.set_activatable_widget(button)
        if parent is not None:
            parent.add_row(row)
        else:
            self.section_group.add(row)
        return row
