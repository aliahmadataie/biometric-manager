"""Read package and service metadata using fixed local interfaces."""

import json
import re
import os
from pathlib import Path
import shutil
import subprocess

from gi.repository import Gio, GLib

from . import reader_status
from .model import Finding, State

FACE_UNIT = "facelock-daemon.service"
FPRINT_UNIT = "fprintd.service"
FACE_BUS = "org.facelock.Daemon"
FPRINT_BUS = "net.reactivated.Fprint"
FACE_PACKAGES = ("facelock",)
LEGACY_FACE_PACKAGES = ("facelock-cli", "facelock-daemon", "pam-facelock")
FINGERPRINT_PACKAGES = ("fprintd", "libpam-fprintd", "libfprint-2-2", "libfprint-2-tod1",
                        "libfprint-2-tod1-broadcom")
PACKAGES = FACE_PACKAGES + FINGERPRINT_PACKAGES



def query(*argv):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, errors="replace", timeout=4, check=False,
                          env={**os.environ, "LC_ALL": "C"})


def packages(names=PACKAGES):
    try:
        result = query("/usr/bin/dpkg-query", "--show",
                       "--showformat=${Package}\t${db:Status-Status}\t${Version}\\n")
        if result.returncode:
            raise OSError("Package query failed")
    except (OSError, subprocess.TimeoutExpired):
        return tuple(Finding(name, State.UNKNOWN, "Package database is unavailable.")
                     for name in names)
    versions = {name: set() for name in names}
    for line in result.stdout.splitlines():
        name, status, version = line.split("\t", 2)
        if name in versions and status == "installed":
            versions[name].add(version)
    return tuple(Finding(name, State.INSTALLED if found else State.MISSING,
                         ", ".join(sorted(found)) or "No installed Debian package with this name.")
                 for name, found in versions.items())


def face_cli():
    path = shutil.which("facelock", path=os.defpath + ":/usr/local/bin")
    return Finding("FaceLock executable", State.INSTALLED if path else State.MISSING,
                   os.path.realpath(path) if path else "No facelock executable in the standard system paths.")


def face_pam():
    paths = (Path("/lib/security/pam_facelock.so"),
             *Path("/usr/lib").glob("*-linux-gnu/security/pam_facelock.so"),
             Path("/usr/local/lib/security/pam_facelock.so"))
    for path in paths:
        if path.is_file():
            return Finding("FaceLock PAM module", State.INSTALLED, str(path))
    return Finding("FaceLock PAM module", State.MISSING, "pam_facelock.so was not found in system module paths.")


def journal_message(row):
    """Decode journald's binary representation of ANSI-colored messages."""
    message = row.get("MESSAGE", "")
    if isinstance(message, list):
        try:
            message = bytes(message).decode(errors="replace")
        except (ValueError, TypeError):
            return ""
    return re.sub(r"\x1b\[[0-9;]*m", "", message) if isinstance(message, str) else ""


def reported_ir_paths(report):
    paths = set()
    for line in report.splitlines():
        try:
            message = journal_message(json.loads(line))
        except (ValueError, AttributeError):
            continue
        match = re.search(r"facelock_cli::commands::daemon: camera device device=(/dev/video[0-9]+) ir=true(?: |$)", message)
        if match:
            paths.add(match[1])
    return paths


def face_ir_report():
    """Use only the current running daemon's startup report. Never activate it."""
    try:
        shown = query("/usr/bin/systemctl", "show", FACE_UNIT, "-p", "ActiveState,InvocationID,MainPID")
        props = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
        invocation, pid = props.get("InvocationID", ""), props.get("MainPID", "")
        if (shown.returncode or props.get("ActiveState") != "active" or
                not re.fullmatch(r"[a-f0-9]{32}", invocation) or not re.fullmatch(r"[1-9][0-9]*", pid)):
            return set()
        # The startup report is only a few lines at the start of the invocation. Select it by content,
        # because later enrollment and authentication logs would push it out of any "last N lines".
        result = query("/usr/bin/journalctl", "-b", "--no-pager", "-o", "json", "-n", "100",
                       "-g", r"commands::daemon.*camera device",
                       "_SYSTEMD_UNIT=" + FACE_UNIT, "_SYSTEMD_INVOCATION_ID=" + invocation, "_PID=" + pid)
        return reported_ir_paths(result.stdout) if result.returncode == 0 else set()
    except (OSError, subprocess.SubprocessError):
        return set()


def unit_findings(unit, output, on_demand=False):
    properties = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    loaded = properties.get("LoadState")
    active = properties.get("ActiveState", "unknown")
    if loaded == "not-found":
        state = State.MISSING
    else:
        state = {"active": State.ACTIVE, "inactive": State.INACTIVE,
                 "failed": State.FAILED}.get(active, State.UNKNOWN)
    if unit == FPRINT_UNIT and state == State.INACTIVE:
        if on_demand:
            state = State.IDLE
    substate = properties.get("SubState", "")
    detail = substate.replace("-", " ").capitalize() if substate not in {"running", "dead"} else ""
    if loaded == "not-found":
        detail = "No systemd unit found."
    fragment = properties.get("FragmentPath")
    if fragment:
        detail = f"{detail} · {fragment}" if detail else fragment
    rows = [Finding(unit, state, detail)]
    if unit == FACE_UNIT and (enablement := properties.get("UnitFileState")):
        state = (State.ENABLED if enablement in {"enabled", "enabled-runtime"} else
                 State.DISABLED if enablement in {"disabled", "masked", "masked-runtime"} else State.UNKNOWN)
        rows.append(Finding("FaceLock daemon startup", state, "systemd unit enablement."))
    if unit == FACE_UNIT and loaded != "not-found" and "SupplementaryGroups" in properties:
        groups = properties["SupplementaryGroups"].split()
        rows.append(Finding("FaceLock tss group", State.CONFIGURED if "tss" in groups else State.DISABLED,
                            "Effective systemd supplementary groups: " + (" ".join(groups) or "none")))
    return tuple(rows)


def systemd(unit):
    try:
        result = query("/usr/bin/systemctl", "--system", "--no-pager", "show",
                       "--property=LoadState,ActiveState,SubState,FragmentPath,SupplementaryGroups,UnitFileState",
                       "--", unit)
        if result.stdout.startswith("LoadState=") or "\nLoadState=" in result.stdout:
            return unit_findings(unit, result.stdout, reader_status.activatable())
    except (OSError, subprocess.TimeoutExpired):
        pass
    # Unit files provide installation evidence even when the manager cannot be reached.
    standard_paths = ("/etc/systemd/system", "/run/systemd/system",
                      "/usr/local/lib/systemd/system", "/usr/lib/systemd/system")
    path = next((p for root in standard_paths if (p := Path(root) / unit).is_file()), None)
    detail = "The systemd manager could not be queried."
    if path:
        detail += f" Unit file found at {path}."
    return (Finding(unit, State.UNKNOWN, detail),)


def bus_call(bus, destination, path, interface, method, args, signature):
    return bus.call_sync(destination, path, interface, method, args,
                         GLib.VariantType.new(signature), Gio.DBusCallFlags.NO_AUTO_START,
                         2500, None).unpack()[0]


def facelock_owner_matches(pid):
    """Check that the root-owned bus connection belongs to systemd's daemon PID."""
    if not pid or not str(pid).isdecimal() or int(pid) <= 0:
        return False

    def query(method, name, signature):
        return bus_call(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                        "org.freedesktop.DBus", method, GLib.Variant("(s)", (name,)), signature)

    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        unique = query("GetNameOwner", FACE_BUS, "(s)")
        return (query("GetConnectionUnixUser", unique, "(u)") == 0 and
                query("GetConnectionUnixProcessID", unique, "(u)") == int(pid) and
                query("GetNameOwner", FACE_BUS, "(s)") == unique)
    except GLib.Error:
        return False


def owner(bus, name):
    try:
        owned = bus_call(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus", "NameHasOwner", GLib.Variant("(s)", (name,)), "(b)")
    except GLib.Error:
        return Finding(name, State.UNKNOWN, "The D-Bus name owner could not be queried.")
    return Finding(name, State.ACTIVE if owned else State.INACTIVE,
                   "System bus name is owned." if owned else "System bus name has no owner.")


def bus_findings():
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    except GLib.Error:
        unavailable = "The system D-Bus connection is unavailable."
        return (Finding(FACE_BUS, State.UNKNOWN, unavailable),
                Finding(FPRINT_BUS, State.UNKNOWN, unavailable),
                Finding("Fingerprint readers exposed by fprintd", State.UNKNOWN, unavailable))
    face = owner(bus, FACE_BUS)
    fingerprint = owner(bus, FPRINT_BUS)
    title = "Fingerprint readers exposed by fprintd"
    detail = "Reader enumeration requires a running fprintd service."
    if fingerprint.state == State.ACTIVE:
        try:
            devices = bus_call(bus, FPRINT_BUS, "/net/reactivated/Fprint/Manager",
                               "net.reactivated.Fprint.Manager", "GetDevices", None, "(ao)")
        except GLib.Error:
            detail = "The running service did not return a reader list."
        else:
            return face, fingerprint, Finding(title, State.DETECTED if devices else State.MISSING,
                                              f"{len(devices)} exposed via D-Bus.")
    return face, fingerprint, Finding(title, State.UNKNOWN, detail)
