"""FaceLock 0.3.0 management contracts and the authorized operation dispatcher."""

from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import subprocess
from threading import Event, Thread
import time
import tomllib

from gi.repository import Gio, GLib

from . import face_settings, pam, pam_layout
from .model import State
from .services import FACE_BUS, bus_call, facelock_owner_matches, query
from .transfers import DownloadCancelled, OperationError, event

SERVICES = ("gdm-password", "sudo", "polkit-1")
DAEMON_ACTIONS = {"start", "stop", "restart", "enable", "disable", "logs"}
PROFILE_OPS = {"face-list", "face-enroll", "face-delete", "face-clear", "face-test"}
CLI = "/usr/bin/facelock"
CONFIG = Path("/etc/facelock/config.toml")


def replacement_match(verified, model_id):
    return verified.get("matched") is True and verified.get("id") == model_id


def local_count():
    user = pwd.getpwuid(os.getuid()).pw_name
    try:
        data = json.loads((Path("/var/lib/facelock/enrolled") / user).read_text())
        count = data["models"]
        return count if type(count) is int and count >= 0 else None
    except FileNotFoundError:
        return 0
    except (OSError, ValueError, KeyError):
        return None


def validated_args(operation, args):
    if operation in {"face-list", "face-clear", "face-test"} and not args:
        return ()
    if operation == "face-enroll" and len(args) == 1:
        label = args[0].strip()
        if 0 < len(label) <= 64 and label.isprintable():
            return (label,)
    if operation == "face-delete" and len(args) == 1 and re.fullmatch(r"[1-9][0-9]{0,9}", args[0]):
        if int(args[0]) <= 0xffffffff:
            return (int(args[0]),)
    if operation == "face-pam" and len(args) == 2 and args[0] in (*SERVICES, "global"):
        if args[1] in {"enable", "disable", "rollback", "migrate"} and args not in {
                ("global", "rollback"), ("global", "migrate"), ("polkit-1", "migrate")}:
            return tuple(args)
    if operation == "face-daemon" and len(args) == 1 and args[0] in DAEMON_ACTIONS:
        return tuple(args)
    if operation == "face-settings" and len(args) == 1:
        return (face_settings.parse_request(args[0]),)
    raise OperationError("Invalid FaceLock management arguments.")


def authorized_user(value):
    if not value or not re.fullmatch(r"[1-9][0-9]{0,9}", value):
        raise OperationError("A local non-root Polkit caller is required.")
    try:
        account = pwd.getpwuid(int(value))
    except (KeyError, OverflowError) as exc:
        raise OperationError("The authorized user no longer exists.") from exc
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*[$]?", account.pw_name):
        raise OperationError("The authorized account name is unsupported.")
    return account.pw_name


def system_state():
    result = query("/usr/bin/systemctl", "show", "facelock-daemon.service",
                   "-p", "ActiveState,MainPID,UnitFileState")
    if result.returncode:
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


@contextmanager
def daemon():
    state = system_state()
    pid = state.get("MainPID")
    if state.get("ActiveState") != "active" or not facelock_owner_matches(pid):
        raise OperationError("Start FaceLock and verify the daemon before managing profiles.")
    connection = None
    try:
        address = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SYSTEM, None)
        flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        connection = Gio.DBusConnection.new_for_address_sync(address, flags, None, None)
        def identity(method, name, signature):
            return bus_call(connection, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                            "org.freedesktop.DBus", method, GLib.Variant("(s)", (name,)), signature)
        owner = identity("GetNameOwner", FACE_BUS, "(s)")
        if (identity("GetConnectionUnixUser", owner, "(u)") != 0 or
                identity("GetConnectionUnixProcessID", owner, "(u)") != int(pid)):
            raise OperationError("FaceLock changed D-Bus identity. Refresh and retry.")
        yield connection, owner
    except GLib.Error as exc:
        raise OperationError(f"FaceLock D-Bus: {exc.message}") from exc
    finally:
        if connection is not None:
            try:
                connection.close_sync(None)
            except GLib.Error:
                pass


def invoke(peer, method, params, timeout=6000, capture=False):
    connection, owner = peer
    cancelled = Gio.Cancellable()
    done = Event()

    def watch():
        while not done.is_set():
            if select.select([0], [], [], 0.2)[0] and os.read(0, 4096) in {b"", b"cancel\n"}:
                cancelled.cancel()
                return

    watcher = None
    if capture:
        watcher = Thread(target=watch, daemon=True)
        watcher.start()
    try:
        reply = connection.call_sync(owner, "/org/facelock/Daemon", FACE_BUS, method, params,
                                     None, Gio.DBusCallFlags.NO_AUTO_START, timeout, cancelled)
        return reply.unpack()
    except GLib.Error as exc:
        if cancelled.is_cancelled():
            raise DownloadCancelled("Capture cancelled. Refresh profiles to check whether FaceLock had already saved it.") from exc
        raise
    finally:
        done.set()
        if watcher:
            watcher.join(timeout=0.3)


def profiles(peer, user):
    (rows,) = invoke(peer, "ListModels", GLib.Variant("(s)", (user,)))
    return [{"id": number, "label": label, "created": created, "model": model}
            for number, name, label, created, model, _, _ in rows if name == user]


def recognition(reply, elapsed):
    value = reply[0] if len(reply) == 1 else reply
    matched, model_id, label, score = value
    if model_id == -2:
        raise OperationError(label or "FaceLock could not complete recognition.")
    if model_id < -4 or (matched and model_id < 0) or not math.isfinite(score):
        raise OperationError("FaceLock returned an invalid recognition result.")
    return {"matched": matched, "id": model_id if model_id >= 0 else None,
            "score": score if model_id not in {-1, -3} else None, "duration": elapsed,
            "detail": {-1: "No face detected or no eligible profile.", -3: "No enrolled profile.",
                       -4: "Face detected, but no profile matched."}.get(model_id, label)}


def checked_config():
    with CONFIG.open("rb") as file:
        config = tomllib.load(file)
    security = config.get("security", {})
    if not (config.get("encryption", {}).get("method") == "tpm" and
            security.get("require_ir", True) is True and
            security.get("require_frame_variance", True) is True and
            security.get("allow_plaintext", False) is False):
        raise OperationError("TPM encryption, IR enforcement, and frame-variance protection are required.")
    return config


def capture_ready(peer):
    config = checked_config()
    path = config.get("device", {}).get("path")
    (devices,) = invoke(peer, "ListDevices", None)
    if not any(ir and (not path or node == path) for node, _, _, ir in devices):
        raise OperationError("FaceLock did not report a compatible infrared camera for its configuration.")
    return config


def profile_operation(operation, args, user):
    with daemon() as peer:
        result = {}
        if operation in {"face-enroll", "face-test"}:
            config = capture_ready(peer)
            event("face-capture", detail="Look directly at the IR camera and hold still.")
        if operation == "face-enroll":
            seconds = config.get("recognition", {}).get("timeout_secs", 5)
            if type(seconds) is not int or not 1 <= seconds <= 600:
                raise OperationError("The configured FaceLock enrollment timeout is unsupported.")
            deadline = (max(5, seconds) * 3 + 15) * 1000
            reply = invoke(peer, "Enroll", GLib.Variant("(ss)", (user, args[0])), deadline, capture=True)
            number, count = reply[0] if len(reply) == 1 else reply
            result = {"enrolled": number, "samples": count}
        elif operation == "face-test":
            start = time.monotonic()
            reply = invoke(peer, "TestAuthenticate", GLib.Variant("(s)", (user,)), 60000, capture=True)
            result = {"recognition": recognition(reply, time.monotonic() - start)}
        elif operation == "face-delete":
            if args[0] not in {row["id"] for row in profiles(peer, user)}:
                raise OperationError("This profile is not owned by the authorized user.")
            invoke(peer, "RemoveModel", GLib.Variant("(su)", (user, args[0])))
        elif operation == "face-clear":
            invoke(peer, "ClearModels", GLib.Variant("(s)", (user,)))
        current = profiles(peer, user)
        if operation == "face-delete" and args[0] in {row["id"] for row in current}:
            raise OperationError("FaceLock still reports the deleted profile.")
        if operation == "face-clear" and current:
            raise OperationError("FaceLock still reports registered profiles.")
        if operation == "face-enroll" and result["enrolled"] not in {row["id"] for row in current}:
            raise OperationError("FaceLock did not return the new profile in its inventory.")
        event("face-result", profiles=current, **result)


def pam_inventory():
    named = query(CLI, "pam", "status", "--if-present", "--json",
                  *(arg for service in SERVICES for arg in ("--service", service)))
    full = query(CLI, "pam", "status", "--all", "--json")
    if named.returncode not in {0, 1} or full.returncode not in {0, 1}:
        raise OperationError("FaceLock could not read the PAM configuration.")
    rows = {row["service"]: row for row in json.loads(named.stdout)["services"]}
    active = {row["service"] for row in json.loads(full.stdout)["services"] if row["action"] == "present"}
    return rows, active


def pam_change(service, action, user, run):
    config = tomllib.loads(CONFIG.read_text())
    roots = config.get("pam", {}).get("config_dirs", ["/etc/pam.d", "/usr/lib/pam.d"])
    if roots != ["/etc/pam.d", "/usr/lib/pam.d"]:
        raise OperationError("Custom PAM directories require administrator review outside the wizard.")
    rows, active = pam_inventory()
    if action == "migrate":
        migrate(service, rows, active)
        return
    enabling = action == "enable"
    targets = SERVICES[:2] if service == "global" and enabling else SERVICES if service == "global" else (service,)
    if service == "global" and active - set(SERVICES):
        raise OperationError("FaceLock is also configured in unmanaged PAM services. Review those integrations separately.")
    if enabling and service == "polkit-1":
        raise OperationError("The stock GNOME Polkit PAM stack does not provide FaceLock’s per-action agent allowlist.")
    if enabling:
        with daemon() as peer:
            capture_ready(peer)
            if not profiles(peer, user):
                raise OperationError("Enroll a FaceLock profile before enabling authentication.")
    planned = []
    for name in targets:
        effective = pam.inspect(name, module_labels={"pam_facelock.so": "FaceLock"})
        row = rows.get(name, {})
        if row.get("action") in {None, "absent", "unknown", "error"}:
            if service == "global" and not enabling and name not in active:
                continue
            raise OperationError(f"PAM service {name} is unavailable.")
        if effective.state in {State.CONFIGURED, State.UNKNOWN} and name not in active:
            raise OperationError(f"{name} has inherited or unresolved PAM rules. Review those rules separately.")
        layout = pam_layout.analyze(name) if enabling else None
        if layout and layout.state == "blocked":
            raise OperationError(f"{name} cannot be enabled safely. {layout.reason}")
        if (name in active) != enabling or (layout and layout.state == "unsafe"):
            planned.append(name)
    originals = {name: pam_layout.read(name) for name in planned}
    try:
        for name in planned:
            if enabling and name in active:
                pam_layout.reposition(name)
            else:
                change_one(name, enabling, run)
        _, after = pam_inventory()
        if any((name in after) != enabling for name in targets):
            raise OperationError("FaceLock did not verify the requested PAM change.")
    except (OperationError, OSError, ValueError, subprocess.SubprocessError) as failure:
        present = [name for name in planned if enabling and name in active]
        for name in present:
            pam_layout.write(name, originals[name])
        restore_pam([n for n in planned if n not in present], enabling, run, originals)
        if isinstance(failure, subprocess.SubprocessError):
            raise OperationError("The FaceLock PAM command did not finish. The previous rules were restored.") from failure
        raise
    event("face-result", pam=sorted(after))


def restore_pam(planned, enabling, run, originals=None):
    """Revert whatever actually changed, judged from the current files."""
    failed = []
    try:
        _, current = pam_inventory()
    except (OperationError, OSError, ValueError, subprocess.SubprocessError) as exc:
        raise OperationError("PAM state could not be read after a failure. Administrator review is required.") from exc
    for name in reversed(planned):
        if (name in current) == enabling:
            try:
                if enabling:
                    change_one(name, False, run)
                elif originals and originals.get(name) is not None:
                    pam_layout.write(name, originals[name])  # exact bytes, never a new position
                else:
                    change_one(name, True, run)
            except (OperationError, OSError, subprocess.SubprocessError):
                failed.append(name)
    if failed:
        raise OperationError("PAM rollback needs administrator review for " + ", ".join(failed))


def migrate(service, rows, active):
    """Move an existing rule below the mandatory checks, keeping a root-only backup."""
    if service not in active or pam_layout.analyze(service).state != "unsafe":
        raise OperationError(f"{service} has no FaceLock rule that can be moved safely.")
    pam_layout.reposition(service)
    event("face-result", pam=sorted(active))


def change_one(service, enabled, run):
    if enabled:
        layout = pam_layout.analyze(service)
        if layout.state == "blocked":
            raise OperationError(f"{service} cannot be enabled safely. {layout.reason}")
        if not layout.upstream_safe:
            # FaceLock only inserts at the top, above this service's mandatory checks.
            pam_layout.reposition(service)
            return
    action = "add" if enabled else "remove"
    flags = () if enabled else ("--keep-backup",)
    run(CLI, "pam", action, "--service", service, "--yes", *flags, timeout=30)


def manage_daemon(action, run):
    if action == "logs":
        text = run("/usr/bin/journalctl", "--no-pager", "-n", "50", "-u",
                   "facelock-daemon.service", capture=True)
        event("face-result", logs=text[-14000:])
        return
    run("/usr/bin/systemctl", "--system", action, "facelock-daemon.service", timeout=120)
    state = system_state()
    verified = {
        "start": lambda: state.get("ActiveState") == "active" and facelock_owner_matches(state.get("MainPID")),
        "restart": lambda: state.get("ActiveState") == "active" and facelock_owner_matches(state.get("MainPID")),
        "stop": lambda: state.get("ActiveState") == "inactive",
        "enable": lambda: state.get("UnitFileState") == "enabled",
        "disable": lambda: state.get("UnitFileState") == "disabled",
    }
    if not verified[action]():
        raise OperationError("systemd did not verify the requested daemon change.")
    event("face-result", daemon=state)


def dispatch(operation, args, caller, run):
    user = authorized_user(caller)
    if operation in PROFILE_OPS:
        try:
            profile_operation(operation, args, user)
        except (OperationError, OSError):
            try:
                with daemon() as peer:
                    event("face-result", profiles=profiles(peer, user))
            except (OperationError, OSError):
                pass
            raise
    elif operation == "face-pam":
        pam_change(*args, user, run)
    elif operation == "face-daemon":
        manage_daemon(*args, run)
    elif operation == "face-settings":
        from .privileged import save_face_settings
        save_face_settings(*args)
