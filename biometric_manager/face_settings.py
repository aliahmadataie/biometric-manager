"""Allowlisted FaceLock 0.3.0 settings with validation and transactional saving.

Keys, defaults and meanings follow the commented configuration shipped by the
reviewed package. Security keys are deliberately absent from this allowlist.
"""

from dataclasses import dataclass
import copy
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tomllib

from .transfers import OperationError


@dataclass(frozen=True)
class Setting:
    key: str
    title: str
    help: str
    default: object
    kind: str
    low: float = 0
    high: float = 0
    choices: tuple = ()


SETTINGS = (
    Setting("recognition.threshold", "Recognition sensitivity",
            "Similarity needed for a match. Higher is stricter. Values below 0.75 are not offered.",
            0.80, "float", 0.75, 0.90),
    Setting("recognition.timeout_secs", "Recognition timeout", "Seconds to try before giving up.",
            5, "int", 3, 30),
    Setting("notification.mode", "Notifications", "Terminal prompts, desktop popups, both, or none.",
            "terminal", "choice", choices=("terminal", "desktop", "both", "off")),
    Setting("notification.notify_on_success", "Notify on success", "system respects silent PAM callers.",
            "on", "choice", choices=("on", "off", "system")),
    Setting("notification.notify_on_failure", "Notify on failure", "system respects silent PAM callers.",
            "off", "choice", choices=("on", "off", "system")),
    Setting("device.path", "Camera", "Automatic selection prefers infrared cameras.",
            "auto", "camera"),
    Setting("recognition.execution_provider", "Acceleration",
            "Only providers with an installed ONNX Runtime library are offered.", "cpu", "provider"),
    Setting("recognition.threads", "CPU threads", "Threads used for recognition.", 4, "int", 1, 16),
    Setting("daemon.mode", "Operation mode",
            "daemon keeps models loaded. oneshot loads them for every attempt, and this app's profile "
            "management still needs a running daemon.", "daemon", "choice", choices=("daemon", "oneshot")),
    Setting("daemon.idle_timeout_secs", "Daemon idle timeout",
            "Seconds before an idle daemon exits. 0 keeps it running.", 0, "int", 0, 86400),
    Setting("device.camera_release_secs", "Camera hold after a failed attempt",
            "Seconds the camera stays on for a quick retry.", 3, "int", 0, 30),
)
BY_KEY = {item.key: item for item in SETTINGS}
PROVIDERS = ("cuda", "rocm", "openvino")
# FaceLock 0.3.0 loads GPU runtimes only from these roots (facelock-face/src/provider.rs).
# Its bundled runtime and Ubuntu's multiarch libraries are CPU-only or not accepted.
LIBRARY_DIRS = (Path("/usr/lib64"), Path("/usr/lib"))
CAMERA = re.compile(r"/dev/video(?:[0-9]|[1-5][0-9]|6[0-3])")


def available_providers(directories=LIBRARY_DIRS):
    found = [name for name in PROVIDERS
             if any((root / "libonnxruntime.so").is_file() and
                    (root / f"libonnxruntime_providers_{name}.so").is_file() for root in directories)]
    return ("cpu", *found)


def current_values(config):
    """Return effective values. Invalid stored values are returned unchanged for review."""
    values = {}
    for item in SETTINGS:
        section, name = item.key.split(".")
        value = config.get(section, {}).get(name, item.default)
        if item.key.startswith("notification.notify_") and isinstance(value, bool):
            value = "on" if value else "off"
        values[item.key] = value
    return values


def validate_value(item, value, cameras=(), providers=("cpu",)):
    kind = item.kind
    if kind == "float":
        valid = type(value) in {int, float} and math.isfinite(value) and item.low <= value <= item.high
    elif kind == "int":
        valid = type(value) is int and item.low <= value <= item.high
        if item.key == "daemon.idle_timeout_secs":
            valid = valid and (value == 0 or value >= 60)
    elif kind == "choice":
        valid = value in item.choices
    elif kind == "provider":
        valid = value in providers
    else:
        valid = isinstance(value, str) and bool(CAMERA.fullmatch(value)) and value in cameras
    if not valid:
        raise OperationError(f"Unsupported value for {item.title.lower()}.")


def validate_changes(changes, cameras=(), providers=("cpu",)):
    """None removes a key, which restores FaceLock's default."""
    if not isinstance(changes, dict) or not changes or set(changes) - set(BY_KEY):
        raise OperationError("Only supported FaceLock settings can be changed.")
    for key, value in changes.items():
        if value is not None:
            validate_value(BY_KEY[key], value, cameras, providers)
    return changes


def parse_request(text):
    """Check the shape of the helper argument before any host access."""
    if len(text) > 2000:
        raise OperationError("The settings request is too large.")
    try:
        changes = json.loads(text)
    except ValueError as exc:
        raise OperationError("The settings request is not valid JSON.") from exc
    if (not isinstance(changes, dict) or not changes or set(changes) - set(BY_KEY) or
            not all(value is None or type(value) in {str, int, float} for value in changes.values())):
        raise OperationError("Only supported FaceLock settings can be changed.")
    return changes


def secure(config):
    security = config.get("security", {})
    return (config.get("encryption", {}).get("method") == "tpm" and
            security.get("require_ir", True) is True and
            security.get("require_frame_variance", True) is True and
            security.get("allow_plaintext", False) is False)


def edit_toml(text, changes):
    """Edit single-line keys in place, keeping comments and unrelated settings."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    expected = copy.deepcopy(tomllib.loads(text))
    for key, value in changes.items():
        section, name = key.split(".")
        header = re.compile(rf"\s*\[{section}\]\s*(#.*)?")
        start = next((i for i, line in enumerate(lines) if header.fullmatch(line.rstrip("\n"))), None)
        if value is None:
            expected.get(section, {}).pop(name, None)
            new = None
        else:
            expected.setdefault(section, {})[name] = value
            new = f"{name} = {json.dumps(value)}\n"
        if start is None:
            if new:
                lines += [f"\n[{section}]\n", new]
            continue
        end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
        found = next((i for i in range(start + 1, end) if re.match(rf"\s*{name}\s*=", lines[i])), None)
        if found is None:
            if new:
                lines.insert(start + 1, new)
        else:
            lines[found:found + 1] = [new] if new else []
    result = "".join(lines)
    try:
        parsed = tomllib.loads(result)
    except ValueError as exc:
        raise OperationError("The configuration layout cannot be edited safely.") from exc
    # An empty table that was only just emptied is equivalent to its presence.
    if {k: v for k, v in parsed.items() if v != {}} != {k: v for k, v in expected.items() if v != {}}:
        raise OperationError("The configuration layout cannot be edited safely.")
    return result


def replace_file(path, data, info):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), stat.S_IMODE(info.st_mode))
            os.fchown(file.fileno(), info.st_uid, info.st_gid)
            os.fsync(file.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def apply(changes, path, daemon_active, restart, cameras=(), providers=("cpu",)):
    """Validate, atomically replace, restart a running daemon, and roll back on failure.

    Returns the old and new file contents. restart() must raise unless healthy.
    """
    validate_changes(changes, cameras, providers)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
        raise OperationError("The FaceLock configuration has unsafe permissions or is not a regular file.")
    before = path.read_bytes()
    if not secure(tomllib.loads(before.decode())):
        raise OperationError("TPM encryption, IR enforcement, and frame-variance protection are required.")
    after = edit_toml(before.decode(), changes).encode()
    if not secure(tomllib.loads(after.decode())):
        raise OperationError("The change would weaken FaceLock security.")
    active = daemon_active()
    if path.read_bytes() != before:
        raise OperationError("The configuration changed during review. Reload and try again.")
    replace_file(path, after, info)
    if active:
        try:
            restart()
        except (OSError, OperationError, subprocess.SubprocessError) as failure:
            replace_file(path, before, info)
            try:
                restart()
            except (OSError, OperationError, subprocess.SubprocessError) as again:
                raise OperationError(f"The previous settings were restored, but the daemon did not recover: {again}") from again
            raise OperationError(f"The daemon rejected the new settings. The previous settings were restored. {failure}") from failure
    return before, after
