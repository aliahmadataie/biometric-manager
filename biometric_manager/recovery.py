"""Desktop-side setup journal and reconciliation with read-only host evidence."""

from dataclasses import asdict, dataclass, field, replace
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

from .face_models import MODEL_DIR, MODELS, matches
from .services import facelock_owner_matches
from .setup_plan import FACE_UNIT, FINGER_PACKAGES, HELPER, OPERATIONS, installed_names
from .transfers import OperationError, file_bytes


@dataclass
class SetupRecord:
    operation: str = ""
    stage: str = ""
    status: str = ""
    logs: list[str] = field(default_factory=list)


class SetupJournal:
    def __init__(self, path=None):
        state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        self.path = path if path is not None else state / "biometric-manager/setup.json"

    def load(self):
        try:
            data = json.loads(self.path.read_text())
            operation = data["operation"]
            if operation not in OPERATIONS:
                return SetupRecord()
            return SetupRecord(operation, str(data["stage"]), str(data["status"]),
                               [line[:4000] for line in data["logs"][-300:] if isinstance(line, str)])
        except (OSError, ValueError, TypeError, KeyError):
            return SetupRecord()

    def save(self, record):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False) as file:
            temp = Path(file.name)
            try:
                json.dump(asdict(record), file)
                file.flush()
                os.replace(temp, self.path)
            finally:
                temp.unlink(missing_ok=True)

    def complete_if_healthy(self, record, host):
        if (host.configured and not host.busy and
                record.operation in {"install-face", "configure-face", "diagnose-tpm", "fix-tpm"} and
                record.status in {"running", "failed", "paused", "awaiting-configuration"}):
            current = self.load()
            if current != record:
                return current
            record = replace(record, stage="Verified daemon", status="complete")
            self.save(record)
        return record


@dataclass(frozen=True)
class HostSetup:
    installed: frozenset
    models: tuple
    configured: bool
    busy: bool
    package_issue: bool
    daemon_detail: str = ""
    daemon_fix: bool = False
    tpm_configured: bool = True


@dataclass(frozen=True)
class Recovery:
    operation: str
    detail: str
    blocked: bool = False
    recommended: bool = False


def helper_running():
    try:
        with open("/run/biometric-manager.lock", "rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            return False
    except FileNotFoundError:
        return False
    except OSError:
        # The lock is root-only. Look for the fixed helper executable instead.
        for proc in Path("/proc").iterdir():
            if not proc.name.isdecimal():
                continue
            try:
                args = (proc / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if os.fsencode(HELPER) in args[:3]:
                return True
        return False


def model_inventory(directory=MODEL_DIR):
    results = []
    for name, filename, size, digest in MODELS:
        dest = directory / filename
        try:
            if matches(dest, size, digest):
                results.append((name, "Verified", size, size))
                continue
            partial = max(file_bytes(directory / (".biometric-manager-" + filename + ".part")) or 0,
                          file_bytes(dest.with_suffix(".tmp")) or 0)
            status = "Partial download" if partial else "Unverified file" if dest.exists() else "Missing"
            results.append((name, status, partial, size))
        except (OSError, ValueError, OperationError):
            results.append((name, "Unknown", 0, size))
    return tuple(results)


def tpm_configured():
    """True only when the installed FaceLock configuration already selects TPM encryption."""
    try:
        with Path("/etc/facelock/config.toml").open("rb") as file:
            return tomllib.load(file).get("encryption", {}).get("method") == "tpm"
    except (OSError, ValueError):
        return False


def inspect_host():
    installed = frozenset(installed_names())
    busy = helper_running()
    try:
        audit = subprocess.run(("/usr/bin/dpkg", "--audit"), capture_output=True, text=True, timeout=5)
        package_issue = audit.returncode != 0 or bool(audit.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        package_issue = True
    models, configured = (), False
    detail, fix = "", False
    selects_tpm = True
    if "facelock" in installed:
        models = model_inventory()
        try:
            with Path("/etc/facelock/config.toml").open("rb") as file:
                tpm = selects_tpm = tomllib.load(file).get("encryption", {}).get("method") == "tpm"
            if tpm and all(row[1] == "Verified" for row in models):
                result = subprocess.run(("/usr/bin/systemctl", "show",
                                         "--property=ActiveState,MainPID", FACE_UNIT),
                                        capture_output=True, text=True, timeout=4)
                properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
                state = properties.get("ActiveState")
                configured = not result.returncode and state == "active" and facelock_owner_matches(
                    properties.get("MainPID"))
                if not configured and not busy and not result.returncode:
                    if state == "active":
                        detail = "FaceLock is running, but its process does not own the expected system D-Bus name."
                    elif state in {"failed", "activating", "inactive"}:
                        from .privileged import daemon_problem
                        problem = daemon_problem()
                        if state != "inactive" or problem.tpm_denied:
                            detail, fix = problem.detail, problem.fix
        except (OSError, ValueError, OperationError, subprocess.SubprocessError):
            pass
    return HostSetup(installed, models, configured, busy, package_issue, detail, fix, selects_tpm)


def reconcile(record, host):
    unfinished = record.status in {"running", "failed", "paused", "awaiting-configuration"}
    name = record.operation if unfinished else ""
    if name == "install-broadcom" and "libfprint-2-tod1-broadcom" in host.installed:
        name = ""
    if name == "install-fingerprint" and set(FINGER_PACKAGES) <= host.installed:
        name = ""
    if "facelock" in host.installed:
        relevant = name in {"install-face", "configure-face"} or any(row[1] == "Partial download"
                                                                      for row in host.models)
        # Diagnosis and repair only apply after initial configuration selected TPM encryption.
        # A failed one on a not-yet-configured install must not be replayed in place of setup.
        relevant = relevant or (name in {"diagnose-tpm", "fix-tpm"} and not host.tpm_configured)
        if relevant:
            name = "" if host.configured else "configure-face"
    elif name == "configure-face":
        name = "install-face"
    if host.busy:
        return Recovery(name, "An authorized setup helper is still running. Check again after its current step finishes.", True)
    if host.package_issue:
        return Recovery(name, "dpkg reports an unfinished transaction or could not be checked. Review the package-manager logs and resolve it before retrying.", True)
    if host.daemon_detail:
        return Recovery("fix-tpm" if host.daemon_fix else "configure-face", host.daemon_detail,
                        blocked=not host.daemon_fix and not name, recommended=host.daemon_fix)
    if host.configured and name in {"fix-tpm", "diagnose-tpm"}:
        return None
    if name:
        checkpoint = f" Last saved step: {record.stage}." if record.stage else ""
        return Recovery(name, "Setup was interrupted. Installed packages and verified models will be reused." + checkpoint)
    return None


def recent_apt_log():
    try:
        with Path("/var/log/apt/history.log").open("rb") as file:
            file.seek(max(0, os.fstat(file.fileno()).st_size - 65536))
            text = file.read().decode(errors="replace")
    except OSError:
        return []
    blocks = [block for block in text.split("\n\n") if any(
        f"Install: {name}:" in block for name in ("facelock", "biometric-manager", "fprintd", "libpam-fprintd"))]
    return blocks[-3:]
