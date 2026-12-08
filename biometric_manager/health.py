"""Health classification and troubleshooting from read-only facts.

A "fail" level needs positive evidence. Missing evidence is "unknown".
"""

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import tomllib

from . import keyring, pam_layout

OK, WARN, FAIL, UNKNOWN = "ok", "warning", "failure", "unknown"
LEVEL_LABELS = {OK: "OK", WARN: "Attention", FAIL: "Problem", UNKNOWN: "Unknown"}


@dataclass(frozen=True)
class Facts:
    """None means the value could not be determined."""
    versions: dict | None = None
    face_active: str | None = None
    face_bus: bool | None = None
    fprint_state: str | None = None
    fprint_activatable: bool = False
    readers: int | None = None
    reader_hardware: tuple = ()
    broadcom_plugin: bool = False
    cameras: tuple | None = None
    tpm: bool | None = None
    tpm_configured: bool | None = None
    face_profiles: int | None = None
    face_pam: tuple | None = None
    fingerprint_pam: bool | None = None
    password_pam: bool | None = None
    keyring_locked: bool | None = None
    face_unsafe: tuple = ()
    reboot: tuple | None = None
    models: tuple = ()
    dpkg_issue: bool | None = None
    helper_ready: bool = True
    daemon_detail: str = ""
    daemon_fix: bool = False
    interrupted: str = ""
    logs: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Item:
    title: str
    level: str
    detail: str


@dataclass(frozen=True)
class Problem:
    title: str
    cause: str
    evidence: str
    advice: str
    action: str = ""


def health(facts):
    items = []

    def add(title, level, detail):
        items.append(Item(title, level, detail))

    versions = facts.versions
    face = versions is not None and "facelock" in versions
    if versions is None:
        add("FaceLock", UNKNOWN, "The package database could not be read.")
    elif not face:
        add("FaceLock", WARN, "Not installed.")
    elif facts.face_active == "active" and facts.face_bus:
        add("FaceLock", OK, "Service running and owns its D-Bus name.")
    elif facts.face_active == "failed" or (facts.face_active == "active" and facts.face_bus is False):
        add("FaceLock", FAIL, facts.daemon_detail or "The service failed or does not own its D-Bus name.")
    elif facts.face_active == "inactive":
        add("FaceLock", WARN, "Installed. The daemon is not running.")
    else:
        add("FaceLock", UNKNOWN, "Service state could not be determined.")

    if facts.reader_hardware:
        detail = ", ".join(facts.reader_hardware)
        if facts.readers:
            add("Fingerprint reader and driver", OK, f"{detail}. fprintd exposes {facts.readers} reader(s).")
        elif facts.readers == 0:
            add("Fingerprint reader and driver", FAIL, f"{detail} is attached, but fprintd exposes no reader.")
        else:
            add("Fingerprint reader and driver", UNKNOWN, f"{detail} detected. Check the reader to verify the driver.")
    else:
        add("Fingerprint reader and driver", OK if facts.readers else UNKNOWN,
            f"fprintd exposes {facts.readers} reader(s)." if facts.readers else "No recognized USB reader.")

    if versions is not None and "fprintd" not in versions:
        add("fprintd connectivity", WARN, "fprintd is not installed.")
    elif facts.fprint_state == "failed":
        add("fprintd connectivity", FAIL, "The fprintd service failed.")
    elif facts.readers is not None:
        add("fprintd connectivity", OK, "fprintd replied on the system bus.")
    elif facts.fprint_state == "inactive" and facts.fprint_activatable:
        add("fprintd connectivity", OK, "Idle / On demand. It starts when needed. Readers were not checked.")
    else:
        add("fprintd connectivity", UNKNOWN, "fprintd did not reply.")

    if facts.cameras is None:
        add("Infrared camera", UNKNOWN, "Cameras could not be inspected.")
    elif facts.cameras:
        add("Infrared camera", OK, ", ".join(facts.cameras))
    else:
        add("Infrared camera", UNKNOWN, "No infrared candidate was identified.")

    if facts.tpm_configured is False:
        add("TPM encryption", FAIL, "FaceLock is not configured for TPM encryption.")
    elif facts.tpm is False:
        add("TPM encryption", FAIL if facts.tpm_configured else WARN, "No TPM 2.0 device was found.")
    elif facts.tpm and facts.tpm_configured:
        add("TPM encryption", OK, "TPM 2.0 present and selected in the configuration.")
    else:
        add("TPM encryption", UNKNOWN, "TPM configuration could not be confirmed.")

    if facts.face_unsafe:
        add("PAM configuration", FAIL, "Face sign-in skips mandatory checks in: " + ", ".join(facts.face_unsafe) + ".")
    elif facts.password_pam is False:
        add("PAM configuration", FAIL, "No password rule found in common-auth. Get administrator help before logging out.")
    elif facts.password_pam is None or facts.fingerprint_pam is None or facts.face_pam is None:
        add("PAM configuration", UNKNOWN, "Some PAM rules could not be resolved.")
    else:
        add("PAM configuration", OK, "Password rule present. Face: " + (", ".join(facts.face_pam) or "disabled") +
            ". Shared fingerprint: " + ("enabled" if facts.fingerprint_pam else "disabled") + ".")

    if facts.face_profiles is None:
        add("Registered profiles", UNKNOWN, "The face profile count is unavailable.")
    else:
        add("Registered profiles", OK if facts.face_profiles else WARN,
            f"{facts.face_profiles} face profile(s). Fingerprint enrollments are listed in fingerprint management.")

    face_ready = face and facts.face_active == "active" and facts.face_bus and facts.face_profiles and facts.face_pam
    finger_ready = facts.fingerprint_pam and facts.readers
    if face_ready or finger_ready:
        names = [name for name, ready in (("face", face_ready), ("fingerprint", finger_ready)) if ready]
        add("Authentication readiness", OK, "Configured and ready: " + " and ".join(names) + ". Password remains available.")
    else:
        add("Authentication readiness", UNKNOWN if facts.face_pam is None else WARN,
            "No biometric method is confirmed ready. Password authentication is unaffected.")

    # Listed only when the state was read; the Authentication page shows "Unknown" otherwise.
    if facts.keyring_locked:
        add("Login keyring", WARN, "Locked. This is expected after a face or fingerprint sign-in.")
    elif facts.keyring_locked is False:
        add("Login keyring", OK, "Unlocked for this session.")

    add("Software versions", OK if versions else UNKNOWN,
        ", ".join(f"{name} {value}" for name, value in sorted((versions or {}).items())) or "Unavailable.")
    if facts.reboot is None:
        add("Pending reboot", UNKNOWN, "Reboot state could not be read.")
    else:
        add("Pending reboot", WARN if facts.reboot else OK,
            "Restart required by: " + ", ".join(facts.reboot) if facts.reboot else "No restart is flagged.")
    return tuple(items)


# source, expression, title, cause, advice, action
LOG_RULES = (
    ("face", r"/dev/tpmrm0.*(permission denied|EACCES)|(permission denied|EACCES).*/dev/tpmrm0",
     "TPM permission failure", "The FaceLock service cannot open the TPM device.",
     "Run the TPM diagnosis. It offers the scoped fix only when the evidence supports it.", "setup"),
    ("face", r"(camera|/dev/video).*(busy|EBUSY)", "Camera busy", "Another program is using the camera.",
     "Close video applications, then test recognition again.", "face"),
    ("face", r"(camera|/dev/video).*(not found|no such|unavailable|ENODEV)", "Camera unavailable",
     "FaceLock could not open the configured camera.",
     "Check the camera connection and the camera selection in advanced settings.", "settings"),
    ("fprint", r"already (claimed|in use)|device.*busy|EBUSY", "Fingerprint reader busy",
     "Another session holds the reader.", "Finish the other fingerprint prompt, then check the reader.", "fingerprint"),
    ("fprint", r"(failed to (open|claim)|no devices|device.*not (found|available))", "Fingerprint reader unavailable",
     "fprintd could not use the reader.", "Check the reader. If it stays absent, restart the computer.", "fingerprint"),
    ("apt", r"(dpkg: error|^E: )", "APT or dpkg failure", "A package transaction reported an error.",
     "Review the message with your package administrator, then retry setup.", "setup"),
    ("polkit", r"(not authorized|authentication failure|FAILED to authenticate).*biometric_manager",
     "Authorization failure", "A recent Biometric Manager authorization was refused.",
     "Choose the action again and enter an administrator password.", ""),
)


def troubleshoot(facts):
    problems = []

    def add(title, cause, evidence, advice, action=""):
        if not any(item.title == title for item in problems):
            problems.append(Problem(title, cause, evidence, advice, action))

    face = facts.versions is not None and "facelock" in facts.versions
    if facts.keyring_locked:
        add("Login keyring is locked", keyring.LIMITATION, "The keyring service reports Locked.", keyring.GUIDANCE)
    if facts.face_unsafe:
        add("Unsafe face sign-in rule", "A face match skips checks such as the root and nologin restrictions.",
            "PAM services: " + ", ".join(facts.face_unsafe),
            "Open Authentication and choose Repair, or disable face sign-in for the service.", "authentication")
    if facts.dpkg_issue:
        add("Interrupted package transaction", "dpkg has unfinished packages.", "dpkg --audit reported output.",
            "Ask your package administrator to finish the transaction. This app will not run a blanket repair.", "setup")
    if facts.interrupted:
        add("Interrupted installation", "A setup step did not finish.", facts.interrupted,
            "Open setup recovery. Verified downloads are reused.", "setup")
    if face and facts.daemon_detail:
        add("TPM permission failure" if facts.daemon_fix else "FaceLock daemon startup failure",
            "The service lacks TPM group access." if facts.daemon_fix else "The daemon did not start correctly.",
            facts.daemon_detail, "Open setup recovery to review the scoped repair or logs.", "setup")
    elif face and facts.face_active == "failed":
        add("FaceLock daemon startup failure", "The service is in the failed state.", "systemd ActiveState=failed",
            "Review the FaceLock logs, then restart the daemon from FaceLock management.", "face")
    if face and facts.face_active == "active" and facts.face_bus is False:
        add("D-Bus connectivity error", "The running daemon does not own its system bus name.",
            "The owner of org.facelock.Daemon does not match the service process.",
            "Restart the daemon from FaceLock management.", "face")
    for name, status, _, _ in facts.models:
        if status in {"Partial download", "Unverified file", "Missing"}:
            add("Incomplete or corrupted model", "A required model failed verification.", f"{name}: {status}",
                "Add the model file yourself (see docs/THIRD_PARTY.md), then open setup recovery to verify it.", "setup")
    if "0a5c:5843" in " ".join(facts.reader_hardware) and not facts.broadcom_plugin:
        add("Missing fingerprint driver", "The Broadcom reader has no installed driver.", "USB 0a5c:5843, no TOD plugin.",
            "Install the reviewed driver from setup.", "setup")
    elif facts.reader_hardware and facts.readers == 0:
        add("Fingerprint reader unavailable", "The reader is attached but not exposed by fprintd.",
            "fprintd returned no devices.", "Restart the computer, then check the reader.", "fingerprint")
    if not facts.helper_ready:
        add("Authorization unavailable", "The installed helper, policy or pkexec is missing.",
            "Required Biometric Manager files were not found.", "Reinstall the Biometric Manager package.")
    if facts.password_pam is False:
        add("Inconsistent authentication configuration", "common-auth has no recognized password rule.",
            "pam_unix.so was not found.", "Keep this session open and get administrator help. Nothing is changed automatically.")
    if facts.face_pam and (not face or facts.face_profiles == 0):
        add("Inconsistent authentication configuration", "Face authentication is configured but cannot succeed.",
            "PAM services: " + ", ".join(facts.face_pam),
            "Disable the integration or enroll a face in FaceLock management.", "face")
    if facts.fingerprint_pam and facts.versions is not None and "libpam-fprintd" not in facts.versions:
        add("Inconsistent authentication configuration", "common-auth names a fingerprint module that is not installed.",
            "pam_fprintd.so is referenced.", "Reinstall fingerprint support from setup.", "setup")
    for source, pattern, title, cause, advice, action in LOG_RULES:
        # A healthy daemon makes old FaceLock log lines historical.
        if source == "face" and facts.face_active == "active" and "TPM" in title:
            continue
        line = next((row for row in reversed(facts.logs.get(source, ())) if re.search(pattern, row, re.I)), None)
        if line:
            add(title, cause + " Seen in the log since startup, so it may already be resolved.",
                "Log entry: " + line[:300], advice, action)
    return tuple(problems)


def read_reboot(root=Path("/run")):
    try:
        if not (root / "reboot-required").exists():
            return ()
        try:
            names = (root / "reboot-required.pkgs").read_text().split()
        except FileNotFoundError:
            names = []
        return tuple(sorted(set(names))) or ("the system",)
    except OSError:
        return None


def pam_state(service, module):
    from . import pam
    from .model import State

    state = pam.inspect(service, module_labels={module: module}).state
    return True if state == State.CONFIGURED else None if state in {State.UNKNOWN, State.MISSING} else False


def collect_facts(quick=False):
    """Gather facts without activating services, streaming cameras or changing anything."""
    from . import broadcom, hardware, logs, reader_status, services
    from .compatibility import classify_readers, video_inventory
    from .face_management import SERVICES, local_count
    from .model import State
    from .recovery import SetupJournal, inspect_host, reconcile
    from .setup_plan import HELPER

    rows = services.packages((*services.PACKAGES, "biometric-manager"))
    versions = None if any(r.state == State.UNKNOWN for r in rows) else {
        r.title: r.detail for r in rows if r.state == State.INSTALLED}

    def active(unit):
        return {State.ACTIVE: "active", State.INACTIVE: "inactive", State.IDLE: "inactive",
                State.FAILED: "failed"}.get(services.systemd(unit)[0].state)

    face_active = active(services.FACE_UNIT)
    face_bus = None
    if face_active == "active":
        result = services.query("/usr/bin/systemctl", "show", services.FACE_UNIT, "-p", "MainPID", "--value")
        face_bus = services.facelock_owner_matches(result.stdout.strip())
    reader_row = services.bus_findings()[-1]
    readers = None
    if match := re.match(r"(\d+) exposed", reader_row.detail):
        readers = int(match[1])
    try:
        usb = hardware.usb_devices(Path("/sys/bus/usb/devices"))
    except OSError:
        usb = {}
    cameras = video_inventory()
    tpm_state = hardware.tpm(Path("/sys/class/tpm")).state
    try:
        with open("/etc/facelock/config.toml", "rb") as file:
            tpm_configured = tomllib.load(file).get("encryption", {}).get("method") == "tpm"
    except (OSError, ValueError):
        tpm_configured = None
    states = {name: pam_state(name, "pam_facelock.so") for name in SERVICES}
    configured = tuple(name for name, value in states.items() if value)
    face_pam = None if not configured and states["sudo"] is None else configured
    unsafe = tuple(name for name in configured if pam_layout.analyze(name).state == "unsafe"
                   or (name != "polkit-1" and pam_layout.analyze(name).state == "blocked"))
    models, dpkg_issue, detail, fix, interrupted = (), None, "", False, ""
    try:
        if quick:  # The overview skips model hashing and journals.
            raise ValueError("quick")
        journal = SetupJournal()
        host = inspect_host()
        pending = reconcile(journal.load(), host)
        models, dpkg_issue = host.models, host.package_issue
        detail, fix = host.daemon_detail, host.daemon_fix
        interrupted = pending.detail if pending and not detail and not dpkg_issue else ""
    except (OSError, ValueError):
        pass
    helper_ready = all(Path(path).is_file() for path in (
        HELPER, "/usr/bin/pkexec", "/usr/share/polkit-1/actions/io.github.biometric_manager.policy"))
    return Facts(
        versions=versions, face_active=face_active, face_bus=face_bus,
        fprint_state=active(services.FPRINT_UNIT), fprint_activatable=reader_status.activatable(), readers=readers,
        reader_hardware=tuple(f"{r.name} ({r.usb_id})" for r in classify_readers(usb, broadcom.PLUGIN.is_file())),
        broadcom_plugin=broadcom.PLUGIN.is_file(),
        cameras=tuple(c.path for c in cameras if c.supports_ir_setup),
        tpm=True if tpm_state == State.DETECTED else False if tpm_state in {State.MISSING, State.UNSUPPORTED} else None,
        tpm_configured=tpm_configured,
        face_profiles=local_count() if versions and "facelock" in versions else None,
        face_pam=face_pam, fingerprint_pam=pam_state("common-auth", "pam_fprintd.so"),
        password_pam=pam_state("common-auth", "pam_unix.so"),
        keyring_locked=keyring.locked(), reboot=read_reboot(), models=models, dpkg_issue=dpkg_issue,
        face_unsafe=unsafe, helper_ready=helper_ready or not os.path.lexists(HELPER),
        daemon_detail=detail, daemon_fix=fix, interrupted=interrupted,
        logs={} if quick else logs.collect_logs())
