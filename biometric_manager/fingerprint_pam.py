"""Ubuntu's shared fingerprint PAM profile, with bounded backup and rollback."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .fingerprint import has_profiles
from .transfers import OperationError, event

PAM_DIR = Path("/etc/pam.d")
PROFILE = Path("/usr/share/pam-configs/fprintd")
STATE = Path("/var/lib/biometric-manager")
MANAGED = ("common-auth", "common-account", "common-password", "common-session",
           "common-session-noninteractive")


def snapshot():
    data = {}
    for name in MANAGED:
        fd = os.open(PAM_DIR / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_size > 65536:
                raise OperationError(f"Unsafe or oversized PAM configuration: {name}.")
            data[name] = file.read(65537)
    return data


def fingerprint_rule(data):
    return any(b"pam_fprintd.so" in line.split(b"#", 1)[0].split()
               for line in data.splitlines())


def retained_rules(data):
    # pam-auth-update renumbers branch offsets when it inserts a primary rule, and
    # adds try_first_pass to pam_unix once another primary module precedes it.
    # Preserve the order, module paths, and every other control and option.
    rules = []
    for raw in data.splitlines():
        words = raw.split(b"#", 1)[0].split()
        if not words or fingerprint_rule(b" ".join(words)):
            continue
        if b"pam_unix.so" in words:
            words = [word for word in words if word != b"try_first_pass"]
        rules.append(re.sub(rb"(?<=success=)[0-9]+", b"<jump>", b" ".join(words)))
    return tuple(rules)


def preserved(before, after):
    return (all(before[name] == after[name] for name in MANAGED[1:]) and
            retained_rules(before["common-auth"]) == retained_rules(after["common-auth"]))


def digests(data):
    return {name: hashlib.sha256(value).hexdigest() for name, value in data.items()}


def save(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        tmp = Path(file.name)
        try:
            json.dump(data, file)
            file.flush()
            os.fsync(file.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def profile_command(enabled, run):
    run("/usr/sbin/pam-auth-update", "--enable" if enabled else "--disable", "fprintd", timeout=30)


def update(action, username, run):
    profile = PROFILE.read_bytes()
    if (b"Default: no" not in profile.splitlines() or b"pam_fprintd.so" not in profile
            or re.search(rb"(?m)^(Account|Password|Session)(?:-|:)", profile)):
        raise OperationError("Ubuntu’s installed fingerprint PAM profile is missing or differs from the supported auth-only profile.")
    before = snapshot()
    initial = fingerprint_rule(before["common-auth"])
    if b"pam_unix.so" not in b" ".join(retained_rules(before["common-auth"])):
        raise OperationError("The shared PAM stack does not expose a recognized password rule. Administrator review is required.")
    STATE.mkdir(mode=0o700, exist_ok=True)
    metadata = STATE.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid or metadata.st_mode & 0o077:
        raise OperationError("PAM backup directory has unsafe permissions.")
    checkpoint = STATE / "fingerprint-pam.json"
    pending = STATE / "fingerprint-pam-pending.json"
    if pending.exists():
        previous = json.loads(pending.read_text())
        previous_bytes = {name: base64.b64decode(value) for name, value in previous["before"].items()}
        if digests(previous_bytes) != digests(before):
            raise OperationError("An interrupted PAM operation left changed files. Review the protected backup before retrying.")
        pending.unlink()
    if action == "rollback":
        try:
            record = json.loads(checkpoint.read_text())
        except FileNotFoundError as exc:
            raise OperationError("No previous verified fingerprint PAM change is available to roll back.") from exc
        if record.get("after") != digests(before):
            raise OperationError("PAM changed since the saved operation. Review the backup before restoring.")
        desired = record["enabled_before"]
    else:
        desired = action == "enable"
    if initial == desired:
        event("fingerprint-pam", enabled=initial, detail="Shared fingerprint PAM already matches the requested state.")
        return
    if desired and not has_profiles(username):
        raise OperationError("Register a fingerprint on an available reader before enabling the shared PAM profile.")
    backup = {"enabled_before": initial, "before": {k: base64.b64encode(v).decode() for k, v in before.items()}}
    # Keep the last confirmed rollback and journal this attempt separately until verified.
    save(pending, backup)
    try:
        profile_command(desired, run)
        after = snapshot()
        if fingerprint_rule(after["common-auth"]) != desired or not preserved(before, after):
            raise OperationError("PAM did not apply only the requested fingerprint profile change. An administrator may have customized the shared stack.")
        backup["after"] = digests(after)
        save(checkpoint, backup)
    except (OSError, OperationError, subprocess.SubprocessError) as failure:
        try:
            if snapshot() != before:
                profile_command(initial, run)
                if snapshot() != before:
                    raise OperationError("The original PAM files differ after rollback.")
        except (OSError, OperationError, subprocess.SubprocessError) as rollback_failure:
            raise OperationError(
                f"{failure} PAM rollback could not be verified: {rollback_failure} "
                "Administrator review is required. The protected backup was retained."
            ) from rollback_failure
        pending.unlink()
        raise
    pending.unlink(missing_ok=True)
    event("fingerprint-pam", enabled=desired, detail="Verified shared PAM fingerprint profile and preserved the other rules.")
