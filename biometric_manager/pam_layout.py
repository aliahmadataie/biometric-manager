"""Where FaceLock's `sufficient` rule may sit in a service's auth stack.

A successful `sufficient` rule ends the auth stack unless an earlier `required` rule already
failed. Everything below it is skipped, so it belongs after every mandatory check and directly
before the password stack. Anything unrecognized below that point blocks activation.
"""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import tempfile

from .transfers import OperationError

ROOT = Path("/etc/pam.d")
BACKUPS = Path("/var/lib/biometric-manager/pam-backups")
MODULE = "pam_facelock.so"
LINE = "auth      sufficient pam_facelock.so\n"
BOUNDARY = "common-auth"
# Password and fingerprint modules that a face match is meant to replace. pam_cap only sets
# capabilities and is skipped by FaceLock's own placement too.
REPLACEABLE = {"pam_unix.so", "pam_sss.so", "pam_deny.so", "pam_permit.so", "pam_cap.so", "pam_fprintd.so",
               "pam_gnome_keyring.so", "pam_ecryptfs.so"}
RULE = re.compile(r"^-?auth\s+(\[[^\]]*\]|\S+)\s+(\S+)(.*)$", re.IGNORECASE)


@dataclass(frozen=True)
class Analysis:
    state: str  # "absent", "safe", "unsafe" or "blocked"
    reason: str = ""
    present: bool = False
    upstream_safe: bool = False  # FaceLock's own top-of-stack insertion skips no check


def rules(text):
    """(first physical line, kind, control, module or target) for auth rules and includes."""
    lines = text.splitlines(keepends=True)
    index = 0
    while index < len(lines):
        start, logical = index, lines[index].rstrip("\r\n")
        while logical.endswith("\\") and index + 1 < len(lines):
            index += 1
            logical = logical[:-1] + " " + lines[index].rstrip("\r\n")
        index += 1
        logical = logical.split("#", 1)[0].strip()
        fields = logical.split()
        if not fields:
            continue
        if fields[0] == "@include":
            yield start, "include", "", fields[1] if len(fields) == 2 else ""
        elif fields[0].lower().lstrip("-") == "auth":
            match = RULE.match(logical)
            if not match:
                yield start, "invalid", "", ""
            elif match[1].lower() in {"include", "substack"}:
                yield start, "include", "", match[2]
            else:
                yield start, "rule", match[1].lower(), Path(match[2]).name


def expand(entry, root, seen=()):
    """Resolve an include into (control, module) pairs. Unreadable or looping input raises."""
    _, kind, control, name = entry
    if kind == "rule":
        return [(control, name)]
    if kind != "include" or not re.fullmatch(r"[A-Za-z0-9_-]+", name) or name in seen:
        raise ValueError("unresolved rule")
    return [pair for child in rules((root / name).read_text()) for pair in expand(child, root, (*seen, name))]


def analyze(service, root=None):
    root = root or ROOT
    try:
        entries = list(rules((root / service).read_text()))
        face = [e for e in entries if e[1] == "rule" and e[3] == MODULE]
        present = bool(face)

        def blocked(reason):
            return Analysis("blocked", reason, present)

        boundary = [i for i, e in enumerate(entries) if e[1] == "include" and e[3] == BOUNDARY]
        if len(boundary) != 1:
            return blocked(f"The service does not include {BOUNDARY} exactly once.")
        if len(face) > 1 or any(e[2] != "sufficient" for e in face):
            return blocked("The FaceLock rule is duplicated or was edited by hand.")
        before = [e for e in entries[:boundary[0]] if e not in face]
        preceding = [pair for e in before for pair in expand(e, root)]
        if any(module == MODULE for _, module in preceding):
            return blocked("FaceLock is inherited from an included file.")
        if any(re.search(r"=\s*\d", control) for control, _ in preceding):
            return blocked("An earlier rule jumps by line count, which an added rule would change.")
        unknown = sorted({m for _, m in expand(entries[boundary[0]], root)} - REPLACEABLE)
        if unknown:
            return blocked(f"{BOUNDARY} has checks a face match would skip: {', '.join(unknown)}.")
        for control, module in (pair for e in entries[boundary[0] + 1:] if e not in face
                                for pair in expand(e, root)):
            if (control, module) != ("optional", "pam_gnome_keyring.so"):
                return blocked(f"A face match would skip the later rule for {module}.")
        upstream = not before
        if not present:
            return Analysis("absent", upstream_safe=upstream)
        position = entries.index(face[0])
        # Safe when nothing but the password stack and what follows it comes after FaceLock.
        if position == boundary[0] - 1:
            return Analysis("safe", present=True, upstream_safe=upstream)
        return Analysis("unsafe", "A face match skips checks that must run first." if position < boundary[0]
                        else "The FaceLock rule is below the password stack.", True, upstream)
    except (OSError, UnicodeError, ValueError):
        return Analysis("blocked", "The PAM rules could not be read completely.")


def placed(text):
    """The text with exactly one FaceLock rule directly before the password stack."""
    lines = text.splitlines(keepends=True)
    drop = {e[0] for e in rules(text) if e[1] == "rule" and e[3] == MODULE}
    if any(lines[i].rstrip("\r\n").endswith("\\") for i in drop):
        raise OperationError("A continued FaceLock rule needs administrator review.")
    kept = "".join(line for i, line in enumerate(lines) if i not in drop)
    target = next(e[0] for e in rules(kept) if e[1] == "include" and e[3] == BOUNDARY)
    lines = kept.splitlines(keepends=True)
    lines.insert(target, LINE)
    return "".join(lines)


def read(service):
    try:
        return (ROOT / service).read_bytes()
    except OSError:
        return None


def write(service, content):
    """Atomically replace a root-owned service file, keeping its mode and owner."""
    path = ROOT / service
    status = os.lstat(path)
    if path.is_symlink():
        raise OperationError(f"{path} is a link and needs administrator review.")
    with tempfile.NamedTemporaryFile(dir=ROOT, prefix=".biometric-manager-", delete=False) as file:
        try:
            file.write(content)
            os.fchmod(file.fileno(), status.st_mode & 0o7777)
            os.fchown(file.fileno(), status.st_uid, status.st_gid)
            file.flush()
            os.fsync(file.fileno())
            os.replace(file.name, path)
        finally:
            if os.path.exists(file.name):
                os.unlink(file.name)


def backup(service, content):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = BACKUPS / f"{service}.{hashlib.sha256(content).hexdigest()[:16]}"
    if not target.exists():
        with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(content)
    return target


def reposition(service):
    original = (ROOT / service).read_bytes()
    backup(service, original)
    write(service, placed(original.decode()).encode())
    if analyze(service).state != "safe":
        write(service, original)
        raise OperationError(f"The new {service} layout could not be verified. The file was restored.")
