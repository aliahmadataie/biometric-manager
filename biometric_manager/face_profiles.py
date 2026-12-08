"""The face profile count this user can know without authorization.

FaceLock's own enrollment marker is only rewritten by its CLI and at daemon start, so it can be missing
or behind after enrolling through the daemon. The authorized operations return the verified profile list;
that count is remembered here, tied to the current sealed key, and used whenever it is newer than the marker.
"""

from datetime import datetime
import json
import os
from pathlib import Path
import pwd
import tempfile

ENROLLED = Path("/var/lib/facelock/enrolled")
SEALED_KEY = Path("/etc/facelock/encryption.key.sealed")


def store():
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return state / "biometric-manager/face-profiles.json"


def key_stamp(key=SEALED_KEY):
    try:
        return os.lstat(key).st_mtime_ns
    except OSError:
        return None


def save(count, path=None, now=None, stamp=None):
    """Remember a count the daemon just verified through an authorized operation."""
    if type(count) is not int or count < 0:
        return
    path = path or store()
    data = {"count": count, "time": (now or datetime.now()).timestamp(),
            "key": key_stamp() if stamp is None else stamp}
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
            json.dump(data, file)
        os.replace(file.name, path)
    except OSError:
        pass


def remembered(path=None, stamp=None):
    """(count, saved_at) for the current key, or None when nothing trustworthy is remembered."""
    try:
        data = json.loads((path or store()).read_text())
        count, saved, key = data["count"], float(data["time"]), data["key"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    current = key_stamp() if stamp is None else stamp
    if type(count) is not int or count < 0 or current is None or key != current:
        return None
    return count, saved


def marker(user=None, directory=None):
    """(count, modified_at) from FaceLock's marker; (None, None) if absent or unreadable."""
    user = user or pwd.getpwuid(os.getuid()).pw_name
    path = (directory or ENROLLED) / user
    try:
        data = json.loads(path.read_text())
        count = data["models"]
        if type(count) is int and count >= 0:
            return count, path.stat().st_mtime
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None, None


def count(user=None, directory=None, path=None, stamp=None):
    """The newest trustworthy profile count, or None when it is not known. Never guesses zero."""
    marked, marked_at = marker(user, directory)
    known = remembered(path, stamp)
    if known and (marked is None or known[1] > marked_at):
        return known[0]
    return marked
