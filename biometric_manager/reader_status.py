"""fprintd on-demand evidence and the last explicitly verified reader result."""

from datetime import datetime
import json
import os
from pathlib import Path
import tempfile

ACTIVATION = Path("/usr/share/dbus-1/system-services/net.reactivated.Fprint.service")


def activatable(path=ACTIVATION):
    return path.is_file()


def store():
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return state / "biometric-manager/reader.json"


def save(readers, path=None, now=None):
    """Record a completed, explicit reader check. Never call this for passive probes."""
    write([(r.name, len(r.fingers)) for r in readers], path, now)


def update(reader, path=None, now=None):
    """Record the verified result of an enrollment or deletion, keeping other readers' last results."""
    current = load(path)
    rows = [(name, count) for name, count in current["readers"]] if current else []
    entry = (reader.name[:120], len(reader.fingers))
    rows = [entry if name == entry[0] else (name, count) for name, count in rows]
    if entry not in rows:
        rows.append(entry)
    write(rows, path, now)


def write(rows, path=None, now=None):
    path = path or store()
    data = {"time": (now or datetime.now()).isoformat(timespec="minutes"),
            "readers": [{"name": name[:120], "fingers": count} for name, count in rows]}
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
            json.dump(data, file)
        os.replace(file.name, path)
    except OSError:
        pass


def load(path=None):
    try:
        data = json.loads((path or store()).read_text())
        return {"time": datetime.fromisoformat(data["time"]).strftime("%Y-%m-%d %H:%M"),
                "readers": [(str(r["name"]), int(r["fingers"])) for r in data["readers"]]}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def describe(record):
    if record is None:
        return "No reader check has been recorded."
    if not record["readers"]:
        return f"{record['time']}: fprintd exposed no reader."
    return f"{record['time']}: " + ", ".join(f"{name}, {count} finger(s)" for name, count in record["readers"])
