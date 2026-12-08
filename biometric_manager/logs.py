"""Read relevant local logs and remove personal or secret-looking content."""

import os
from pathlib import Path
import pwd
import re
import socket
import subprocess

SOURCES = {
    "face": ("FaceLock", ("/usr/bin/journalctl", "--no-pager", "-b", "-n", "200", "-o", "short",
                          "-u", "facelock-daemon.service")),
    "fprint": ("fprintd", ("/usr/bin/journalctl", "--no-pager", "-b", "-n", "200", "-o", "short",
                           "-u", "fprintd.service")),
    "polkit": ("Authorization", ("/usr/bin/journalctl", "--no-pager", "-b", "-n", "100", "-o", "short",
                                 "-u", "polkit.service")),
}
APT_TERMS = Path("/var/log/apt/term.log")
SECRET = re.compile(r"(?i)\b(password|passwd|passphrase|secret|token|key|embedding|template)\b(\s*[=:]\s*)\S+")


def collect_logs():
    """Logs the desktop user may already read. Unreadable sources are empty."""
    result = {}
    for key, (_, command) in SOURCES.items():
        try:
            run = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=6,
                                 stdin=subprocess.DEVNULL)
            text = run.stdout if run.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            text = ""
        result[key] = tuple(line[:1000] for line in text.splitlines()
                            if not line.startswith("-- ") and (key != "polkit" or "biometric" in line.lower()))
    try:
        with APT_TERMS.open("rb") as file:
            file.seek(max(0, os.fstat(file.fileno()).st_size - 32768))
            text = file.read().decode(errors="replace")
    except OSError:
        text = ""
    result["apt"] = tuple(line[:1000] for line in text.splitlines()
                          if line.startswith(("E: ", "dpkg: error", "dpkg: warning")))
    return result


def identities():
    names = set()
    try:
        account = pwd.getpwuid(os.getuid())
        names.update({account.pw_name, account.pw_gecos.split(",")[0]})
    except KeyError:
        pass
    try:
        names.update(p.pw_name for p in pwd.getpwall() if p.pw_uid >= 1000 and p.pw_name != "nobody")
    except OSError:
        pass
    names.add(socket.gethostname())
    return tuple(sorted((name for name in names if len(name) > 1), key=len, reverse=True))


def sanitize(text, names=None):
    names = identities() if names is None else names
    # The journal's short format carries the host name in its fourth column.
    text = re.sub(r"(?m)^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ ", r"\1 <host> ", text)
    text = SECRET.sub(r"\1\2<redacted>", text)
    text = re.sub(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", "<redacted key>", text, flags=re.S)
    text = re.sub(r"/home/[^/\s'\"]+", "/home/<user>", text)
    text = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "<email>", text)
    text = re.sub(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b", "<mac>", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<address>", text)
    text = re.sub(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}\b", "<address>", text)
    text = re.sub(r"\b[0-9a-fA-F]{24,}\b", "<hex>", text)
    text = re.sub(r"(?<![\w/])[A-Za-z0-9+]{40,}={0,2}(?![\w/])", "<data>", text)
    text = re.sub(r"(?i)\b(user(?:name)?|label|serial|for user)([=: ]+)(\"[^\"]*\"|'[^']*'|[^\s,;)]+)",
                  r"\1\2<redacted>", text)
    for name in names:
        text = re.sub(rf"(?i)(?<![\w-]){re.escape(name)}(?![\w-])", "<redacted>", text)
    return text


def filter_lines(lines, query):
    needle = query.casefold()
    return tuple(line for line in lines if needle in line.casefold())


def report(version, items, problems, logs, names=None):
    """A plain-text report built from health results and log tails only."""
    lines = [f"Biometric Manager {version} diagnostic report", "", "Health"]
    lines += [f"- {item.title}: {item.level}. {item.detail}" for item in items]
    lines += ["", "Recognized problems"]
    lines += [f"- {p.title}: {p.cause} Evidence: {p.evidence}" for p in problems] or ["- None recognized."]
    for key, rows in logs.items():
        lines += ["", f"Log: {key} (last {min(len(rows), 60)} lines)", *rows[-60:]]
    return sanitize("\n".join(lines) + "\n", names)
