"""Byte-based transfer monitoring shared by the privileged download paths."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import select
import shlex
import signal
import stat
import subprocess
import time
from threading import Lock, Thread
from urllib.parse import unquote

PREFIX = "@biometric-manager "
SLOW_AFTER = 10
INACTIVE_AFTER = 60
CLIENT_PIPE = False
OUTPUT_LOCK = Lock()


class OperationError(Exception):
    pass


class DownloadCancelled(OperationError):
    pass


def output(line):
    with OUTPUT_LOCK:
        try:
            print(line, flush=True)
        except BrokenPipeError:
            # A disconnected desktop must not send SIGPIPE into dpkg or configuration.
            with open(os.devnull, "w") as sink:
                os.dup2(sink.fileno(), 1)


def output_reader(child, errors=None):
    def drain():
        with child.stdout:
            for line in child.stdout:
                line = line.rstrip()
                if errors is not None and line.startswith(("E:", "Err:", "dpkg: error")):
                    errors.append(line)
                output(line)
    thread = Thread(target=drain, daemon=True)
    thread.start()
    return thread


def event(kind, **fields):
    output(PREFIX + json.dumps({"kind": kind, **fields}, ensure_ascii=True))


def phase(name, detail):
    event("stage", name=name, detail=detail)


def check_cancel():
    try:
        if select.select([0], [], [], 0)[0]:
            request = os.read(0, 4096)
            if b"cancel\n" in request or (not request and CLIENT_PIPE):
                raise DownloadCancelled("Download paused. Resume Setup to continue from verified or resumable files.")
    except OSError:
        pass


@dataclass(frozen=True)
class Transfer:
    name: str
    total: int | None
    paths: tuple[Path, ...]


def file_bytes(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    return metadata.st_size if stat.S_ISREG(metadata.st_mode) else None


@dataclass(frozen=True)
class Archive:
    uri: str
    transfer: Transfer
    sha256: str | None


def apt_archive_plan(output, directory, partial=False):
    """APT's destination label and source URI describe two different paths."""
    files = {}
    for line in output.splitlines():
        if not line.startswith("'"):
            continue
        fields = shlex.split(line)
        if len(fields) < 3:
            continue
        uri, name, size, *hashes = fields
        if not name.endswith(".deb") or Path(name).name != name:
            continue
        paths = [directory / name]
        decoded = unquote(name)
        if decoded != name and Path(decoded).name == decoded:
            paths.append(directory / decoded)
        if partial:
            paths += [directory / "partial" / path.name for path in paths]
        checksum = next((value[7:].lower() for value in hashes if value.startswith("SHA256:")), None)
        files[name] = Archive(uri, Transfer(name, int(size) if size.isdecimal() and int(size) else None,
                                            tuple(paths)), checksum)
    return tuple(files.values())


def apt_transfers(output, directory, partial=False):
    return tuple(archive.transfer for archive in apt_archive_plan(output, directory, partial))


class Monitor:
    def __init__(self, files, clock=time.monotonic, emit=event):
        self.files = files
        self.clock = clock
        self.emit = emit
        self.complete = {}
        self.last_sizes = {}
        self.last_progress = clock()
        self.last_sample = self.last_progress
        self.observed = False

    def reset_activity(self, active=()):
        self.last_progress = self.last_sample = self.clock()
        self.last_sizes = {item.name: self.size(item) for item in active}
        self.observed = False

    @staticmethod
    def size(item):
        return max((file_bytes(path) or 0 for path in item.paths), default=0)

    def sample(self, active):
        now = self.clock()
        sizes = {item.name: self.size(item) for item in active}
        change = sum(max(0, value - self.last_sizes.get(name, 0)) for name, value in sizes.items())
        elapsed = now - self.last_sample
        if change:
            self.last_progress = now
            self.observed = True
        idle = now - self.last_progress
        speed = change / elapsed if change and elapsed > 0 else None
        self.last_sample, self.last_sizes = now, sizes
        current = next((name for name in reversed(sizes)
                        if sizes[name] and name not in self.complete and
                        next(item.total for item in active if item.name == name) != sizes[name]), None)
        if current is None:
            current = next((name for name in sizes if name not in self.complete), None)
        status = ("stalled" if idle >= SLOW_AFTER else "receiving" if change else
                  "waiting" if self.observed else "connecting")
        self.report(sizes, current, status, idle, speed)
        return idle

    def report(self, sizes, current, status, idle=0, speed=None):
        rows = []
        for item in self.files:
            downloaded = self.complete.get(item.name, sizes.get(item.name, 0))
            rows.append({"name": item.name, "bytes": downloaded, "total": item.total,
                         "status": "complete" if item.name in self.complete else
                         "transferred" if item.total and downloaded == item.total else
                         "current" if item.name == current else "pending"})
        total = sum(row["total"] for row in rows) if rows and all(row["total"] for row in rows) else None
        self.emit("progress", files=rows, current=current, status=status, idle=int(idle),
                  bytes=sum(row["bytes"] for row in rows), total=total, speed=speed)

    def verified(self, item, size):
        self.complete[item.name] = size
        self.report(self.last_sizes, None, "verified")


def stop_download(child):
    # The child has its own process group. Only download-only commands use this path.
    if child.poll() is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
        child.wait(timeout=3)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()


def download(args, monitor, active, *, env, cwd="/", cancel=check_cancel, interval=0.8,
             inactivity=INACTIVE_AFTER):
    """Run a cancellable download and sample the files it actually writes."""
    cancel()
    monitor.reset_activity(active)
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          start_new_session=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace") as child:
        reader = output_reader(child)
        try:
            while child.poll() is None:
                cancel()
                idle = monitor.sample(active)
                if idle >= inactivity:
                    raise OperationError(f"No download bytes written for {int(idle)} seconds. Check the connection and retry.")
                time.sleep(interval)
        except BaseException:
            stop_download(child)
            raise
        finally:
            reader.join(timeout=2)
        monitor.sample(active)
        if child.returncode:
            raise DownloadFailed(Path(args[0]).name, child.returncode)


class DownloadFailed(OperationError):
    def __init__(self, name, code):
        self.code = code
        super().__init__(f"{name} download failed (exit {code}). Check the operation log and retry.")
