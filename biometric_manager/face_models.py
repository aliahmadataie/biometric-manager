"""Verified prefetch of the standard assets from FaceLock v0.3.0."""

import hashlib
from pathlib import Path
import os
import stat
import shutil

from .transfers import (DownloadFailed, Monitor, OperationError, Transfer, check_cancel,
                        download, phase)

ASSETS = "https://github.com/tyvsmith/facelock/releases/download/assets/"
MODEL_DIR = Path("/var/lib/facelock/models")
# The InsightFace weights are limited to non-commercial research use, and no permission covers
# fetching them for desktop sign-in. Public builds only verify files the user supplied.
AUTOMATIC_DOWNLOAD = False
NOT_SUPPLIED = ("Automatic face model download is disabled for licensing reasons. Review the model terms, "
                "then add the files yourself as described in docs/THIRD_PARTY.md. Missing: ")
# Sizes from upstream release assets. SHA-256 also pinned by the v0.3.0 manifest.
MODELS = (
    ("scrfd_2.5g", "scrfd_2.5g_bnkps.onnx", 3290207,
     "bc24bb349491481c3ca793cf89306723162c280cb284c5a5e49df3760bf5c2ce"),
    ("arcface_r50", "w600k_r50.onnx", 174383860,
     "4c06341c33c2ca1f86781dab0e829f88ad5b64be9fba56e56bc9ebdefc619e43"),
)


def matches(path, size, digest):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OperationError("A FaceLock model path is not a regular file.")
        return info.st_size == size and hashlib.file_digest(file, "sha256").hexdigest() == digest


def prefetch(env, directory=MODEL_DIR):
    for path in (directory.parent, directory):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise OperationError("FaceLock model directory ownership or permissions are unsafe.")
    files = tuple(Transfer(name, total, ()) for name, _, total, _ in MODELS)
    monitor = Monitor(files)
    phase("verification", "Checking existing FaceLock model checksums.")
    pending = []
    for item, (_, filename, size, digest) in zip(files, MODELS):
        if matches(directory / filename, size, digest):
            monitor.verified(item, size)
        else:
            pending.append((item, filename, size, digest))
    if pending and not AUTOMATIC_DOWNLOAD:
        raise OperationError(NOT_SUPPLIED + ", ".join(filename for _, filename, _, _ in pending))
    for item, filename, size, digest in pending:
        check_cancel()
        fetch_model(env, directory, monitor, item, filename, size, digest)
    check_cancel()


def fetch_model(env, directory, monitor, item, filename, size, digest):
    dest = directory / filename
    partial = directory / (".biometric-manager-" + filename + ".part")
    legacy = dest.with_suffix(".tmp")
    new = not os.path.lexists(partial)
    fd = os.open(partial, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+b") as file:
        require_private_partial(os.fstat(file.fileno()))
        if new:
            reuse_legacy(legacy, file, size)
        offset = os.fstat(file.fileno()).st_size
        if offset > size or (offset == size and not matches(partial, size, digest)):
            file.truncate(0)
            offset = 0
        transfer = Transfer(item.name, size, (partial,))
        if offset < size:
            phase("download", f"{'Resuming' if offset else 'Downloading'} {item.name} from FaceLock upstream.")
            args = ("/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "30",
                    "--max-filesize", str(size), "--output", str(partial))
            try:
                resume = ("--continue-at", "-") if offset else ()
                download((*args, *resume, ASSETS + filename), monitor, (transfer,), env=env)
            except DownloadFailed as exc:
                if not offset or exc.code not in {33, 36}:
                    raise
                file.truncate(0)
                phase("download", f"The server declined resume. Downloading {item.name} from the start.")
                download((*args, ASSETS + filename), monitor, (transfer,), env=env)
        phase("verification", f"Verifying {item.name} against the FaceLock SHA-256 manifest.")
        if not matches(partial, size, digest):
            # Keep an empty private placeholder so retries do not re-import a bad legacy prefix.
            file.truncate(0)
            raise OperationError(f"{item.name} failed size or SHA-256 verification. Retry to fetch a fresh copy.")
        os.fchmod(file.fileno(), 0o644)
        os.fsync(file.fileno())
        os.replace(partial, dest)
    monitor.verified(item, size)


def require_private_partial(info):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022:
        raise OperationError("The model partial file has unsafe ownership or permissions.")


def reuse_legacy(legacy, target, size):
    try:
        fd = os.open(legacy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require_private_partial(info)
        if 0 < info.st_size <= size:
            shutil.copyfileobj(source, target, length=1024 * 1024)
            target.flush()
