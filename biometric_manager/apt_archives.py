"""Locate and verify APT archives in private transaction storage."""

import hashlib
import os
from pathlib import Path
import re
import stat
from urllib.parse import unquote, urlsplit

from .transfers import OperationError, file_bytes


class ArchiveError(OperationError):
    pass


def sha256(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ArchiveError("APT archive is not a regular file.")
        return hashlib.file_digest(file, "sha256").hexdigest()


def local_sources(arguments):
    return {Path(arg): (file_bytes(Path(arg)), sha256(Path(arg))) for arg in arguments
            if arg.startswith("/") and arg.endswith(".deb")}


def resolve(archive, directory, approved):
    item = archive.transfer
    if archive.uri.startswith("file:"):
        uri = urlsplit(archive.uri)
        path = Path(unquote(uri.path))
        expected = approved.get(path) if not uri.netloc else None
        if (expected is None or expected[0] != item.total or file_bytes(path) != expected[0] or
                sha256(path) != expected[1]):
            raise ArchiveError(f"Local APT input for {item.name} was missing, changed, or not approved.")
        return path
    if not item.total or not re.fullmatch(r"[a-f0-9]{64}", archive.sha256 or ""):
        raise ArchiveError(f"APT did not provide an authenticated size and SHA-256 for {item.name}.")
    expected = tuple(path for path in item.paths if path.parent == directory)
    candidates = dict.fromkeys((*expected, *sorted(directory.glob("*.deb"))))
    bad_hash = False
    for path in candidates:
        if file_bytes(path) == item.total:
            if sha256(path) == archive.sha256:
                return path
            bad_hash = True
    if bad_hash:
        raise ArchiveError(f"APT archive SHA-256 mismatch for {item.name}. Retry to acquire a clean copy.")
    if any(file_bytes(path) is not None for path in item.paths):
        raise ArchiveError(f"Only an incomplete archive remained for {item.name}. Retry the download.")
    raise ArchiveError(f"APT reported success, but {item.name} was missing from transaction storage. Retry; "
                       "if it recurs, check free space and APT cleanup hooks.")
