"""Client side of the face model import: local verification and streaming to the helper.

No GTK here. The chosen file is verified before authorization for a quick answer, and the
privileged helper verifies the received bytes again; no user-controlled path reaches root.
"""

import hashlib
import json
import os
import stat
import subprocess
from threading import Thread

from .face_models import MODELS
from .setup_plan import HELPER
from .transfers import PREFIX

CHUNK = 1024 * 1024
FILES = tuple(filename for _, filename, _, _ in MODELS)
EXPECTED = {filename: (size, digest) for _, filename, size, digest in MODELS}
DESCRIPTIONS = {
    "scrfd_2.5g_bnkps.onnx": "Face detector (SCRFD 2.5G with landmarks). Finds faces in the camera image.",
    "w600k_r50.onnx": "Face recognition model (ArcFace R50, WebFace600K). Turns a face into the embedding "
                      "that FaceLock compares and stores.",
}
LINKS = (
    ("InsightFace model license", "https://github.com/deepinsight/insightface#license"),
    ("FaceLock model notice", "https://github.com/tyvsmith/facelock/blob/v0.3.0/models/NOTICE.md"),
    ("FaceLock model files (assets release)", "https://github.com/tyvsmith/facelock/releases/tag/assets"),
)
LICENSE_TEXT = (
    "Biometric Manager does not download, bundle or distribute these files. The InsightFace weights are "
    "published for non-commercial research use only, and FaceLock's own notice says it grants no permission "
    "for ordinary desktop sign-in. Read both terms and decide whether your use is allowed.\n\n"
    "Choosing a file or continuing setup does not give you a license. The app only checks that a file is "
    "byte-for-byte the one FaceLock expects."
)


def check_candidate(path, filename):
    """Return (ok, message) for a user-chosen file, without trusting its name."""
    size, digest = EXPECTED[filename]
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode):
                return False, "This is not a regular file."
            if info.st_size != size:
                return False, f"Wrong size: {info.st_size} bytes, expected {size}."
            actual = hashlib.file_digest(file, "sha256").hexdigest()
    except OSError as exc:
        return False, f"The file could not be read: {exc.strerror or exc}."
    if actual != digest:
        return False, "SHA-256 does not match the expected file, so it is not the model FaceLock needs."
    return True, "Size and SHA-256 verified."


def feed(stream, items, progress, cancel):
    """Write each file's exact byte count to the helper, then close the stream."""
    total = sum(size for _, size in items)
    sent = 0
    try:
        for path, size in items:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as file:
                remaining = size
                while remaining and not cancel.is_set():
                    chunk = file.read(min(remaining, CHUNK))
                    if not chunk:
                        return
                    stream.write(chunk)
                    remaining -= len(chunk)
                    sent += len(chunk)
                    progress(sent, total)
            if cancel.is_set():
                return
        stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except (BrokenPipeError, OSError, ValueError):
            pass


def command(filenames):
    return ("/usr/bin/pkexec", "--disable-internal-agent", HELPER, "import-face-models", *filenames)


def run_import(selection, log, cancel, progress):
    """selection: ordered (filename, path) pairs. Returns the helper's exit code."""
    items = [(path, EXPECTED[filename][0]) for filename, path in selection]
    with subprocess.Popen(command([filename for filename, _ in selection]), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                          start_new_session=True) as child:
        writer = Thread(target=feed, args=(child.stdin.buffer, items, progress, cancel), daemon=True)
        writer.start()
        for line in child.stdout:
            log(line.rstrip())
        code = child.wait()
        cancel.set()
        writer.join(5)
        return code


def stage_detail(line):
    """The helper's stage text, or None for a normal log line."""
    if line.startswith(PREFIX):
        try:
            data = json.loads(line[len(PREFIX):])
            if data.get("kind") == "stage":
                return str(data["detail"])
        except (ValueError, KeyError, TypeError):
            pass
    return None
