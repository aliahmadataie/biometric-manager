"""Reuse of FaceLock data kept by package removal. Nothing here writes or deletes."""

import hashlib
import os
from pathlib import Path
import stat
import tomllib

from . import face_settings
from .face_models import MODELS
from .setup_plan import FACE_VERSION
from .transfers import OperationError

ROOT = Path("/")
DROP_NAME = "60-biometric-manager-tss.conf"
DROP_CONTENT = b"[Service]\nSupplementaryGroups=tss\n"
DEFAULT_PATHS = {
    ("storage", "db_path"): "/var/lib/facelock/facelock.db",
    ("encryption", "sealed_key_path"): "/etc/facelock/encryption.key.sealed",
    ("encryption", "key_path"): "/etc/facelock/encryption.key",
    ("daemon", "model_dir"): "/var/lib/facelock/models",
}
CONFIG = "etc/facelock/config.toml"
SEALED = "etc/facelock/encryption.key.sealed"
DATABASE = "var/lib/facelock/facelock.db"
ENROLLED = (SEALED, DATABASE, "etc/facelock/encryption.key")


def has_enrollment_data(root=ROOT):
    """Keys or a template database. Empty directories and models alone do not count."""
    return any(os.path.lexists(root / name) for name in ENROLLED)


def trusted(path, directory=False, private=False, owner=0):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != owner or info.st_mode & (0o077 if private else 0o022):
        raise OperationError(f"Retained data was kept, but {path} has an unexpected type, owner or permissions.")


def check(recorded_version, root=ROOT, owner=0):
    """Decide how a reinstall may treat what is on disk. Call as root.

    Returns "fresh" when there are no keys or templates, or "reuse" when they are
    compatible with the reviewed release. Raises without changing anything otherwise.
    """
    if os.path.lexists(root / "etc/systemd/system/facelock-daemon.service"):
        raise OperationError("A local facelock-daemon.service unit exists. Review it before reinstalling.")
    drop_dir = root / "etc/systemd/system/facelock-daemon.service.d"
    if os.path.lexists(drop_dir):
        trusted(drop_dir, directory=True, owner=owner)
        for entry in drop_dir.iterdir():
            if entry.name != DROP_NAME or entry.is_symlink() or entry.read_bytes() != DROP_CONTENT:
                raise OperationError("An unrecognized FaceLock service override exists. Review it before reinstalling.")
    if recorded_version and recorded_version != FACE_VERSION:
        raise OperationError(f"The retained data belongs to FaceLock {recorded_version}, which differs from the "
                             f"reviewed {FACE_VERSION}. The data was kept and nothing was installed.")
    if not has_enrollment_data(root):
        if recorded_version and not os.path.lexists(root / CONFIG):
            raise OperationError("The FaceLock configuration was deleted while the package record remains. "
                                 "Restore /etc/facelock/config.toml before reinstalling.")
        return "fresh"
    for name in ("etc/facelock", "var/lib/facelock"):
        if os.path.lexists(root / name):
            trusted(root / name, directory=True, owner=owner)
    if not os.path.lexists(root / CONFIG) or not os.path.lexists(root / SEALED):
        raise OperationError("Retained data is incomplete: the configuration or TPM-sealed key is missing. "
                             "It was kept. Restore the missing file before reinstalling.")
    trusted(root / CONFIG, owner=owner)
    trusted(root / SEALED, private=True, owner=owner)
    if os.path.lexists(root / DATABASE):
        trusted(root / DATABASE, private=True, owner=owner)
    config = tomllib.loads((root / CONFIG).read_text())
    if not face_settings.secure(config):
        raise OperationError("The retained configuration does not require TPM encryption, infrared and frame "
                             "variance. It was kept for review.")
    for (section, key), default in DEFAULT_PATHS.items():
        if config.get(section, {}).get(key, default) != default:
            raise OperationError(f"The retained configuration uses a custom {section}.{key}. Review it manually.")
    return "reuse"


def uses_standard_models(config):
    recognition = config.get("recognition", {})
    return (recognition.get("detector_model", MODELS[0][1]) == MODELS[0][1] and
            recognition.get("embedder_model", MODELS[1][1]) == MODELS[1][1])


def fingerprints(root=ROOT):
    """Digests used to confirm installation left the retained files unchanged."""
    result = {}
    for name in (CONFIG, SEALED, DATABASE):
        try:
            result[name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
        except FileNotFoundError:
            result[name] = None
    return result
