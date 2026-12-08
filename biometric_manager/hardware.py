"""Read kernel device metadata without opening device nodes."""

import os
from pathlib import Path
import platform
import re

from .model import Finding, State


def attribute(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def host():
    try:
        release = platform.freedesktop_os_release()
    except (OSError, ValueError):
        release = {}
    version = release.get("PRETTY_NAME")
    target = release.get("ID") == "ubuntu" and release.get("VERSION_ID") == "26.04"
    yield Finding("Operating system", State.DETECTED if target else
                  State.UNSUPPORTED if version else State.UNKNOWN,
                  version or "OS release information is unavailable.")
    dmi = Path("/sys/class/dmi/id")
    model = " ".join(filter(None, (attribute(dmi / "sys_vendor"),
                                   attribute(dmi / "product_name"))))
    yield Finding("Computer", State.DETECTED if model else State.UNKNOWN,
                  model or "DMI model information is unavailable.")
    yield Finding("Kernel", State.DETECTED, f"{platform.release()} · {platform.machine()}")
    session = os.environ.get("XDG_SESSION_TYPE")
    desktop = os.environ.get("XDG_CURRENT_DESKTOP")
    yield Finding("Desktop session", State.DETECTED if session else State.UNKNOWN,
                  " · ".join(filter(None, (desktop, session))) or "Session metadata is unavailable.")


def usb_devices(root):
    devices = {}
    with os.scandir(root) as entries:
        for entry in entries:
            node = Path(entry.path)
            vendor = attribute(node / "idVendor")
            product = attribute(node / "idProduct")
            if vendor and product:
                devices[f"{vendor.lower()}:{product.lower()}"] = attribute(node / "product")
    return devices


def usb_reader(devices):
    if devices is None:
        return Finding("Broadcom ControlVault 3", State.UNKNOWN, "USB inventory is unavailable.")
    state = State.DETECTED if "0a5c:5843" in devices else State.MISSING
    return Finding("Broadcom ControlVault 3", state, "USB ID 0a5c:5843")


def tpm(root):
    try:
        chips = sorted(p for p in root.iterdir() if re.fullmatch(r"tpm\d+", p.name))
    except FileNotFoundError:
        chips = []
    except OSError:
        return Finding("TPM 2.0", State.UNKNOWN, "TPM inventory is unavailable.")
    if not chips:
        return Finding("TPM 2.0", State.MISSING, "No kernel TPM devices found.")
    versions = {chip.name: attribute(chip / "tpm_version_major") for chip in chips}
    state = (State.DETECTED if "2" in versions.values() else
             State.UNSUPPORTED if all(v == "1" for v in versions.values()) else State.UNKNOWN)
    detail = ", ".join(f"{name}: {version or 'unknown'}" for name, version in versions.items())
    return Finding("TPM 2.0", state, f"Kernel-reported major version · {detail}")
