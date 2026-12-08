"""Conservative compatibility evidence used by setup and diagnostics."""

from dataclasses import dataclass
import errno
import fcntl
import os
from pathlib import Path
import platform
import re
import struct
import subprocess

from .hardware import attribute, tpm, usb_devices
from .model import State

# These upstream IDs are also listed in Ubuntu's shipped libfprint hwdb.
# Unknown IDs are never assigned a driver. OEM drivers are tracked separately.
READERS = {
    "27c6:609c": ("Goodix MOC", None),
    "27c6:5840": ("Goodix MOC", None),
    "0a5c:5843": ("Broadcom ControlVault 3", "libfprint-2-tod1-broadcom"),
    "0a5c:5834": ("Broadcom ControlVault 2", "unsupported"),
}
CV3_PLUGIN = Path("/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-broadcom.so")
VIDEO_ROOT = Path("/sys/class/video4linux")
MONO_FORMATS = {"GREY", "Y10 ", "Y12 ", "Y14 ", "Y16 ", "Y8I ", "Y12I"}


@dataclass(frozen=True)
class Reader:
    usb_id: str
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class Camera:
    path: str
    name: str
    kind: str
    formats: tuple[str, ...] = ()

    @property
    def supports_ir_setup(self):
        return self.kind in {"IR candidate", "IR confirmed"}


def classify_readers(devices, cv3_plugin):
    readers = []
    for usb_id, product in sorted(devices.items()):
        if usb_id in READERS:
            name, driver = READERS[usb_id]
            if driver is None:
                status, detail = "Supported", "Ubuntu libfprint driver."
            elif driver == "unsupported":
                status, detail = "Unsupported", "No supported Ubuntu libfprint driver."
            elif cv3_plugin:
                status, detail = "Unknown", "Broadcom TOD plugin present. Verify reader exposure through fprintd."
            else:
                status, detail = "Driver available", "Reviewed signed PPA package for Ubuntu 26.04 amd64. Confirm support in fprintd after installation."
            readers.append(Reader(usb_id, name, status, detail))
        elif re.search(r"fingerprint|controlvault|biometric", product, re.I):
            readers.append(Reader(usb_id, product, "Unknown", "No matching driver in the compatibility registry."))
    return tuple(readers)


def v4l2_formats(device):
    # Linux videodev2.h ABI on Ubuntu amd64/arm64. Query metadata only.
    fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        caps = bytearray(104)
        fcntl.ioctl(fd, 0x80685600, caps)  # VIDIOC_QUERYCAP
        capabilities, device_caps = struct.unpack_from("=II", caps, 84)
        effective = device_caps if capabilities & 0x80000000 else capabilities
        types = [kind for flag, kind in ((0x1, 1), (0x1000, 9)) if effective & flag]
        formats = set()
        for kind in types:
            for index in range(128):
                fmt = bytearray(64)
                struct.pack_into("=II", fmt, 0, index, kind)
                try:
                    fcntl.ioctl(fd, 0xC0405602, fmt)  # VIDIOC_ENUM_FMT
                except OSError as exc:
                    if exc.errno == errno.EINVAL:
                        break
                    raise
                fourcc = struct.unpack_from("=I", fmt, 44)[0]
                formats.add((fourcc & 0x7fffffff).to_bytes(4, "little").decode("ascii", "replace"))
        return bool(types), tuple(sorted(formats))
    finally:
        os.close(fd)


def classify_camera(formats, capture):
    if capture is None:
        return "Unknown"
    if not capture:
        return "Non-capture"
    if "GREY" in formats and set(formats) <= MONO_FORMATS:
        return "IR candidate"
    if set(formats) & {"RGB3", "BGR3", "YUYV", "UYVY", "NV12", "MJPG"}:
        return "Color-capable"
    return "Unknown"


def video_inventory(root=VIDEO_ROOT, probe=v4l2_formats, report=None):
    if report is None:
        from .services import face_ir_report
        report = face_ir_report()
    try:
        nodes = sorted(root.iterdir())
    except OSError:
        return ()
    results = []
    for node in nodes:
        if not re.fullmatch(r"video[0-9]+", node.name):
            continue
        path = f"/dev/{node.name}"
        name = attribute(node / "name")
        label = f"{name} {attribute(node / 'device/interface')}".strip()
        try:
            capture, formats = probe(path)
        except OSError:
            capture, formats = None, ()
        kind = classify_camera(formats, capture)
        if path in report and capture is not False:
            kind = "IR confirmed"
        results.append(Camera(path, name or label or node.name, kind, formats))
    return tuple(results)


def target_platform():
    try:
        release = platform.freedesktop_os_release()
        architecture = subprocess.run(("/usr/bin/dpkg", "--print-architecture"),
                                      text=True, capture_output=True, timeout=4, check=True).stdout.strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, "unknown"
    return (release.get("ID"), release.get("VERSION_ID"), release.get("VERSION_CODENAME")) == (
        "ubuntu", "26.04", "resolute"), architecture


def detect():
    try:
        usb = usb_devices(Path("/sys/bus/usb/devices"))
    except OSError:
        usb = {}
    return (classify_readers(usb, CV3_PLUGIN.is_file()), video_inventory(),
            tpm(Path("/sys/class/tpm")).state == State.DETECTED)
