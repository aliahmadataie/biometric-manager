"""Pure plan generation shared by the GUI and privileged entry point."""

from dataclasses import dataclass
from enum import Enum, auto
import os
from pathlib import Path

FINGER_PACKAGES = ("fprintd", "libpam-fprintd")
HELPER = "/usr/libexec/biometric-manager-helper"
FACE_SOURCE = "https://tysmith.me/facelock/apt"
FACE_KEY = "E7F8A4C424C6D59BD38536B536A81FCD934C17CE"
FACE_UNIT = "facelock-daemon.service"
# Recheck the shipped setup CLI and opt-in profile before accepting a new release.
FACE_VERSION = "0.3.0-1~ubuntu26.04.1"
MANAGEMENT_OPERATIONS = frozenset({"face-list", "face-enroll", "face-delete", "face-clear", "face-test", "face-pam", "face-daemon", "face-settings"})
OPERATIONS = MANAGEMENT_OPERATIONS | frozenset({"remove-face", "remove-fingerprint", "install-fingerprint","install-broadcom", "fingerprint-pam", "install-face", "configure-face", "import-face-models", "diagnose-tpm", "fix-tpm"})


@dataclass(frozen=True)
class Plan:
    operation: str
    steps: tuple[str, ...]
    blocked: str = ""


def face_present(installed):
    return bool({"facelock", "facelock-cli", "facelock-daemon", "pam-facelock"} & installed or
                any(os.path.lexists(path) for path in ("/usr/local/bin/facelock", "/usr/bin/facelock")))


def build_plan(engine, installed, platform_ok, architecture, readers, existing_face=False, working_reader=False, retained_data=False):
    if not platform_ok or architecture not in {"amd64", "arm64"}:
        return Plan("", (), "Installation requires Ubuntu 26.04 on a supported architecture.")
    if engine == "face":
        if existing_face:
            return Plan("", (), "Existing FaceLock installation detected. Its packages and settings are preserved.")
        if architecture != "amd64":
            return Plan("", (), "The verified FaceLock repository publishes Ubuntu 26.04 for amd64.")
        return Plan("install-face", (
            f"Use the upstream resolute/amd64 APT source for this transaction: {FACE_SOURCE}",
            f"Verify the scoped signing fingerprint {FACE_KEY}.",
            f"Install FaceLock {FACE_VERSION} and required dependencies.",
            "Existing face profiles, configuration, models and the sealed TPM key are checked and kept. "
            "Afterwards, start the daemon from the wizard. Authentication stays disabled until you enable it."
            if retained_data else "Review initial model, TPM, and daemon setup after installation.",
        ))
    if engine == "fingerprint":
        missing = tuple(name for name in FINGER_PACKAGES if name not in installed)
        if not missing:
            return Plan("", (), "Fingerprint packages are already installed.")
        if not any(reader.status == "Supported" for reader in readers) and not working_reader:
            return Plan("", (), "No reader with verified driver compatibility was found.")
        return Plan("install-fingerprint", ("Install from the signed Ubuntu archive: " + ", ".join(missing),))
    raise ValueError("Unknown engine")


def broadcom_plan(installed, platform_ok, architecture, readers, working=False):
    from . import broadcom

    if not any(reader.usb_id == broadcom.USB_ID for reader in readers):
        return None
    if broadcom.PACKAGE in installed or broadcom.PLUGIN.is_file() or working:
        return Plan("", (), "An existing driver or working reader was detected. Use fingerprint management to verify it.")
    if not platform_ok or architecture != "amd64":
        return Plan("", (), "The reviewed Broadcom package requires Ubuntu Resolute amd64.")
    return Plan("install-broadcom", (
        f"Download {broadcom.PACKAGE} {broadcom.VERSION} for USB reader {broadcom.USB_ID}.",
        f"Use Yao Wei’s Launchpad PPA for the download only, with signing fingerprint {broadcom.FINGERPRINT}.",
        "APT must resolve the installation without removals or upgrades. The package can activate fprintd and "
        "wait for its firmware update. Close other fingerprint sessions before authorizing.",
        "The wizard will check fprintd after installing. If needed, reboot when you are ready.",
    ))


def installed_names():
    # Import lazily so plan tests require no GI or APT bindings.
    from .services import LEGACY_FACE_PACKAGES, PACKAGES, packages
    from .model import State
    return {row.title for row in packages(PACKAGES + LEGACY_FACE_PACKAGES) if row.state == State.INSTALLED}


def packaged_helper():
    return Path(HELPER).is_file()


class Stage(Enum):
    HARDWARE = auto()
    SELECTION = auto()
    REVIEW = auto()
    PROGRESS = auto()
    CONFIGURATION = auto()
    COMPLETE = auto()
    FAILED = auto()


@dataclass
class Flow:
    stage: Stage = Stage.HARDWARE
    operation: str = ""

    def review(self, operation):
        if self.stage == Stage.PROGRESS:
            raise ValueError("An operation is already in progress.")
        self.operation = operation
        self.stage = Stage.REVIEW

    def start(self):
        if self.stage != Stage.REVIEW or not self.operation:
            raise ValueError("Review is required before authorization.")
        self.stage = Stage.PROGRESS

    def finish(self, returncode):
        if self.stage != Stage.PROGRESS:
            raise ValueError("No operation is in progress.")
        if returncode:
            self.stage = Stage.FAILED
        elif self.operation == "install-face":
            self.stage = Stage.CONFIGURATION
        else:
            self.stage = Stage.COMPLETE
