"""Assemble a snapshot for the desktop pages."""

from pathlib import Path

from . import hardware, pam, services
from .compatibility import video_inventory
from .face_management import local_count
from .model import Finding, State


def camera_findings(cameras):
    confirmed = [camera.path for camera in cameras if camera.kind == "IR confirmed"]
    candidates = [camera.path for camera in cameras if camera.kind == "IR candidate"]
    if confirmed:
        summary = Finding("Infrared camera", State.DETECTED,
                          "Confirmed by the running FaceLock daemon: " + ", ".join(confirmed))
    elif candidates:
        summary = Finding("Infrared camera", State.CANDIDATE,
                          "Monochrome V4L2 capture: " + ", ".join(candidates))
    else:
        summary = Finding("Infrared camera", State.UNKNOWN, "No confirmed IR camera or compatible capture format found.")
    states = {"IR confirmed": State.DETECTED, "IR candidate": State.CANDIDATE, "Color-capable": State.DETECTED}
    rows = (Finding(camera.path, states.get(camera.kind, State.UNKNOWN),
                    " · ".join((camera.name, camera.kind, *camera.formats)))
            for camera in cameras if camera.kind != "Non-capture")
    return (summary, *rows)


def face_activation():
    stacks = tuple(pam.inspect(service, module_labels={"pam_facelock.so": "FaceLock"})
                   for service in pam.SERVICES)
    configured = [row.title for row in stacks if row.state == State.CONFIGURED]
    if configured:
        return Finding("FaceLock authentication", State.CONFIGURED, "PAM stacks: " + ", ".join(configured))
    if any(row.state == State.UNKNOWN for row in stacks):
        return Finding("FaceLock authentication", State.UNKNOWN, "Some inspected PAM rules could not be resolved.")
    return Finding("FaceLock authentication", State.DISABLED, "No FaceLock references in the inspected PAM auth stacks.")


def authentication_summary(face_state):
    values = []
    for title, module in (("Password authentication", "pam_unix.so"),
                          ("Shared fingerprint authentication", "pam_fprintd.so")):
        row = pam.inspect("common-auth", module_labels={module: title})
        description = "Ubuntu common-auth profile."
        if row.state in {State.UNKNOWN, State.MISSING}:
            description = row.detail
        values.append(Finding(title, row.state, description))
    return (*values, face_state)


def collect():
    try:
        usb = hardware.usb_devices(Path("/sys/bus/usb/devices"))
    except OSError:
        usb = None
    face, fingerprint, readers = services.bus_findings()
    face_unit = services.systemd(services.FACE_UNIT)
    fingerprint_unit = services.systemd(services.FPRINT_UNIT)
    cameras = camera_findings(video_inventory())
    tpm = hardware.tpm(Path("/sys/class/tpm"))
    machine = tuple(hardware.host())
    package, *finger_packages = services.packages()
    components = (package, services.face_cli(), services.face_pam())
    count = local_count() if package.state == State.INSTALLED else None
    profiles = Finding("My FaceLock profiles", State.CONFIGURED if count else
                       State.UNKNOWN if count is None else State.MISSING,
                       "Enrollment count unavailable." if count is None else
                       f"{count} registered · Open Manage FaceLock to view profiles.")
    stacks = tuple(pam.inspect(service) for service in pam.SERVICES)
    activation = face_activation()
    auth_summary = authentication_summary(activation)
    return {
        "overview": (
            ("Computer", machine),
            ("Biometric services", (face_unit[0], fingerprint_unit[0])),
            ("Hardware", (cameras[0], hardware.usb_reader(usb), tpm)),
            ("Authentication", auth_summary),
        ),
        "face": (
            ("Installation", components),
            ("Daemon", face_unit),
            ("Authentication", (activation, profiles)),
            ("Camera", cameras),
            ("Trusted Platform Module", (tpm,)),
        ),
        "fingerprint": (
            ("fprintd", (*fingerprint_unit, readers)),
            ("Hardware", (hardware.usb_reader(usb),)),
            ("Packages", finger_packages),
        ),
        "authentication": (
            ("Shared configuration", auth_summary),
            ("PAM authentication stacks", stacks),
        ),
        "diagnostics": (
            ("System", machine),
            ("Units and bus names", (*face_unit, *fingerprint_unit, face, fingerprint)),
            ("Device inventory", (*cameras, hardware.usb_reader(usb), readers, tpm)),
            ("Debian packages", (package, *finger_packages)),
        ),
    }
