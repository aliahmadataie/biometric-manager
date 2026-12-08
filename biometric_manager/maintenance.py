"""Version review and conservative engine removal. Removal never purges data."""

import re

from . import broadcom
from .setup_plan import FACE_VERSION
from .transfers import OperationError

REMOVAL = {"remove-face": ("facelock",), "remove-fingerprint": ("libpam-fprintd", "fprintd")}
REVIEWED = {"facelock": FACE_VERSION, broadcom.PACKAGE: broadcom.VERSION}


def version_status(installed, reviewed, newer):
    """newer(a, b) is True when Debian version a is later than b."""
    if not installed:
        return "Not installed"
    if installed == reviewed:
        return "Reviewed version installed"
    if newer(installed, reviewed):
        return "Newer than the reviewed version. Not managed by this app."
    return "Older than the reviewed version. Needs manual review."


def update_state(name, installed, candidate, from_ubuntu, newer):
    """Return (availability, eligibility). A visible update is not necessarily eligible."""
    if name in REVIEWED:
        reviewed = REVIEWED[name]
        status = version_status(installed, reviewed, newer)
        availability = (f"Newer version {candidate} listed" if candidate and installed and newer(candidate, installed)
                        else "Newer releases are not checked")
        eligibility = (f"{status}. Only {reviewed} can be installed" +
                       (" and there is no in-app upgrade." if installed else " by setup."))
        return availability, eligibility
    if not candidate:
        return "Unknown", "No update is offered."
    if not newer(candidate, installed):
        return "None in the local package index", "No update needed."
    if from_ubuntu:
        return f"{candidate} available", "Eligible from Ubuntu. Install it with Software Updater."
    return f"{candidate} available", "Not eligible: it comes from an unreviewed source."


def removal_command(apt, targets, simulate):
    mode = "--simulate" if simulate else "--assume-yes"
    return (*apt, "-o", "APT::Get::AutomaticRemove=false", "-o", "DPkg::Lock::Timeout=15",
            mode, "remove", *targets)


def check_removal(simulation, targets):
    """APT may remove exactly the engine packages and nothing that depends on them."""
    removed, other = set(), False
    for line in simulation.splitlines():
        if match := re.match(r"Remv ([^ :]+)", line):
            removed.add(match[1])
        elif line.startswith(("Inst ", "Purg ")):
            other = True
    extra = removed - set(targets)
    if other or extra or removed != set(targets):
        detail = ", ".join(sorted(extra)) or "an unexpected package plan"
        raise OperationError(f"Removal was not started. APT would also affect: {detail}.")
    return removed


def removal_blockers(operation, face_services, fingerprint_shared):
    if operation == "remove-face" and face_services:
        return "Disable FaceLock authentication first: " + ", ".join(sorted(face_services)) + "."
    if operation == "remove-fingerprint" and fingerprint_shared is not False:
        return ("Disable the shared fingerprint profile first." if fingerprint_shared else
                "The shared PAM stack could not be checked.")
    return ""


def removal_review(operation):
    if operation == "remove-face":
        return ("Removes the facelock package only. Face profiles, models, configuration and the sealed TPM key "
                "are kept in /etc/facelock and /var/lib/facelock. FaceLock removes its own direct PAM edits. "
                "Setup can reinstall FaceLock later and reuse this data after checking it.")
    return ("Removes fprintd and libpam-fprintd only. Enrolled prints in /var/lib/fprint and installed drivers "
            "are kept. GNOME fingerprint login and any service using fprintd stop working.")


def remove(operation, apt, run, installed, face_services, fingerprint_shared):
    """Helper-side removal. Re-checks every precondition after authorization."""
    targets = tuple(name for name in REMOVAL[operation] if name in installed)
    if not targets:
        raise OperationError("The engine is not installed.")
    if blocked := removal_blockers(operation, face_services, fingerprint_shared):
        raise OperationError(blocked)
    if run("/usr/bin/dpkg", "--audit", capture=True).strip():
        raise OperationError("dpkg reports an incomplete transaction. Resolve it before removing packages.")
    check_removal(run(*removal_command(apt, targets, True), capture=True), targets)
    run(*removal_command(apt, targets, False), timeout=None)
