"""Overview summary cards. Classification is pure and testable."""

from dataclasses import dataclass

from . import health


@dataclass(frozen=True)
class Card:
    key: str
    title: str
    icon: str
    level: str
    status: str
    detail: str
    page: str


def cards(facts, record=None):
    versions = facts.versions
    return (face_card(facts, versions), fingerprint_card(facts, versions, record),
            tpm_card(facts), password_card(facts))


def face_card(facts, versions):
    def card(level, status, detail):
        return Card("face", "Face recognition", "avatar-default-symbolic", level, status, detail, "face")

    enrolled = ("Enrollment unknown" if facts.face_profiles is None else
                f"{facts.face_profiles} face profile(s) enrolled")
    if versions is None:
        return card("unknown", "Unknown", "Packages could not be read.")
    if "facelock" not in versions:
        return card("warning", "Not set up", "FaceLock is not installed.")
    if facts.face_unsafe:
        return card("failure", "Unsafe sign-in rule", "Open Face Recognition and choose Repair.")
    if facts.face_active == "failed" or (facts.face_active == "active" and facts.face_bus is False):
        return card("failure", "Service problem", "Open troubleshooting for the cause.")
    if facts.face_profiles == 0:
        return card("warning", "No face enrolled", enrolled)
    if facts.face_active != "active":
        return card("unknown", "Daemon not running", enrolled)
    if facts.face_pam is None:
        return card("unknown", "Authentication unknown", enrolled)
    if not facts.face_pam:
        return card("warning", "Authentication off", enrolled)
    if not facts.face_profiles:
        return card("unknown", "Readiness unknown", enrolled)
    return card("ok", "Ready", f"{enrolled} · " + ", ".join(facts.face_pam))


def fingerprint_card(facts, versions, record):
    def card(level, status, detail):
        return Card("fingerprint", "Fingerprint", "auth-fingerprint-symbolic", level, status, detail,
                    "fingerprint")

    last = ("Not checked yet" if record is None else
            f"Last check {record['time']}: {sum(count for _, count in record['readers'])} finger(s)")
    if versions is None:
        return card("unknown", "Unknown", "Packages could not be read.")
    if "fprintd" not in versions:
        return card("warning", "Not set up", "fprintd is not installed.")
    if facts.fprint_state == "failed":
        return card("failure", "Service failed", last)
    if facts.readers:
        shared = "shared sign-in on" if facts.fingerprint_pam else "shared sign-in off"
        return card("ok", "Reader connected", f"{shared.capitalize()} · {last}")
    if facts.readers == 0:
        return card("failure" if facts.reader_hardware else "unknown", "No reader exposed", last)
    if facts.fprint_state == "inactive" and facts.fprint_activatable:
        return card("idle", "Idle / On demand", last)
    return card("unknown", "Not verified", last)


def tpm_card(facts):
    def card(level, status, detail):
        return Card("tpm", "TPM protection", "security-high-symbolic", level, status, detail, "diagnostics")

    if facts.tpm_configured is False:
        return card("failure", "Not configured", "Face data is not set to use TPM encryption.")
    if facts.tpm is False:
        return card("warning", "No TPM 2.0", "FaceLock setup requires a TPM.")
    if facts.tpm and facts.tpm_configured:
        return card("ok", "Protected", "Face data key is sealed by the TPM.")
    return card("unknown", "Unknown", "TPM use could not be confirmed.")


def password_card(facts):
    level, status, detail = {
        True: ("ok", "Available", "Password sign-in rule is present."),
        False: ("failure", "Rule missing", "Keep this session open and get help."),
        None: ("unknown", "Unknown", "The PAM rules could not be resolved."),
    }[facts.password_pam]
    return Card("password", "Password", "dialog-password-symbolic", level, status, detail, "authentication")


def summary(items):
    failures = sum(item.level == health.FAIL for item in items)
    attention = sum(item.level == health.WARN for item in items)
    unknown = sum(item.level == health.UNKNOWN for item in items)
    if failures:
        return health.FAIL, f"{failures} problem(s) found"
    if attention:
        return health.WARN, f"{attention} item(s) need attention"
    if unknown:
        return health.UNKNOWN, f"No problems found · {unknown} not verified"
    return health.OK, "All checks passed"
