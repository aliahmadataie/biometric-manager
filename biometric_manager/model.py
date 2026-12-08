from dataclasses import dataclass
from enum import Enum


class State(str, Enum):
    INSTALLED = "Installed"
    MISSING = "Missing"
    ACTIVE = "Running"
    INACTIVE = "Inactive"
    UNSUPPORTED = "Unsupported"
    UNKNOWN = "Unknown"
    DETECTED = "Detected"
    CONFIGURED = "Configured"
    ENABLED = "Enabled"
    DISABLED = "Disabled"
    CANDIDATE = "Candidate"
    FAILED = "Failed"
    IDLE = "Idle / On demand"


@dataclass(frozen=True)
class Finding:
    title: str
    state: State
    detail: str
