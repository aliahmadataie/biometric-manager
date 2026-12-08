"""One desktop request that may prompt for authorization, from start through completion."""

import json
import subprocess

from .setup_plan import HELPER
from .transfers import PREFIX


class PamRequest:
    """Used on the GTK main thread by both management dialogs."""

    def __init__(self):
        self.token = None
        self.running = False

    def reserve(self):
        if self.token is None:
            self.token = object()
            return self.token
        return None

    def start(self, token):
        if token is not None and token is self.token and not self.running:
            self.running = True
            return True
        return False

    def claim(self):
        """Reserve and start an operation that needs no separate review."""
        token = self.reserve()
        self.start(token)
        return token

    def cancel(self, token):
        if not self.running:
            self.release(token)

    def release(self, token):
        if token is not None and token is self.token:
            self.token = None
            self.running = False


pam_request = PamRequest()


def fingerprint_result(code, authorized, detail, verified):
    if authorized:
        if code == 0 and verified:
            return verified
        return "Administrator authorization succeeded, but the fingerprint change could not be verified. " + (
            detail or "Check the refreshed PAM status before trying again.")
    if code == 126:
        return "Administrator authorization was cancelled. Choose the action again when ready."
    if code == 127:
        return "Administrator authorization was denied or unavailable. Check your password and administrator access. " + detail
    return "Could not start the privileged fingerprint operation. " + detail


def run_fingerprint_pam(operation, authorized_callback):
    authorized = False
    detail, verified = "", ""
    command = ("/usr/bin/pkexec", "--disable-internal-agent", HELPER, "fingerprint-pam", operation)
    try:
        # Keep the child alive until the PAM transaction or rollback has finished.
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace") as child:
            for line in child.stdout:
                if line.startswith(PREFIX):
                    try:
                        data = json.loads(line[len(PREFIX):])
                    except ValueError:
                        continue
                    if data.get("kind") == "authorized" and not authorized:
                        authorized = True
                        authorized_callback()
                    elif data.get("kind") == "fingerprint-pam":
                        verified = data["detail"]
                elif line.strip():
                    detail = line.strip()[:4000]
            code = child.wait()
    except OSError as exc:
        code, detail = 1, str(exc)
    return fingerprint_result(code, authorized, detail, verified).strip()
