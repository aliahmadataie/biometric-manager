"""Inspect auth stack references in Ubuntu PAM service files."""

from pathlib import Path
import re

from .model import Finding, State

SERVICES = ("common-auth", "gdm-password", "gdm-fingerprint", "sudo", "login", "polkit-1")
ROOTS = (Path("/etc/pam.d"), Path("/usr/lib/pam.d"))
MODULES = {"pam_facelock.so": "FaceLock", "pam_fprintd.so": "Fingerprint"}
AUTH_RULE = re.compile(r"^-?auth\s+(\[[^\]]+\]|\S+)\s+(\S+)(?:\s|$)")


def read_service(service, roots):
    for directory in roots:
        try:
            return (directory / service).read_text()
        except FileNotFoundError:
            continue
    return None


def auth_modules(contents, roots, ancestors):
    modules = set()
    incomplete = False
    for line in contents.replace("\\\n", "").splitlines():
        line = line.split("#", 1)[0].strip()
        fields = line.split()
        rule = AUTH_RULE.match(line)
        if fields and fields[0] == "@include":
            target = fields[1] if len(fields) == 2 else ""
        elif rule and rule[1] in {"include", "substack"}:
            target = rule[2]
        elif rule:
            modules.add(Path(rule[2]).name)
            continue
        else:
            if fields and fields[0] in {"auth", "-auth"}:
                incomplete = True
            continue
        if target in ancestors or not re.fullmatch(r"[\w.-]+", target) or target in {".", ".."}:
            incomplete = True
            continue
        try:
            included = read_service(target, roots)
        except (OSError, UnicodeError):
            included = None
        if included is None:
            incomplete = True
            continue
        found, partial = auth_modules(included, roots, ancestors | {target})
        modules.update(found)
        incomplete |= partial
    return modules, incomplete


def inspect(service, roots=ROOTS, module_labels=MODULES):
    try:
        contents = read_service(service, roots)
    except (OSError, UnicodeError):
        return Finding(service, State.UNKNOWN, "PAM service file could not be read.")
    if contents is None:
        return Finding(service, State.MISSING, "No explicit PAM service file found.")
    modules, incomplete = auth_modules(contents, roots, {service})
    methods = [label for module, label in module_labels.items() if module in modules]
    detail = ", ".join(methods) or "No biometric auth module reference found."
    if incomplete:
        return Finding(service, State.UNKNOWN, detail + " Some PAM rules could not be resolved.")
    return Finding(service, State.CONFIGURED if methods else State.DISABLED, detail)
