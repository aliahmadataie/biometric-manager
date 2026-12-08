# Security architecture

## Processes and privilege

The GTK app always runs as the desktop user. System changes go through `/usr/libexec/biometric-manager-helper`, started by `pkexec`. Each operation has its own Polkit action bound to the helper path and first argument, requires administrator authentication (`auth_admin`, never cached), and is refused for inactive and remote sessions.

The helper accepts a fixed set of operation names with validated arguments, runs external programs from argument lists with absolute paths and a clean environment, and never uses a shell. A root-only lock allows one operation at a time. The desktop side also allows one pending authorization request.

## Per-user operations

Face profile operations use the account Polkit reports as the caller (`PKEXEC_UID`), never a name supplied by the app, and delete only profiles that account owns. PAM, daemon, settings and package operations are system-wide and need an administrator.

## Changes and rollback

- FaceLock settings: allowlisted keys, atomic replace, daemon health check, restore on failure. Encryption and anti-spoofing keys cannot be changed.
- Shared fingerprint PAM: Ubuntu's `pam-auth-update`, protected backup, verification that other rules are unchanged apart from branch offsets and `try_first_pass` on `pam_unix`, rollback on failure.
- FaceLock PAM: the upstream CLI per service, with reverts if any step fails or times out.
- Removal: `apt-get remove` only, refused if anything else would be removed.

## Supply chain

FaceLock and the Broadcom driver come from temporary APT sources with a pinned signing fingerprint, plus a pinned package version and SHA-256. Models are checked against pinned digests before use. Signature checks are never disabled.

## Data

The app stores no templates, keys or passwords. It keeps a desktop setup log in `~/.local/state/biometric-manager` and root-only checkpoints in `/var/lib/biometric-manager`. It sends no telemetry.

## Not covered

No independent security review has been done. Biometric authentication strength depends on FaceLock, libfprint, the hardware and PAM configuration. Report vulnerabilities privately to hello@ataie.dev.

## FaceLock rule placement

`auth sufficient pam_facelock.so` ends the auth stack on success, unless an earlier `required` rule failed. FaceLock 0.3.0 inserts it above the first auth rule, which in Ubuntu's `gdm-password` is above `pam_nologin` and the non-root check. Releases up to 1.0.0~rc2 used that insertion.

From 1.0.0~rc3 the rule goes directly before `@include common-auth`. Where FaceLock's own insertion skips nothing (stock `sudo`), `facelock pam add` is still used; otherwise the helper edits the file itself, which FaceLock's integration guide advises against. Account and session phases are not affected by an auth rule. Originals are kept root-only in `/var/lib/biometric-manager/pam-backups`. Disabling and rollback remove the rule and never restore the unsafe position.
