# 1.0.0~rc4: first public beta

- Face model weights are no longer downloaded, for licensing reasons. See Third-party software.
- Contact and security reports: hello@ataie.dev.
- If face sign-in was enabled by 1.0.0~rc2 or earlier, open **Authentication** and choose **Repair** (see 1.0.0~rc3 below).
- Known gaps are listed in Known limitations.

# 1.0.0~rc3 release notes

**Security:** with face sign-in enabled by an earlier release, a face match on the GNOME login screen skipped the `nologin` and non-root checks. Install this release, open **Authentication** and choose **Repair**. Installing alone changes no PAM file.

# 1.0.0~rc2 release notes

- Overview cards for face, fingerprint, TPM and password, with a health summary.
- Face, fingerprint and authentication controls are on their pages.
- An idle, D-Bus activated fprintd shows "Idle / On demand". **Check reader** records a dated result that is never shown as live status.
- The Authentication page separates the shared fingerprint profile from GNOME's `gdm-fingerprint` stack.
- Technical details moved to expandable rows and Diagnostics.
- Added a manual page.
- Show the login keyring lock state and explain it before biometric sign-in is enabled.

# 1.0.0~rc1 release notes

A release candidate for testing. Not recommended for production machines.

## Fixed since 0.5.0

- Enabling shared fingerprint authentication failed on stock Ubuntu and rolled back.
- Reinstalling FaceLock failed on systems with the TPM repair applied.
- The TPM diagnosis could miss the error while the service was restarting.
- Another local user could block the privileged helper by locking its lock file.
- A timed-out FaceLock PAM command was not rolled back.

## Added

Application icon, AppStream metadata, CI workflow and release documentation.

## Verification

Automated tests mock privileged operations. A disposable Ubuntu 26.04 VM with a virtual TPM, virtual camera and virtual fingerprint reader was used for real package, Polkit (text agent), daemon and PAM testing. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [HARDWARE.md](HARDWARE.md).
