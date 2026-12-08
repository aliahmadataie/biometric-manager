# 1.0.0~rc5

- Fixes FaceLock setup on a fresh installation. After a failed attempt, retrying no longer repeats a TPM check that reported "FaceLock is not configured for TPM encryption"; setup resumes initial configuration, which still requires TPM encryption.
- The TPM check is offered only once TPM encryption has been configured.
- The face profile count no longer shows 0 when it is unknown. It is updated after every enrollment, deletion, replacement and profile list, and kept across restarts. Until FaceLock has reported it, the page says Unknown and offers Load.
- "Infrared camera: Not confirmed by the daemon" no longer appears after logging fills the daemon's journal.
- Pages ignore background results that were started before a newer change, and the fingerprint count on the Overview updates after enrolling or deleting a finger.
- Fixes "FaceLock is running, but TPM encryption could not be verified" after adding the models. Setup now continues with initial configuration, restarts a daemon that started before its sealed key existed, and still requires TPM encryption to be verified.
- FaceLock can be removed on stock Ubuntu. The stock `gdm-smartcard` PAM symlink, which FaceLock's removal script rejects, is set aside only during removal and restored afterwards.
- New **Face Recognition Models Required** step: pick each model file, see its upstream terms and verification status, and install it after authorization, with no terminal. You can skip face setup. Models are still not downloaded or included, and choosing a file does not grant a license.

# 1.0.0~rc5

A fix release for the guided setup, tested on one Dell Latitude 7400 with a Broadcom ControlVault 3 reader. See the [changelog](../CHANGELOG.md) for the full list.

## Face models without a terminal

Setup now has a **Face Recognition Models Required** step. It lists the two model files, shows whether each is installed, links to the upstream license terms and lets you choose each file with a file picker. The app and the privileged helper both check size and SHA-256 before a file is installed, after one administrator authorization. **Continue Setup** unlocks once both are verified, and you can skip face setup to use fingerprint authentication.

The models are still not downloaded or included. Their license limits their use, and choosing a file does not give you one. Read [Third-party software](THIRD_PARTY.md) first.

## Fixed

- Fresh FaceLock setup no longer loops on "FaceLock is not configured for TPM encryption", and no longer stops with "FaceLock is running, but TPM encryption could not be verified" after the models are added. TPM encryption is still required and verified.
- FaceLock can be removed on stock Ubuntu. The `gdm-smartcard` PAM symlink is set aside only during removal and restored.
- The face profile count shows Unknown instead of 0 until FaceLock reports it, and updates after every enrollment, deletion and replacement.
- The infrared camera is confirmed again after enrollment fills the daemon log.
- Pages ignore out-of-date background results, and the Overview fingerprint count updates after enrolling or deleting a finger.

## Upgrading

Install the new package over the old one. It changes no authentication settings, profiles or keys. If an earlier setup attempt stopped with one of the errors above, open **Set Up** and choose **Resume Setup**.

## Checking the download

```sh
sha256sum -c SHA256SUMS
```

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
