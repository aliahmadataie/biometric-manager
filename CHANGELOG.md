# Changelog

All notable changes to Biometric Manager. The versions follow Debian's ordering, so `1.0.0~rc5` comes before `1.0.0`. The package changelog is [debian/changelog](debian/changelog).

## 1.0.0~rc5 (2026-12-08)

### Added
- **Face Recognition Models Required** setup step. It shows each required model file with its description and status (installed, missing or not matching), links to the upstream license terms, and a file picker for each file. Both the app and the privileged helper check size and SHA-256 before a file is installed into FaceLock's model directory, after a Polkit authorization. **Continue Setup** unlocks when both models are verified, and face setup can be skipped to use fingerprint authentication. Models are still never downloaded or bundled, and choosing a file does not grant a license.

### Fixed
- Fresh FaceLock setup stopped at "FaceLock is not configured for TPM encryption" on every retry. A failed TPM diagnosis was saved as the setup step and replayed. Setup now resumes initial configuration, and the diagnosis is offered only after TPM encryption is configured.
- Setup stopped with "FaceLock is running, but TPM encryption could not be verified" after the models were added. The FaceLock package starts its daemon with the default configuration as soon as the models exist, and setup mistook that for a finished install. Initial configuration now runs. A daemon that started before the sealed key existed is restarted and then verified. TPM encryption is still required and never downgraded.
- FaceLock could not be removed on stock Ubuntu, because its removal script rejects the `gdm-smartcard` PAM symlink that GDM ships. The stock link is set aside only during removal and always restored, including after an interruption.
- The face profile count showed 0 after enrolling. A missing FaceLock enrollment marker was read as zero. The count is now Unknown until FaceLock reports it, is updated after every enrollment, deletion, replacement and profile list, and survives restarts. It is tied to the current sealed key.
- "Infrared camera: Not confirmed by the daemon" appeared once enrollment logging pushed the daemon's start-up report out of the last 100 log lines.
- Background results started before a newer refresh or screen change could overwrite fresh information or replace an operation screen. They are now discarded.
- The Overview kept an older fingerprint count after enrolling or deleting a finger.

## 1.0.0~rc4 (2026-12-08)

First public beta.

- Automatic face model download is disabled, because the weights' terms do not clearly permit it. Files you add are still verified.
- Maintainer and security contact set to hello@ataie.dev.

## 1.0.0~rc3 (2026-12-08)

- **Security:** face sign-in enabled by an earlier release let a face match on the GNOME login screen skip the `nologin` and non-root checks. The rule is now placed after them. Open **Authentication** and choose **Repair** if offered.

## 1.0.0~rc2 (2026-12-07)

- Overview cards, a health summary, a separate view of the shared fingerprint profile and GNOME's own fingerprint stack, login keyring state, expandable technical details and a manual page.

## 1.0.0~rc1 (2026-12-07)

- Release candidate. Fixed shared fingerprint enabling on stock Ubuntu, FaceLock reinstall with the TPM repair applied, TPM diagnosis during restarts, helper lock-file blocking and PAM rollback after a timeout. Added the application icon, AppStream metadata, CI and release documentation.
