# Biometric Manager

A GTK 4 and Libadwaita app for setting up and managing face recognition ([FaceLock](https://github.com/tyvsmith/facelock)) and fingerprint sign-in ([fprintd](https://fprint.freedesktop.org/)) on Ubuntu 26.04 with GNOME.

**Status: public beta (1.0.0~rc5).** It changes how you sign in. Keep your password and a recovery route, and note that it has not had an independent security review.

![Overview page](docs/screenshots/overview-light.png)

## Features

- **Overview** of face recognition, fingerprint, TPM protection and password sign-in.
- **Guided setup** of FaceLock and fingerprint support, with verified downloads and recovery from interrupted steps. A **Face Recognition Models Required** step imports the face models you supply through a file picker and verifies them.
- **Face management:** enroll, test, replace and delete profiles; control the daemon; edit a limited set of settings with automatic rollback.
- **Fingerprint management:** check the reader, enroll, test and delete your own fingers.
- **Authentication control** per service, showing the effective PAM and login keyring state.
- **Diagnostics:** health checks, troubleshooting, logs and a sanitized report. Missing evidence is reported as unknown.
- **No telemetry.** Status checks run locally.

## Screenshots

| Face recognition | Fingerprint |
| --- | --- |
| ![Face recognition page](docs/screenshots/face-light.png) | ![Fingerprint page](docs/screenshots/fingerprint-light.png) |
| **Authentication** | **Diagnostics** |
| ![Authentication page](docs/screenshots/authentication-light.png) | ![Diagnostics page](docs/screenshots/diagnostics-light.png) |
| **Dark style** | |
| ![Overview page, dark style](docs/screenshots/overview-dark.png) | |

## Installation

Requires Ubuntu 26.04 LTS with GNOME on Wayland. Build the package, then install it:

```sh
sudo apt install git dpkg-dev python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
git clone https://github.com/aliahmadataie/biometric-manager.git
cd biometric-manager
scripts/build-deb.sh
sudo apt install ./dist/biometric-manager_1.0.0~rc5_all.deb
```

Open **Biometric Manager** from the app grid and choose **Set Up**. Setup never turns authentication on; you enable it afterwards. Keep a root terminal (`sudo -i`) open while you first test it.

A release also provides the `.deb` and a `SHA256SUMS` file. Check the download with `sha256sum -c SHA256SUMS` before installing it.

**Face recognition needs two model files that you add yourself.** The app does not download them, and their license limits their use. Read [Third-party software](docs/THIRD_PARTY.md) first. In the setup wizard, the **Face Recognition Models Required** step shows each file's status and the upstream terms. Choose each file with the file picker. The app checks its size and SHA-256, then the privileged helper checks them again and installs the file after you authorize. **Continue Setup** unlocks when both models are verified, and you can skip face setup to use fingerprints. Choosing a file does not grant you a license to the model.

See [Installation](docs/INSTALL.md) for upgrading and removal.

## Hardware compatibility

| Component | Support |
| --- | --- |
| Face recognition | amd64, an infrared V4L2 camera and TPM 2.0; FaceLock 0.3.0 only |
| Fingerprint | Readers supported by Ubuntu's fprintd and libfprint |
| Broadcom ControlVault 3 (`0a5c:5843`) | Reviewed vendor driver, amd64; tried on one laptop |
| Broadcom ControlVault 2 (`0a5c:5834`) | Not supported |

Details are in [Supported hardware](docs/HARDWARE.md).

## Security

- The app runs as your user. System changes go through a separate helper, authorized by Polkit for each operation.
- Password sign-in is always kept.
- Face sign-in is placed after the login screen's mandatory checks. If an earlier build enabled it, open **Authentication** and choose **Repair** if offered.
- Enrolled data stays with FaceLock and fprintd; the app does not store biometric templates.

Read the [security notes](docs/SECURITY.md). **Report vulnerabilities privately to hello@ataie.dev**, not in a public issue.

## Known limitations

- A face or fingerprint sign-in does not unlock the GNOME login keyring, so GNOME may ask for your password.
- Face recognition is not offered for Polkit prompts.
- English only; not tested with a screen reader.

See the full [list](docs/KNOWN_LIMITATIONS.md) and [troubleshooting](docs/TROUBLESHOOTING.md).

## Development

```sh
/usr/bin/python3 -m biometric_manager                  # run from source
/usr/bin/python3 -m unittest discover -s tests -v      # tests
scripts/build-deb.sh && scripts/test-package.sh        # build and test the package
```

See [Contributing](CONTRIBUTING.md), [release notes](docs/RELEASE_NOTES.md) and the [changelog](CHANGELOG.md).

## License

Copyright © 2026 Ali Ahmad Ataie and contributors. Licensed under [GPL-3.0-only](COPYING).

FaceLock, fprintd, drivers and face models are separate works under their own licenses and are not included here. See [Third-party software](docs/THIRD_PARTY.md).

Maintainer: [Ali Ahmad Ataie](https://ataie.dev) · hello@ataie.dev
