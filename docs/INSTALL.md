# Installation

## Requirements

- Ubuntu 26.04 LTS (resolute) with GNOME on Wayland.
- amd64 for FaceLock and the Broadcom driver. Ubuntu's fingerprint packages are also offered on arm64.
- An administrator password for system changes.
- Hardware listed in [HARDWARE.md](HARDWARE.md).

## Install or upgrade

```sh
sha256sum -c SHA256SUMS
sudo apt install ./biometric-manager_1.0.0~rc5_all.deb
```

`SHA256SUMS` comes with the `.deb` in the release. Run the check in the folder that holds both files.

Use the same command to upgrade from an earlier build. Close the app first. Installing the package changes no authentication settings and installs no biometric engine.

Open **Biometric Manager** from the app grid and choose **Set Up**. Authentication is never enabled by setup. Enable it afterwards from the management screens, and keep a root terminal (`sudo -i`) open while you first test it.

## Remove

```sh
sudo apt remove biometric-manager
```

This removes the app, its helper and its Polkit policy. FaceLock, fprintd, drivers, profiles, enrollments and PAM settings stay as they are. Disable any authentication you no longer want before removing the app.

## Build from source

See "Installation" in the [README](../README.md).
