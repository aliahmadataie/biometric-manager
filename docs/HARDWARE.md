# Supported hardware and software

| Component | Supported |
| --- | --- |
| Distribution | Ubuntu 26.04 LTS only. Other releases and distributions are refused for system changes. |
| Desktop | GNOME on Wayland |
| FaceLock | Exactly `0.3.0-1~ubuntu26.04.1`, amd64, from the signed upstream repository |
| Face camera | A V4L2 infrared camera. Detection treats a monochrome `GREY` capture node as an infrared candidate. |
| TPM | TPM 2.0, required for FaceLock |
| Fingerprint packages | Ubuntu `fprintd` and `libpam-fprintd` |

## Fingerprint readers

| USB ID | Reader | Support | Tested on hardware |
| --- | --- | --- | --- |
| `0a5c:5843` | Broadcom ControlVault 3 | Reviewed driver `libfprint-2-tod1-broadcom` `5.15.377-5.15.021.0-0ubuntu1~26.04.1~oem1`, amd64 | Yes, on one laptop (install, enroll, recognize) |
| `27c6:609c` | Goodix MOC | Ubuntu libfprint driver | No |
| `27c6:5840` | Goodix MOC | Ubuntu libfprint driver | No |
| `0a5c:5834` | Broadcom ControlVault 2 | Not supported | |

Other readers that fprintd already exposes can be managed, but setup will not choose a driver for them.

## Needs physical hardware to verify

Face enrollment and recognition, enabling face authentication, fingerprint capture quality, the Broadcom driver install, and login or lock-screen behavior. Virtual machines and automated tests cannot confirm these.
