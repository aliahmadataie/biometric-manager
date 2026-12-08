# Third-party software

Biometric Manager is GPL-3.0-only. It bundles no third-party code, binaries, models or artwork. The application icon is original.

It uses, as separately installed system packages, GTK 4, libadwaita, PyGObject, GLib, Python and python-apt, each under its own license (see `/usr/share/doc/<package>/copyright`).

It can install or download, only after authorization:

| Software | Source | License |
| --- | --- | --- |
| FaceLock 0.3.0 | https://github.com/tyvsmith/facelock | See upstream |
| Face model weights (InsightFace) | Added by you, never downloaded by this app | Non-commercial research use only. See below. |
| fprintd, libfprint | Ubuntu archive | LGPL/GPL |
| Broadcom TOD driver | Yao Wei's Launchpad PPA | Proprietary. See the package's copyright file. |

## Face model weights

Checked on 2026-12-08. The [InsightFace license](https://github.com/deepinsight/insightface#license) makes its trained models "available for non-commercial research purposes only" and directs recognition model licensing to `recognition-oss-pack@insightface.ai`. [FaceLock's model notice](https://github.com/tyvsmith/facelock/blob/v0.3.0/models/NOTICE.md) says it grants no permission for ordinary desktop authentication. FaceLock's code license does not cover the weights.

Biometric Manager therefore does not download them. Only add them if your use is permitted. After installing FaceLock from the app, place these files from FaceLock's [`assets` release](https://github.com/tyvsmith/facelock/releases/tag/assets) in `/var/lib/facelock/models`:

| File | SHA-256 |
| --- | --- |
| `scrfd_2.5g_bnkps.onnx` | `bc24bb349491481c3ca793cf89306723162c280cb284c5a5e49df3760bf5c2ce` |
| `w600k_r50.onnx` | `4c06341c33c2ca1f86781dab0e829f88ad5b64be9fba56e56bc9ebdefc619e43` |

```sh
sudo install -o root -g root -m 0644 scrfd_2.5g_bnkps.onnx w600k_r50.onnx /var/lib/facelock/models/
```

Then continue face setup in the app. It verifies both checksums before configuring FaceLock. Models already installed on a computer are left in place.
