# Known limitations

- Ubuntu 26.04 only. The pinned FaceLock release must stay available upstream.
- No in-app upgrade of FaceLock or the Broadcom driver.
- Fingerprint support cannot be removed while the Broadcom driver is installed, because APT would remove the driver too.
- Face authentication for Polkit prompts is not offered.
- GPU acceleration is untested.
- FaceLock offers no profile rename or live camera preview.
- Log redaction is pattern based. The on-screen log is not redacted.
- The interface is English only and has had no screen-reader testing.
- Face model weights are not downloaded; you add them yourself, and their terms limit their use.
- The face profile count needs an authorized check when FaceLock's enrollment marker is missing. Until then it reads Unknown, not 0.
- Real-hardware sign-in with this beta, and cancelling GNOME's authorization dialog, are untested.
- Report problems in the [issue tracker](https://github.com/aliahmadataie/biometric-manager/issues), and vulnerabilities privately to hello@ataie.dev.
- A face or fingerprint sign-in does not unlock the GNOME login keyring. See Troubleshooting.
- A face match skips the modules in `common-auth` (password, shared fingerprint, `pam_cap`) and the `pam_gnome_keyring` auth rule. Activation is blocked if `common-auth` holds any other module.
- `facelock pam add` or `facelock setup` run by hand puts the rule back at the top of `gdm-password`. The app reports this and offers Repair.
- Removing Biometric Manager leaves PAM rules as they are. Repair an old `gdm-password` rule before removing it.
