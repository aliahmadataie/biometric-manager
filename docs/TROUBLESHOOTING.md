# Troubleshooting and recovery

Start with **Overview → System health**, then **Diagnostics → Troubleshooting**. "Unknown" means there is not enough evidence. Log findings cover the time since startup and may already be resolved.

| Symptom | What to do |
| --- | --- |
| Setup was interrupted | Open **Set Up**. Verified downloads are reused. Face models are added by you in the **Face Recognition Models Required** step; see Third-party software. |
| FaceLock daemon will not start, TPM "Permission denied" | **Set Up**, diagnose TPM access, then apply the recommended fix. It adds the `tss` group through one systemd drop-in. |
| `dpkg` reports an unfinished transaction | Resolve it with your package administrator (usually `sudo dpkg --configure -a`), then retry. The app runs no blanket repair. |
| Camera busy | Close video applications and retry. |
| Reader busy or missing | Finish other fingerprint prompts. After a driver install, restart the computer, then **Check reader**. |
| Saving settings failed | The previous configuration was restored automatically. Read the message and the FaceLock log. |
| Reinstall refused | The message names the retained file to review or restore. Nothing was deleted. |
| TPM was cleared or replaced | The sealed key cannot be unsealed. Restore from your own backup or remove the old data and enroll again. |

## Locked out of biometric login

Passwords stay valid. Choose password entry at the prompt, or wait for the biometric attempt to time out. From a root shell you can disable the integrations:

```sh
sudo pam-auth-update --disable fprintd
sudo facelock pam remove --all
```

The app keeps shared-profile backups under `/var/lib/biometric-manager` (root only).

## Reporting a problem

**Diagnostics → Logs and report → Export sanitized report**. Redaction is pattern based, so read the file before sharing it.

## "The login keyring did not get unlocked when you logged into your computer"

This is expected after a face or fingerprint sign-in. GNOME Keyring encrypts the login keyring with your password, and a biometric sign-in supplies none.

- Enter your login password in the prompt. The keyring stays unlocked until you log out. If you cancel, applications can ask again.
- To unlock at sign-in, sign in with your password. With face sign-in on, the password field appears after face recognition fails or times out.
- Or disable biometric authentication for the GNOME login screen. Face for `sudo` can stay on.
- If it still happens after a **password** sign-in, the keyring password differs from your login password. Change it in Passwords and Keys.

Do not set an empty keyring password or delete the keyring.

**Authentication** and **Diagnostics → System health** show the lock state. The app reads only that property.
