# Contributing

Read [docs/SECURITY.md](docs/SECURITY.md) before touching the helper. These rules keep the app safe:

- Never run the GUI as root. Only the installed helper changes system state, after Polkit authorization, with fixed operations and arguments.
- Diagnostics stay read-only and do not activate biometric services.
- Never remove enrolled data, and never select a PAM profile or enroll during setup.
- Verify upstream interfaces and package contents before changing a pinned version, key or checksum.

```sh
/usr/bin/python3 -m biometric_manager                  # run from source
/usr/bin/python3 -m unittest discover -s tests -v      # tests
scripts/build-deb.sh && scripts/test-package.sh        # package and test it
```

- Automated tests must mock privileged, package, service, PAM and biometric operations.
- Test real privileged behavior only in a disposable system. Mocked PAM output once hid a bug that stopped the fingerprint profile from ever being enabled, so prefer fixtures captured from a real system.
- Say whether a change was verified by mocked tests, in a VM, or on physical hardware.
- Never commit logs, reports, keys, databases or machine-specific configuration.

Contributions are accepted under GPL-3.0-only.
