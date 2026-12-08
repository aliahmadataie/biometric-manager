"""Unprivileged application entry point."""

import os
import sys


def main():
    if os.getuid() == 0 or os.geteuid() == 0:
        print("Run Biometric Manager from an unprivileged desktop session.", file=sys.stderr)
        return 1

    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from .ui import Application

    return Application().run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
