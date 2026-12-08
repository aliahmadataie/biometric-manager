"""Pinned Resolute driver metadata. No PPA state is added to the host."""

from pathlib import Path

PACKAGE = "libfprint-2-tod1-broadcom"
VERSION = "5.15.377-5.15.021.0-0ubuntu1~26.04.1~oem1"
FINGERPRINT = "820239FF6B78BF6993C97C24D028DFC4767037D7"
SOURCE = "https://ppa.launchpadcontent.net/medicalwei/dell-cv3-cv3plus/ubuntu"
KEY_URL = "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x" + FINGERPRINT
SIZE = 6260492
SHA256 = "be31f94a3e6f320531113de56ee739ace8446fe96907b746d6a94b7895ba42f7"
USB_ID = "0a5c:5843"
PLUGIN = Path("/usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-broadcom.so")
