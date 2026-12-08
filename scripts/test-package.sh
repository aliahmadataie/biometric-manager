#!/bin/sh
# Run the regression suite against the modules and data inside the built package.
set -eu
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$project/biometric_manager/__init__.py")
deb=${1:-$project/dist/biometric-manager_${version}_all.deb}
work=$(mktemp -d "${TMPDIR:-/tmp}/biometric-manager-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
dpkg-deb -x "$deb" "$work/root"
mkdir -p "$work/run/data"
cp -r "$project/tests" "$project/debian" "$work/run/"
cp -r "$work/root/usr/lib/python3/dist-packages/biometric_manager" "$work/run/"
cp "$work/root/usr/share/polkit-1/actions/"*.policy "$work/root/usr/share/applications/"*.desktop \
    "$work/root/usr/share/metainfo/"*.xml "$work/root/usr/share/icons/hicolor/scalable/apps/"*.svg "$work/run/data/"
cp "$work/root/usr/bin/biometric-manager" "$work/root/usr/libexec/biometric-manager-helper" "$work/run/data/"
cd "$work/run"
/usr/bin/python3 -B -c 'import biometric_manager, os; assert biometric_manager.__file__.startswith(os.getcwd())'
/usr/bin/python3 -B -m unittest discover -s tests
