#!/bin/sh
# Build the Debian package into dist/. Needs no root.
# Uses installed debhelper and dh-python, or downloads them from the configured
# signed APT repositories and unpacks them into a temporary directory.
set -eu
umask 022

project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/biometric-manager-build.XXXXXX")
trap 'rm -rf "$work"' EXIT

version=$(dpkg-parsechangelog -l "$project/debian/changelog" -S Version)
code_version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$project/biometric_manager/__init__.py")
if [ "$version" != "$code_version" ]; then
    echo "Changelog version $version differs from application version $code_version." >&2
    exit 1
fi

# Reproducible output relies on clamping file times to the changelog date.
if [ "$(dpkg-parsechangelog -l "$project/debian/changelog" -S Timestamp)" -gt "$(date +%s)" ]; then
    echo "The changelog date is in the future." >&2
    exit 1
fi

mkdir "$work/source"
tar -C "$project" --exclude=./.git --exclude=./dist --exclude=__pycache__ -cf - . | tar -C "$work/source" -xf -

flags=
if ! command -v dh >/dev/null 2>&1 || ! command -v dh_python3 >/dev/null 2>&1; then
    echo "debhelper or dh-python is not installed. Fetching a temporary copy."
    mkdir "$work/debs" "$work/tools"
    (cd "$work/debs" && apt-get download debhelper libdebhelper-perl dh-python dh-autoreconf \
        dh-strip-nondeterminism libfile-stripnondeterminism-perl po-debconf dwz)
    for deb in "$work"/debs/*.deb; do
        dpkg-deb -x "$deb" "$work/tools"
    done
    tools=$work/tools/usr
    ln -sfn ../debhelper/autoscripts "$tools/share/dh-python/autoscripts"
    export PATH="$tools/bin:$PATH" PERL5LIB="$tools/share/perl5"
    export DH_DATAFILES="$tools/share/debhelper" DH_AUTOSCRIPTDIR="$tools/share/debhelper/autoscripts"
    # Unpacked tools are not in the package database, so skip that check only.
    flags=-d
fi

# debian/rules runs the full test suite and fails the build on any failure.
(cd "$work/source" && dpkg-buildpackage $flags -b -us -uc)

mkdir -p "$project/dist"
cp "$work/biometric-manager_${version}_all.deb" "$project/dist/"
echo "Built $project/dist/biometric-manager_${version}_all.deb"
