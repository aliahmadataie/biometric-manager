"""Fixed operations invoked through the installed Polkit policy."""

from collections import deque
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
import shlex
import pwd
import subprocess
import sys
import tempfile
import tomllib
import time

from .compatibility import detect, target_platform
from . import apt_archives, broadcom, reinstall
from . import transfers
from .face_models import MODEL_DIR, MODELS, import_models, prefetch
from .services import facelock_owner_matches, journal_message
from .transfers import (DownloadCancelled, Monitor, OperationError, apt_archive_plan,
                        check_cancel, download, file_bytes, output, output_reader, phase, event)
from .setup_plan import (FACE_KEY, FACE_SOURCE, FACE_UNIT, FACE_VERSION, OPERATIONS, MANAGEMENT_OPERATIONS,
                         FINGER_PACKAGES, build_plan, face_present, installed_names)

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive", "PYTHONUNBUFFERED": "1"}
APT = ("/usr/bin/apt-get", "-o", "Acquire::AllowInsecureRepositories=false",
       "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
       "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::Retries=1",
       "-o", "Acquire::https::Timeout=30", "-o", "Acquire::http::Timeout=30", "-o", "Dpkg::Use-Pty=0")
SYSTEMCTL = ("/usr/bin/systemctl", "--system", "--no-pager")
CONFIG = Path("/etc/facelock/config.toml")
STATE = Path("/var/lib/biometric-manager")
MARKER = STATE / "facelock-initial-setup"
DROP_DIR = Path("/etc/systemd/system/facelock-daemon.service.d")
DROP = DROP_DIR / "60-biometric-manager-tss.conf"
DROP_CONTENT = reinstall.DROP_CONTENT
FACE_BUS = "org.facelock.Daemon"
UNIT_PATH = "/usr/lib/systemd/system/facelock-daemon.service"
FACE_DEB_SHA256 = "b3209228d94e1638ed10ba48b068fe39732991771bfe3c4e04fb1d07821d9b44"
SETUP = ("/usr/bin/facelock", "setup", "--non-interactive", "--yes", "--no-pam", "--no-enroll",
         "--no-systemd", "--camera", "auto", "--models", "standard", "--execution-provider", "cpu",
         "--encryption", "tpm")


def operation(args):
    if len(args) != 1 or args[0] not in OPERATIONS:
        raise OperationError("Expected exactly one allowed operation.")
    return args[0]


def run(*args, capture=False, cwd="/", timeout=30):
    options = dict(cwd=cwd, env=ENV, stdin=subprocess.DEVNULL,
                   start_new_session=True, text=True, errors="replace")
    if capture:
        result = subprocess.run(args, **options, capture_output=True, timeout=timeout)
        code, stdout = result.returncode, result.stdout
        error = result.stderr.strip()[-1800:]
    else:
        with subprocess.Popen(args, **options, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
            errors = deque(maxlen=4)
            reader = output_reader(child, errors)
            try:
                code = child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            finally:
                reader.join(timeout=2)
        stdout, error = "", " ".join(errors)[-1800:]
    if code:
        detail = f" {error}" if error else ""
        raise OperationError(f"{Path(args[0]).name} exited with status {code}.{detail}")
    return stdout


def stage(message):
    output(message)


def verify_key(colons, fingerprint=FACE_KEY):
    primary = False
    fingerprints = []
    for line in colons.splitlines():
        fields = line.split(":")
        if fields[0] == "pub":
            primary = True
        elif fields[0] == "sub":
            primary = False
        elif fields[0] == "fpr" and primary:
            fingerprints.append(fields[9] if len(fields) > 9 else "")
            primary = False
    if colons.count("\npub:") + colons.startswith("pub:") != 1 or fingerprints != [fingerprint]:
        raise OperationError("Repository key does not match the pinned signing fingerprint.")


def deb_fields(output):
    return dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)


def validate_face_package(path):
    data = deb_fields(run("/usr/bin/dpkg-deb", "-f", str(path),
                          "Package", "Version", "Architecture", capture=True))
    if data != {"Package": "facelock", "Version": FACE_VERSION, "Architecture": "amd64"}:
        raise OperationError("FaceLock package name, version, or architecture differs from the reviewed release.")
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != FACE_DEB_SHA256:
            raise OperationError("FaceLock package bytes differ from the reviewed release.")


def fetch_face(directory):
    # APT reads public metadata as _apt. Only root can write the transaction directory.
    directory.chmod(0o755)
    key = directory / "facelock.gpg"
    home = directory / "gpg"
    home.mkdir(mode=0o700)
    phase("verification", "Fetching and verifying the FaceLock signing key and repository metadata.")
    run("/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
        "--max-filesize", "65536", "--max-time", "20", "--output", str(key),
        FACE_SOURCE + "/tysmith-archive-keyring.gpg")
    key.chmod(0o644)
    verify_key(run("/usr/bin/gpg", "--homedir", str(home), "--batch", "--no-options",
                   "--with-colons", "--show-keys", str(key), capture=True))
    isolated = scoped_repository(directory, key, FACE_SOURCE, "facelock", FACE_KEY)
    debs = apt_download(isolated, ("download", f"facelock:amd64={FACE_VERSION}"), directory)
    phase("verification", "Checking the reviewed FaceLock package identity and checksum.")
    if len(debs) != 1:
        raise OperationError("Expected one FaceLock package from the scoped source.")
    validate_face_package(debs[0])
    return debs[0]


def scoped_repository(directory, key, repository, component, fingerprint):
    source = directory / "upstream.sources"
    source.write_text(f"Types: deb\nURIs: {repository}\nSuites: resolute\nComponents: {component}\n"
                      f"Architectures: amd64\nSigned-By: {key} {fingerprint}\n")
    lists = directory / "lists"
    lists.mkdir()
    config = directory / "apt.conf"
    config.write_text("#clear APT::Update::Pre-Invoke;\n"
                      "#clear APT::Update::Post-Invoke;\n"
                      "#clear APT::Update::Post-Invoke-Success;\n")
    isolated = (*APT, "-c", str(config), "-o", f"Dir::Etc::sourcelist={source}",
                "-o", "Dir::Etc::sourceparts=-",
                "-o", f"Dir::State::lists={lists}", "-o", "APT::Update::Error-Mode=any",
                "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=")
    run(*isolated, "update", timeout=120)
    return isolated


def fetch_broadcom(directory):
    directory.chmod(0o755)
    phase("verification", "Verifying the Launchpad PPA signing key and Resolute archive.")
    armored = directory / "driver.asc"
    key = directory / "driver.gpg"
    home = directory / "gpg"
    home.mkdir(mode=0o700)
    gpg = ("/usr/bin/gpg", "--homedir", str(home), "--batch", "--no-options")
    run("/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
        "--max-filesize", "65536", "--max-time", "20", "--output", str(armored), broadcom.KEY_URL)
    verify_key(run(*gpg, "--with-colons", "--show-keys", str(armored), capture=True), broadcom.FINGERPRINT)
    run(*gpg, "--dearmor", "--output", str(key), str(armored))
    key.chmod(0o644)
    isolated = scoped_repository(directory, key, broadcom.SOURCE, "main", broadcom.FINGERPRINT)
    target = f"{broadcom.PACKAGE}:amd64={broadcom.VERSION}"
    metadata = run("/usr/bin/apt-cache", *isolated[1:], "show", target, capture=True)
    records = [deb_fields(block) for block in metadata.split("\n\n")]
    if not any(all(record.get(key) == value for key, value in {
        "Package": broadcom.PACKAGE, "Version": broadcom.VERSION, "Architecture": "amd64",
        "Size": str(broadcom.SIZE), "SHA256": broadcom.SHA256}.items()) for record in records):
        raise apt_archives.ArchiveError("The signed PPA index does not contain the reviewed Broadcom archive. A new build must be reviewed before it can be installed.")
    packages = apt_download(isolated, ("download", target), directory)
    if len(packages) != 1:
        raise OperationError("The reviewed Broadcom archive was not available.")
    validate_broadcom(packages[0])
    return packages[0]


def validate_broadcom(path):
    data = deb_fields(run("/usr/bin/dpkg-deb", "-f", str(path),
                          "Package", "Version", "Architecture", capture=True))
    if data != {"Package": broadcom.PACKAGE, "Version": broadcom.VERSION, "Architecture": "amd64"}:
        raise OperationError("The Broadcom package identity does not match the reviewed Resolute build.")
    if file_bytes(path) != broadcom.SIZE or apt_archives.sha256(path) != broadcom.SHA256:
        raise OperationError("The Broadcom archive size or SHA-256 digest differs from the reviewed package.")


class PreflightError(OperationError):
    """A deterministic install-plan rejection."""


def broadcom_cache():
    cache = Path("/var/cache/biometric-manager")
    cache.mkdir(mode=0o755, exist_ok=True)
    info = cache.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise OperationError("The Biometric Manager package cache has unsafe ownership or permissions.")
    return cache


def cache_broadcom(cache, staging):
    archive = cache / f"broadcom-{broadcom.SHA256}.deb"
    if file_bytes(archive) == broadcom.SIZE:
        try:
            validate_broadcom(archive)
        except OperationError:
            pass
        else:
            phase("verification", "Reusing the verified Broadcom archive from the application cache.")
            return archive
    fresh = fetch_broadcom(staging)
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as file:
        temporary = Path(file.name)
        try:
            with fresh.open("rb") as source:
                shutil.copyfileobj(source, file)
            file.flush()
            os.fchmod(file.fileno(), 0o644)
            validate_broadcom(temporary)
            os.replace(temporary, archive)
        finally:
            temporary.unlink(missing_ok=True)
    return archive


def broadcom_preflight_stamp():
    # A repeat can make a different plan after the installed database or APT inputs change.
    entries = [Path("/var/lib/dpkg/status")]
    for directory in ("/var/lib/apt/lists", "/etc/apt/sources.list.d", "/etc/apt/apt.conf.d",
                      "/etc/apt/preferences.d"):
        entries.extend(sorted(Path(directory).glob("*")))
    entries.extend(map(Path, ("/etc/apt/sources.list", "/etc/apt/apt.conf", "/etc/apt/preferences")))
    state = ["0.4.2", broadcom.SHA256]
    for path in entries:
        try:
            value = path.stat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(value.st_mode):
            state.append((str(path), value.st_mtime_ns, value.st_size))
    return hashlib.sha256(repr(state).encode()).hexdigest()


def install_broadcom(architecture):
    from .hardware import usb_devices
    from .services import bus_findings
    from .model import State

    if architecture != "amd64" or broadcom.USB_ID not in usb_devices(Path("/sys/bus/usb/devices")):
        raise OperationError("The verified driver requires Ubuntu Resolute amd64 and USB reader 0a5c:5843.")
    if broadcom.PACKAGE in installed_names():
        stage("Broadcom driver already installed. No reinstall was performed.")
        verify_broadcom_reader()
        return
    if broadcom.PLUGIN.is_file():
        raise OperationError("An existing Broadcom driver was preserved. Check the reader in fingerprint management.")
    if bus_findings()[-1].state == State.DETECTED:
        raise OperationError("fprintd already exposes a reader. Verify the working reader before changing drivers.")
    cache = broadcom_cache()
    blocked = cache / "broadcom-preflight.json"
    stamp = broadcom_preflight_stamp()
    try:
        failure = json.loads(blocked.read_text())
    except FileNotFoundError:
        failure = {}
    if failure.get("stamp") == stamp:
        raise OperationError(f"{failure['detail']} Update the APT indexes or resolve the package conflict before retrying.")
    with tempfile.TemporaryDirectory(prefix="biometric-manager-broadcom-") as tmp:
        root = Path(tmp)
        try:
            driver = cache_broadcom(cache, root)
            missing = tuple(name for name in FINGER_PACKAGES if name not in installed_names())
            packages = ()
            if missing:
                base = root / "ubuntu"
                base.mkdir()
                apt_download(APT, ("download", *fingerprint_targets(missing)), base)
                packages = find_fingerprint_debs(base, missing)
            apt_install(tuple(str(path) for path in (driver, *packages)))
        except PreflightError as exc:
            with tempfile.NamedTemporaryFile(mode="w", dir=cache, delete=False) as file:
                json.dump({"stamp": stamp, "detail": str(exc)}, file)
                file.flush()
                os.replace(file.name, blocked)
            raise
    blocked.unlink(missing_ok=True)
    if broadcom.PACKAGE not in installed_names():
        raise OperationError("The Broadcom package did not reach installed state.")
    verify_broadcom_reader()


def verify_broadcom_reader():
    from .fingerprint import connect

    try:
        # The installed package may activate fprintd itself to wait for firmware.
        # This check never restarts a running daemon.
        with connect(activate=True) as client:
            devices = client.raw(client.owner, "/net/reactivated/Fprint/Manager",
                                 "net.reactivated.Fprint.Manager", "GetDevices")[0]
    except OperationError as exc:
        stage(f"Driver installed. Reader verification is pending: {exc}")
    else:
        if devices:
            stage("Driver installed. fprintd exposes a reader. Check its reported model in fingerprint management.")
        else:
            stage("Driver installed. fprintd exposes no reader yet. After other fingerprint sessions finish, reboot and check again.")

def validate_simulation(output):
    for line in output.splitlines():
        if line.startswith(("Remv ", "Purg ")) or re.match(r"Inst \S+ \[", line):
            raise PreflightError("APT requests an upgrade, downgrade, or removal. No installation was started.")
    if not re.search(r"^0 upgraded, \d+ newly installed, 0 to remove", output, re.MULTILINE):
        raise PreflightError("The APT transaction summary could not be verified.")


def apt_download(command, action, directory, partial=False):
    approved = apt_archives.local_sources(action)
    preview = (*command, "-o", "Acquire::ForceHash=SHA256", "--print-uris", *action)
    stage("APT archive plan: " + shlex.join(preview))
    output = run(*preview, capture=True)
    plan = apt_archive_plan(output, directory, partial=partial)
    remote = tuple(row.transfer for row in plan if not row.uri.startswith("file:"))
    monitor = Monitor(remote)
    if remote:
        phase("download", "Downloading required packages through APT.")
        acquisition = (*command, *action)
        stage("APT acquisition: " + shlex.join(acquisition))
        download(acquisition, monitor, remote, env=ENV, cwd=directory)
        check_cancel()
        monitor.report(monitor.last_sizes, None, "verifying")
    elif not partial:
        raise apt_archives.ArchiveError("APT did not list an authenticated archive. Refresh package metadata and retry.")
    results = tuple(apt_archives.resolve(archive, directory, approved) for archive in plan)
    for archive, path in zip(plan, results):
        if not archive.uri.startswith("file:"):
            if partial and path != archive.transfer.paths[0]:
                # APT's subsequent no-download pass expects its own cache label.
                os.replace(path, archive.transfer.paths[0])
            monitor.verified(archive.transfer, archive.transfer.total)
    if approved != apt_archives.local_sources(action):
        raise apt_archives.ArchiveError("A local package changed while APT prepared the transaction.")
    if remote:
        phase("verification", "Located and verified all downloaded APT archives.")
    elif approved:
        phase("verification", "Using previously verified local archives. No additional downloads required.")
    return results


def inspect_install_archive(path):
    if not path.is_absolute() or path.suffix != ".deb" or path.resolve(strict=True) != path:
        raise apt_archives.ArchiveError("Local APT inputs require a canonical absolute .deb path.")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or not info.st_size):
        raise apt_archives.ArchiveError(f"Unsafe owner, permissions, or size for local archive {path}.")
    fields = deb_fields(run("/usr/bin/dpkg-deb", "-f", str(path),
                           "Package", "Version", "Architecture", capture=True))
    if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", fields.get("Package", "")) or
            not fields.get("Version") or fields.get("Architecture") not in
            {"all", run("/usr/bin/dpkg", "--print-architecture", capture=True).strip()}):
        raise apt_archives.ArchiveError(f"Invalid package identity or architecture in {path}.")
    digest = apt_archives.sha256(path)
    if fields["Package"] == broadcom.PACKAGE and (fields["Version"] != broadcom.VERSION or
            fields["Architecture"] != "amd64" or info.st_size != broadcom.SIZE or digest != broadcom.SHA256):
        raise apt_archives.ArchiveError("Broadcom archive no longer matches the reviewed release.")
    if fields["Package"] == "facelock" and (fields["Version"] != FACE_VERSION or
            fields["Architecture"] != "amd64" or digest != FACE_DEB_SHA256):
        raise apt_archives.ArchiveError("FaceLock archive no longer matches the reviewed release.")
    return fields, info.st_size, digest


def stage_install_targets(targets, directory):
    local = {}
    prepared = []
    for position, target in enumerate(targets):
        if "/" not in target and not target.endswith(".deb"):
            prepared.append(target)
            continue
        source = Path(target)
        identity = inspect_install_archive(source)
        path = directory / f"local-{position}.deb"
        shutil.copyfile(source, path)
        path.chmod(0o644)
        if inspect_install_archive(path) != identity:
            raise apt_archives.ArchiveError("Local archive changed while preparing the APT transaction.")
        local[path] = identity
        prepared.append(str(path))
    return tuple(prepared), local


def verify_apt_access(path, account):
    result = subprocess.run(("/usr/bin/test", "-r", str(path)), env=ENV, stdin=subprocess.DEVNULL,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=(), timeout=5)
    if result.returncode:
        raise apt_archives.ArchiveError(f"APT’s _apt sandbox user cannot read {path}.")


def install_command(cached, targets, local, directory):
    if not local:
        return (*cached, "--no-download", "install", *targets)
    # APT 3.2's --no-download path drops the directory of a volatile file:
    # archive before building dpkg's unpack arguments. Keep local acquisition
    # enabled and expose only local APT transport methods for the final pass.
    methods = directory / "local-methods"
    methods.mkdir()
    for method in ("file", "copy", "store"):
        (methods / method).symlink_to(Path("/usr/lib/apt/methods") / method)
    return (*cached, "-o", f"Dir::Bin::Methods={methods}", "install", *targets)


def apt_install(targets):
    phase("verification", "Checking package-manager state and simulating the transaction.")
    if run("/usr/bin/dpkg", "--audit", capture=True).strip():
        raise OperationError("dpkg reports an incomplete transaction. Resolve it with your package administrator, then retry.")
    cmd = (*APT, "--no-remove", "--no-upgrade", "--no-install-recommends",
           "-o", "DPkg::Lock::Timeout=15", "-o", "APT::Sandbox::User=_apt")
    with tempfile.TemporaryDirectory(prefix="biometric-manager-archives-") as tmp:
        archives = Path(tmp)
        archives.chmod(0o755)
        targets, local = stage_install_targets(targets, archives)
        account = pwd.getpwnam("_apt") if local else None
        for path in local:
            verify_apt_access(path, account)
        simulate = (*cmd, "--simulate", "install", *targets)
        stage("APT plan: " + shlex.join(simulate))
        try:
            simulation = run(*simulate, capture=True)
        except OperationError as exc:
            raise PreflightError(f"APT could not resolve the transaction. {exc}") from exc
        validate_simulation(simulation)
        cached = (*cmd, "-o", f"Dir::Cache::archives={archives}", "-o",
                  "APT::Keep-Downloaded-Packages=true", "--assume-yes")
        apt_download(cached, ("--download-only", "install", *targets), archives, partial=True)
        check_cancel()
        for path, identity in local.items():
            if inspect_install_archive(path) != identity:
                raise apt_archives.ArchiveError("A local archive changed after dependency acquisition.")
            verify_apt_access(path, account)
        command = install_command(cached, targets, local, archives)
        phase("installation", "Installing verified packages. Cancellation is unavailable during this transaction.")
        stage("APT transaction: " + shlex.join(command))
        run(*command, timeout=None)
    phase("verification", "Checking the installed packages.")

def fingerprint_targets(missing):
    import apt

    cache = apt.Cache()
    targets = []
    for name in missing:
        candidate = cache[name].candidate if name in cache else None
        origins = [o for o in candidate.origins if o.archive != "now"] if candidate else []
        if not origins or not all(o.trusted and o.origin == "Ubuntu" and o.archive in
                                  {"resolute", "resolute-updates", "resolute-security"} for o in origins):
            raise OperationError(f"No trusted Ubuntu resolute candidate for {name}.")
        targets.append(f"{name}={candidate.version}")
    return tuple(targets)


def find_fingerprint_debs(directory, missing):
    paths = {}
    for package in directory.glob("*.deb"):
        name = run("/usr/bin/dpkg-deb", "-f", str(package), "Package", capture=True).strip()
        if name not in missing or name in paths:
            raise OperationError("Unexpected fingerprint package in the download.")
        paths[name] = package
    if set(paths) != set(missing):
        raise OperationError("The expected fingerprint package downloads were incomplete.")
    if "libpam-fprintd" in paths:
        extracted = directory / "profile"
        run("/usr/bin/dpkg-deb", "-x", str(paths["libpam-fprintd"]), str(extracted))
        profile = (extracted / "usr/share/pam-configs/fprintd").read_text()
        if re.findall(r"^Default:[ \t]*(\S+)[ \t]*$", profile, re.MULTILINE) != ["no"]:
            raise OperationError("The downloaded fingerprint PAM profile is not explicitly opt-in.")
    return tuple(paths[name] for name in missing)


def digest_config():
    return hashlib.sha256(CONFIG.read_bytes()).hexdigest()


def write_marker(value):
    STATE.mkdir(mode=0o700, exist_ok=True)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise OperationError("The initial setup state directory has unsafe ownership or permissions.")
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as file:
        file.write(value + "\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, MARKER)


def install(engine, architecture):
    from .services import bus_findings
    from .model import State

    installed = installed_names()
    readers, _, _ = detect() if engine == "fingerprint" else ((), (), False)
    cv3_verified = (len(readers) == 1 and readers[0].usb_id == "0a5c:5843" and
                    readers[0].status == "Unknown" and bus_findings()[-1].state == State.DETECTED)
    existing = engine == "face" and face_present(installed)
    plan = build_plan(engine, installed, True, architecture, readers, existing, cv3_verified)
    if plan.blocked:
        raise OperationError(plan.blocked)
    if engine == "fingerprint":
        missing = tuple(name for name in FINGER_PACKAGES if name not in installed)
        with tempfile.TemporaryDirectory(prefix="biometric-manager-") as tmp:
            directory = Path(tmp)
            apt_download(APT, ("download", *fingerprint_targets(missing)), directory)
            packages = find_fingerprint_debs(directory, missing)
            apt_install(tuple(str(path) for path in packages))
        if not set(FINGER_PACKAGES) <= installed_names():
            raise OperationError("The fingerprint packages could not be verified after installation.")
        stage("Verified: fprintd and libpam-fprintd are installed.")
        return
    mode = reinstall.check(recorded_face_version())
    before = reinstall.fingerprints()
    with tempfile.TemporaryDirectory(prefix="biometric-manager-") as tmp:
        package = fetch_face(Path(tmp))
        write_marker("reinstalling:" + digest_config() if mode == "reuse" else "installing")
        apt_install((str(package),))
    verify_face_version()
    if mode == "reuse":
        if reinstall.fingerprints() != before:
            raise OperationError("Installation changed retained FaceLock files. Review them before starting the daemon.")
        if reinstall.uses_standard_models(tomllib.loads(CONFIG.read_text())):
            prefetch(ENV)
        write_marker("configured:" + digest_config())
        stage("Verified: FaceLock was reinstalled. Profiles, configuration and the sealed key were kept.")
        return
    write_marker("pending:" + digest_config())
    stage("Verified: the reviewed FaceLock package is installed.")


def recorded_face_version():
    """The version dpkg remembers after removal, or an empty string."""
    try:
        status = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "facelock",
                     capture=True).split()
    except OperationError:
        return ""
    return status[1] if len(status) == 2 and status[0] != "not-installed" else ""


def verify_face_version():
    status = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status} ${Version} ${Architecture}",
                 "facelock", capture=True).strip()
    if status != f"installed {FACE_VERSION} amd64":
        raise OperationError("The installed FaceLock version does not match the reviewed Ubuntu release.")


def unit(*properties):
    return dict(line.split("=", 1) for line in run(
        *SYSTEMCTL, "show", "--property=" + ",".join(properties), FACE_UNIT, capture=True
    ).splitlines() if "=" in line)


def configured_with_tpm():
    with CONFIG.open("rb") as file:
        return tomllib.load(file).get("encryption", {}).get("method") == "tpm"


def verify_daemon():
    state = unit("ActiveState", "MainPID")
    if state.get("ActiveState") != "active":
        raise OperationError("The FaceLock service is not active.")
    if not configured_with_tpm():
        raise OperationError("FaceLock is running, but its configuration does not select TPM encryption.")
    if not facelock_owner_matches(state.get("MainPID")):
        raise OperationError("FaceLock is running, but its process does not own the expected system D-Bus name.")
    try:
        reply = run("/usr/bin/busctl", "--system", "--auto-start=no", "--timeout=5",
                    "call", FACE_BUS, "/org/facelock/Daemon", FACE_BUS, "Ping", capture=True)
    except OperationError as exc:
        raise OperationError("FaceLock did not answer the system D-Bus health check.") from exc
    if reply.strip() != 's "pong"':
        raise OperationError("The running FaceLock service returned an unexpected D-Bus health reply.")
    if not facelock_owner_matches(state.get("MainPID")):
        raise OperationError("The FaceLock D-Bus owner changed during the health check.")


def confirm_daemon_start():
    for delay in (0.25, 0.75, None):
        try:
            verify_daemon()
            return
        except OperationError:
            if delay is None:
                raise
            time.sleep(delay)


def reconcile_healthy_marker():
    try:
        checkpoint = MARKER.read_text().strip()
    except FileNotFoundError:
        return
    digest = digest_config()
    ready = checkpoint == f"ready:{digest}" or checkpoint.startswith(f"ready:{digest}:")
    configured = checkpoint == f"configured:{digest}"
    if checkpoint.startswith("configuring:"):
        configured = completed_base_setup(tomllib.loads(CONFIG.read_text()))
    if ready or configured:
        write_marker(f"complete:{digest}")


def finish_running_daemon():
    if unit("ActiveState").get("ActiveState") != "active":
        return False
    # The package starts the daemon with its default configuration as soon as models exist. That
    # unconfigured process is not a finished setup: only a daemon whose configuration selects TPM
    # encryption can be verified here. Anything else continues to initial configuration or diagnosis.
    if not configured_with_tpm():
        return False
    try:
        confirm_daemon_start()
    except OperationError as exc:
        report_daemon_problem(daemon_problem(str(exc)))
    reconcile_healthy_marker()
    event("daemon-healthy")
    stage("Verified: the running FaceLock daemon answered its system D-Bus health check with TPM configured.")
    return True


@dataclass(frozen=True)
class DaemonProblem:
    detail: str
    fix: bool
    fingerprint: str
    tpm_denied: bool = False


def daemon_problem(fallback=""):
    properties = unit("FragmentPath", "DropInPaths", "User", "Group", "ActiveState",
                      "InvocationID", "SupplementaryGroups", "CapabilityBoundingSet", "Result",
                      "DevicePolicy", "PrivateDevices", "NeedDaemonReload", "NRestarts")
    state = properties.get("ActiveState")
    if state == "active":
        detail = fallback or "FaceLock is running. No startup repair is indicated."
        return DaemonProblem(detail, False, "")
    entries = ""
    # systemd reports Result=success again while a restart attempt is starting.
    restarting = state == "activating" and properties.get("NRestarts", "0") not in {"", "0"}
    if state in {"failed", "activating", "inactive"} and (properties.get("Result") != "success" or restarting):
        try:
            entries = run("/usr/bin/journalctl", "--no-pager", "-b", "-n", "180", "-o", "json",
                          "_SYSTEMD_UNIT=" + FACE_UNIT, "_EXE=/usr/bin/facelock", capture=True)
        except (OperationError, subprocess.SubprocessError):
            pass
    groups = {}
    for line in entries.splitlines():
        try:
            row = json.loads(line)
            invocation, message = row.get("_SYSTEMD_INVOCATION_ID"), journal_message(row)
            if invocation and isinstance(message, str):
                groups.setdefault(invocation, []).append(message)
        except (ValueError, AttributeError):
            continue
    # In a restart loop the current invocation may still be initializing.
    # Use the latest invocation with an error, never a TPM line from an older failure.
    errors = []
    for messages in reversed(tuple(groups.values())):
        errors = [line for line in messages if re.search(r"^ERROR:|\sERROR\s|^Error:|permission denied", line, re.I)]
        if errors:
            break
    journal = "\n".join(errors)
    denied = next((line for line in errors if "/dev/tpmrm0" in line and
                   re.search(r"permission denied|EACCES", line, re.I)), "")
    result = properties.get("Result")
    reason = "Could not open /dev/tpmrm0: Permission denied." if denied else (
        errors[-1] if errors else fallback or
        (f"systemd result: {result}" if result and result != "success"
         else f"The service is {state or 'in an unknown state'}; no startup error was recorded."))

    reason = re.sub(r"^\d{4}-\d{2}-\d{2}T\S+\s+", "", reason)[:600]
    try:
        info = Path("/dev/tpmrm0").stat()
        device = (info.st_uid, info.st_gid, info.st_mode)
    except OSError:
        info, device = None, None
    try:
        gid = grp.getgrnam("tss").gr_gid
    except KeyError:
        gid = None
    fix = bool(denied and info and gid is not None and configured_with_tpm()
               and tpm_permission_evidence(properties, info, gid, journal))
    detail = (f"FaceLock daemon startup failed. {reason}" if errors or (result and result != "success")
              else reason)
    if fix:
        detail += " The tss group has access, but the service lacks that supplementary group."
    elif denied:
        detail += (" The tss group does not exist." if gid is None else
                   " Existing overrides or device permissions require administrator review.")
    effective = {k: v for k, v in properties.items()
                 if k not in {"InvocationID", "ActiveState", "Result", "NRestarts"}}
    signature = hashlib.sha256(repr((effective, device, gid, reason)).encode()).hexdigest()
    return DaemonProblem(detail, fix, signature, bool(denied))


def report_daemon_problem(problem):
    event("daemon-problem", detail=problem.detail, recommended=problem.fix)
    raise OperationError(problem.detail)


SETUP_OUTPUTS = ("/etc/facelock/encryption.key.sealed", "/etc/facelock/.setup-complete")


def daemon_predates_setup():
    """True when the running daemon started before initial configuration wrote its key and marker."""
    properties = unit("ActiveState", "ActiveEnterTimestampMonotonic")
    if properties.get("ActiveState") != "active":
        return False
    try:
        age = time.monotonic() - int(properties["ActiveEnterTimestampMonotonic"]) / 1_000_000
    except (KeyError, ValueError):
        return False
    written = []
    for path in SETUP_OUTPUTS:
        try:
            written.append(os.lstat(path).st_mtime)
        except OSError:
            pass
    return bool(written) and time.time() - age < max(written) - 1


def start_daemon(checkpoint):
    digest = digest_config()
    if daemon_predates_setup():
        # A daemon that started with the default configuration has not loaded the sealed key.
        phase("configuration", "Restarting FaceLock so it loads the new TPM-sealed configuration.")
        try:
            run(*SYSTEMCTL, "restart", FACE_UNIT, timeout=120)
        except (OperationError, subprocess.SubprocessError):
            pass  # The verification below reports the actual daemon problem.
    phase("verification", "Checking the configured daemon and its system D-Bus endpoint.")
    try:
        verify_daemon()
    except OperationError as exc:
        if unit("ActiveState").get("ActiveState") == "active":
            report_daemon_problem(daemon_problem(str(exc)))
        problem = daemon_problem()
        if problem.tpm_denied or checkpoint == f"ready:{digest}:{problem.fingerprint}":
            report_daemon_problem(problem)
        phase("configuration", "Starting the configured FaceLock daemon only.")
        try:
            run(*SYSTEMCTL, "start", FACE_UNIT, timeout=120)
            confirm_daemon_start()
        except (OperationError, subprocess.SubprocessError) as exc:
            problem = daemon_problem(str(exc) if unit("ActiveState").get("ActiveState") == "active" else "")
            write_marker(f"ready:{digest}:{problem.fingerprint}")
            report_daemon_problem(problem)
    write_marker("complete:" + digest)
    stage("Verified: FaceLock is active with TPM encryption and answered its D-Bus health check.")


def recoverable_configuration(config):
    """Allow only the deltas produced by the pinned standard setup command."""
    device = config.get("device", {})
    camera = device.pop("path", None)
    if camera is not None and (not isinstance(camera, str) or not re.fullmatch(r"/dev/video(?:[0-9]|[1-5][0-9]|6[0-3])", camera)):
        return False
    recognition = config.get("recognition", {})
    expected = {"detector_model": MODELS[0][1], "detector_sha256": MODELS[0][3],
                "embedder_model": MODELS[1][1], "embedder_sha256": MODELS[1][3],
                "execution_provider": "cpu"}
    for key, value in expected.items():
        if recognition.pop(key, value) != value:
            return False
    encryption = config.get("encryption", {})
    if encryption.pop("method", "tpm") != "tpm":
        return False
    options = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(options).hexdigest() == "74f61a7a5da212af1b5a390b6c8622fe952a1e3c4249d9bc37b42a40c75a80e8"


def configure():
    verify_face_version()
    if finish_running_daemon():
        return
    try:
        pending = MARKER.read_text().strip()
    except OSError:
        raise OperationError("Initial configuration is only available for a fresh wizard installation.") from None
    digest = digest_config()
    if pending == "ready:" + digest or pending.startswith(f"ready:{digest}:"):
        start_daemon(pending)
        return
    if pending == "reinstalling:" + digest:
        # The helper stopped after APT. Retained data was checked before installation.
        reinstall.check(FACE_VERSION)
        write_marker("configured:" + digest)
        enable_daemon(digest)
        return
    if pending == "configured:" + digest:
        enable_daemon(digest)
        return
    with CONFIG.open("rb") as file:
        config = tomllib.load(file)
    if pending != "pending:" + digest_config():
        recovering = pending == "installing" or pending.startswith(("pending:", "configuring:"))
        if not recovering or not recoverable_configuration(tomllib.loads(CONFIG.read_text())):
            raise OperationError("FaceLock configuration differs from the wizard's known setup state. Review it before retrying.")
    if pending.startswith("configuring:") and completed_base_setup(config):
        write_marker("configured:" + digest)
        enable_daemon(digest)
        return
    _, cameras, tpm2 = detect()
    if not tpm2 or not Path("/dev/tpmrm0").is_char_device() or not any(c.supports_ir_setup for c in cameras):
        raise OperationError("Initial configuration requires TPM 2.0 and an IR-capable V4L2 candidate.")
    model_dir = config.get("daemon", {}).get("model_dir", str(MODEL_DIR))
    if model_dir != str(MODEL_DIR):
        raise OperationError("Initial setup requires the standard FaceLock model directory.")
    prefetch(ENV)
    phase("configuration", "Configuring TPM encryption and the FaceLock daemon. This step must finish once started.")
    write_marker("configuring:" + digest_config())
    run(*SETUP, timeout=1200)
    digest = digest_config()
    write_marker("configured:" + digest)
    enable_daemon(digest)


def completed_base_setup(config):
    from .face_models import matches

    return (config.get("encryption", {}).get("method") == "tpm" and
            recoverable_configuration(json.loads(json.dumps(config))) and
            Path("/etc/facelock/.setup-complete").is_file() and
            Path("/etc/facelock/encryption.key.sealed").is_file() and
            all(matches(MODEL_DIR / filename, size, checksum)
                for _, filename, size, checksum in MODELS))


def only_our_override():
    """True when the packaged unit has exactly the reviewed TPM drop-in."""
    properties = unit("FragmentPath", "DropInPaths")
    try:
        return (properties.get("FragmentPath") == UNIT_PATH and properties.get("DropInPaths") == str(DROP)
                and not DROP.is_symlink() and DROP.read_bytes() == DROP_CONTENT)
    except OSError:
        return False


def enable_daemon(digest):
    phase("configuration", "Validating and enabling the FaceLock systemd and D-Bus assets.")
    if only_our_override():
        # FaceLock 0.3.0 refuses "setup --systemd" when any local drop-in exists,
        # including the TPM group repair. The packaged assets are already installed.
        run(*SYSTEMCTL, "daemon-reload")
        run(*SYSTEMCTL, "enable", FACE_UNIT, timeout=120)
    else:
        run("/usr/bin/facelock", "setup", "--systemd", timeout=120)
    write_marker("ready:" + digest)
    start_daemon("ready:" + digest)


def tpm_permission_evidence(properties, info, tss_gid, journal):
    groups = properties.get("SupplementaryGroups", "").split()
    return (properties.get("FragmentPath") == UNIT_PATH and
            not properties.get("DropInPaths") and properties.get("User") in {"", "root"} and
            properties.get("Group", "") in {"", "root"} and
            properties.get("PrivateDevices", "no") == "no" and
            properties.get("DevicePolicy", "auto") == "auto" and
            properties.get("NeedDaemonReload", "no") == "no" and
            properties.get("ActiveState") in {"failed", "activating", "inactive"} and
            "tss" not in groups and str(tss_gid) not in groups and
            stat.S_ISCHR(info.st_mode) and info.st_gid == tss_gid and info.st_uid != 0 and
            info.st_mode & 0o060 == 0o060 and info.st_mode & 0o006 != 0o006 and
            any("/dev/tpmrm0" in line and re.search(r"permission denied|EACCES", line, re.I)
                for line in journal.splitlines()))


def not_tpm_reason():
    """Explain why TPM diagnosis does not apply, without treating setup in progress as a fault."""
    try:
        checkpoint = MARKER.read_text().strip()
    except OSError:
        checkpoint = ""
    if checkpoint.startswith("pending:"):
        return ("FaceLock is installed but initial configuration has not run yet. TPM encryption is "
                "selected by Configure FaceLock, so there is nothing to diagnose.")
    if checkpoint == "installing" or checkpoint.startswith("configuring:"):
        return ("Initial configuration did not finish. Run Configure FaceLock again; it resumes safely "
                "and keeps TPM encryption required.")
    return ("This FaceLock configuration does not use TPM encryption. Biometric Manager does not change it.")


def diagnose_tpm():
    phase("verification", "Checking the current FaceLock invocation and TPM device permissions.")
    verify_face_version()
    if finish_running_daemon():
        return
    if not configured_with_tpm():
        raise OperationError(not_tpm_reason())
    problem = daemon_problem()
    if not problem.fix:
        report_daemon_problem(problem)
    event("daemon-problem", detail=problem.detail, recommended=True)
    stage(problem.detail)


def fix_tpm():
    verify_face_version()
    if finish_running_daemon():
        return
    problem = daemon_problem()
    if not problem.fix:
        report_daemon_problem(problem)
    phase("configuration", "Applying the scoped FaceLock systemd override.")
    DROP_DIR.mkdir(mode=0o755, exist_ok=True)
    info = DROP_DIR.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        raise OperationError("The systemd drop-in directory has unsafe ownership or permissions.")
    with tempfile.NamedTemporaryFile(dir=DROP_DIR) as file:
        file.write(DROP_CONTENT)
        file.flush()
        os.fchmod(file.fileno(), 0o644)
        os.link(file.name, DROP)
    created = DROP.lstat()
    try:
        run(*SYSTEMCTL, "daemon-reload")
        run(*SYSTEMCTL, "restart", FACE_UNIT, timeout=120)
        phase("verification", "Verifying TPM configuration and the daemon’s D-Bus response.")
        confirm_daemon_start()
    except (OSError, OperationError, subprocess.SubprocessError):
        state = unit("ActiveState", "MainPID")
        if state.get("ActiveState") == "active" and facelock_owner_matches(state.get("MainPID")):
            stage("The daemon owns its system D-Bus name. The override was retained for health-check review.")
            raise
        current = DROP.lstat()
        if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino) and DROP.read_bytes() == DROP_CONTENT:
            DROP.unlink()
            run(*SYSTEMCTL, "daemon-reload")
            stage("Rolled back the Biometric Manager systemd override.")
        raise
    reconcile_healthy_marker()
    event("daemon-healthy")
    stage("Verified: FaceLock is active with the scoped tss override and answered its D-Bus health check.")


def save_face_settings(changes):
    from . import face_settings

    cameras = tuple(camera.path for camera in detect()[1] if camera.supports_ir_setup)

    def restart():
        run(*SYSTEMCTL, "restart", FACE_UNIT, timeout=120)
        confirm_daemon_start()

    before, after = face_settings.apply(
        changes, CONFIG, lambda: unit("ActiveState").get("ActiveState") == "active", restart,
        cameras, face_settings.available_providers())
    # Keep the setup checkpoint aligned with an approved edit so recovery stays accurate.
    try:
        checkpoint = MARKER.read_text().strip()
    except FileNotFoundError:
        checkpoint = ""
    if checkpoint == "complete:" + hashlib.sha256(before).hexdigest():
        write_marker("complete:" + hashlib.sha256(after).hexdigest())
    event("face-result", settings="saved")


PAM_DIR = Path("/etc/pam.d")
PARKED = STATE / "pam-symlinks"
STOCK_LINKS = {"gdm-smartcard": "/etc/alternatives/gdm-smartcard"}


def restore_pam_symlinks():
    """Put back any stock PAM symlink an interrupted removal left parked."""
    for name in STOCK_LINKS:
        parked, link = PARKED / name, PAM_DIR / name
        if parked.is_symlink():
            if os.path.lexists(link):
                raise OperationError(f"{link} exists while the stock link is parked in {PARKED}. Review both.")
            os.rename(parked, link)


@contextmanager
def stock_pam_symlinks_aside():
    """FaceLock's removal script refuses to scan /etc/pam.d while Ubuntu's gdm-smartcard symlink is there.

    Move only the exact stock link aside for the removal and always put it back. An interrupted
    run is repaired by the next helper start.
    """
    restore_pam_symlinks()
    moved = []
    for name, target in STOCK_LINKS.items():
        link = PAM_DIR / name
        if link.is_symlink() and os.readlink(link) == target:
            STATE.mkdir(mode=0o700, exist_ok=True)
            info = STATE.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
                raise OperationError("The initial setup state directory has unsafe ownership or permissions.")
            PARKED.mkdir(mode=0o700, exist_ok=True)
            os.rename(link, PARKED / name)
            moved.append(name)
    try:
        yield tuple(moved)
    finally:
        restore_pam_symlinks()


def remove_engine(name):
    from . import maintenance
    from .face_management import SERVICES, pam_inventory
    from .fingerprint_pam import fingerprint_rule, snapshot
    from . import pam
    from .model import State

    installed = installed_names()
    services, shared = set(), False
    if name == "remove-face":
        _, services = pam_inventory()
        for service in SERVICES:
            state = pam.inspect(service, module_labels={"pam_facelock.so": "FaceLock"}).state
            if state in {State.CONFIGURED, State.UNKNOWN}:
                services.add(service)
    else:
        shared = fingerprint_rule(snapshot()["common-auth"])
    phase("installation", "Removing only the reviewed engine packages. Data is kept.")
    with stock_pam_symlinks_aside() if name == "remove-face" else nullcontext():
        maintenance.remove(name, APT, run, installed, services, shared)
    remaining = installed_names() & set(maintenance.REMOVAL[name])
    if remaining:
        raise OperationError("The packages are still installed: " + ", ".join(sorted(remaining)))
    stage("Removed the engine packages. Profiles and configuration were kept.")


def main():
    try:
        name = operation(sys.argv[1:2])
        args = sys.argv[2:]
        if name in MANAGEMENT_OPERATIONS:
            from .face_management import dispatch, validated_args
            parameters = validated_args(name, tuple(args))
        elif name == "fingerprint-pam" and len(args) == 1 and args[0] in {"enable", "disable", "rollback"}:
            parameters = tuple(args)
        elif name == "import-face-models":
            if not args or not all(re.fullmatch(r"[a-z0-9_.]{1,40}", a) for a in args):
                raise OperationError("Unexpected setup arguments.")
            parameters = tuple(args)
        elif args or name == "fingerprint-pam":
            raise OperationError("Unexpected setup arguments.")
        if os.getuid() or os.geteuid():
            raise OperationError("Run the installed helper through Polkit.")
        if name == "fingerprint-pam":
            event("authorized")
        transfers.CLIENT_PIPE = stat.S_ISFIFO(os.fstat(0).st_mode)
        phase("preparation", "Checking the system and setup operation.")
        os.umask(0o022)
        caller = os.environ.get("PKEXEC_UID")
        os.environ.clear()
        os.environ.update(ENV)
        os.chdir("/")
        with os.fdopen(os.open("/run/biometric-manager.lock",
                               os.O_NOFOLLOW | os.O_CLOEXEC | os.O_CREAT | os.O_WRONLY, 0o600), "w") as lock:
            # Root only: anyone able to open this file could hold it and block every operation.
            os.fchmod(lock.fileno(), 0o600)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OperationError("Another Biometric Manager operation is running.") from None
            try:
                restore_pam_symlinks()
            except (OperationError, OSError) as exc:
                output(f"Warning: {exc}")
            target, architecture = target_platform()
            if not target or architecture not in {"amd64", "arm64"}:
                raise OperationError("This operation requires Ubuntu 26.04 on a supported architecture.")
            if name == "install-fingerprint":
                install("fingerprint", architecture)
            elif name == "install-broadcom":
                install_broadcom(architecture)
            elif name == "fingerprint-pam":
                from .fingerprint_pam import update
                from .face_management import authorized_user
                update(parameters[0], authorized_user(caller), run)
            elif name in {"remove-face", "remove-fingerprint"}:
                remove_engine(name)
            elif architecture != "amd64":
                raise OperationError("The verified FaceLock build requires amd64.")
            elif name == "install-face":
                install("face", architecture)
            elif name == "import-face-models":
                verify_face_version()
                phase("verification", "Checking the installed FaceLock version and model directory.")
                import_models(parameters)
                stage("Verified: the face models match their pinned SHA-256.")
            elif name == "configure-face":
                configure()
            elif name == "diagnose-tpm":
                diagnose_tpm()
            elif name == "fix-tpm":
                fix_tpm()
            elif name in MANAGEMENT_OPERATIONS:
                verify_face_version()
                dispatch(name, parameters, caller, run)
    except DownloadCancelled as exc:
        output(str(exc))
        return 2
    except (OperationError, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        output(f"Operation stopped: {exc}")
        return 1
    return 0
