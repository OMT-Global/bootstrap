"""Protected, source-pinned installation inputs for the optional Linux fleet read service."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
import re
import stat
import sys


class InstallationUnavailable(Exception):
    def __init__(self):
        super().__init__("Fleet read installation unavailable.")


def _require(value):
    if not value:
        raise InstallationUnavailable()


@dataclass(frozen=True)
class LaunchPolicy:
    node_sha256: str
    worker_sha256: str
    owner_public_key_hex: str  # raw Ed25519 public key
    minimum_epoch: int
    organization_id: int
    app_id: int
    broker_uid: int
    broker_gid: int
    controller_uid: int
    controller_gid: int


# Only a separately authorized, reviewed installation can set this source profile.
# The service accepts no alternative configuration path, trust key, or build pin.
_PROFILE: LaunchPolicy | None = None
_DIRECTORY = ("etc", "bootstrap", "fleet-read")
_NODE_LIMIT = 256 * 1024 * 1024
_WORKER_LIMIT = 64 * 1024 * 1024


@dataclass(frozen=True)
class Installation:
    policy: LaunchPolicy
    node_fd: int
    worker_fd: int
    controller_sha256: str
    enrollment: bytes
    signature: bytes


def _policy():
    p = _PROFILE
    _require(sys.platform == "linux" and isinstance(p, LaunchPolicy))
    for value in (p.node_sha256, p.worker_sha256, p.owner_public_key_hex):
        _require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64)
    for value in (p.app_id, p.organization_id, p.minimum_epoch):
        _require(type(value) is int and 0 <= value < 2**53)
    _require(p.app_id and p.organization_id)
    for value in (p.broker_uid, p.broker_gid, p.controller_uid, p.controller_gid):
        _require(type(value) is int and 0 < value < 2**31)
    _require(p.broker_uid != p.controller_uid and p.broker_gid != p.controller_gid)
    return p


@contextmanager
def _directory():
    # Work from '/' and keep each parent opened through its child lookup. An
    # untrusted process must not be able to rename any component of this root.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as opened:
        current = os.open("/", flags)
        opened.callback(os.close, current)
        for part in (*_DIRECTORY, None):
            info = os.fstat(current)
            _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
            if part is not None:
                current = os.open(part, flags, dir_fd=current)
                opened.callback(os.close, current)
        yield current


def _open_file(directory, name, limit, owner=0, private=False):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
                 and 0 < info.st_size <= limit and not info.st_mode & 0o7022)
        if private:
            _require(stat.S_IMODE(info.st_mode) == 0o400)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_stable(fd, limit, consume):
    before = os.fstat(fd)
    _require(0 < before.st_size <= limit)
    offset = 0
    while offset < before.st_size:
        data = os.pread(fd, min(1024 * 1024, before.st_size - offset), offset)
        _require(data)
        consume(data)
        offset += len(data)
    _require(not os.pread(fd, 1, offset) and _identity(os.fstat(fd)) == _identity(before))


def _public_record(directory, name, limit):
    with os.fdopen(_open_file(directory, name, limit), "rb", buffering=0) as source:
        data = bytearray()
        _read_stable(source.fileno(), limit, data.extend)
        return bytes(data)


def _copy_verified(source, destination, expected_digest, limit):
    digest = hashlib.sha256()

    def copy(data):
        digest.update(data)
        remaining = memoryview(data)
        while remaining:
            written = os.write(destination, remaining)
            _require(written > 0)
            remaining = remaining[written:]

    _read_stable(source, limit, copy)
    _require(digest.hexdigest() == expected_digest)


def _snapshot(directory, name, expected_digest, limit, *, executable):
    # The caller executes the read-only sealed inode. A later rename or in-place
    # write to the installed file cannot alter the measured bytes.
    with ExitStack() as temp:
        source = _open_file(directory, name, limit)
        temp.callback(os.close, source)
        if executable:
            _require(os.fstat(source).st_mode & 0o111 and os.pread(source, 4, 0) == b"\x7fELF")
        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        # Explicitly request executable memfds on newer Linux policy profiles.
        # An older kernel can use ordinary executable memfds or refuse the profile.
        if executable:
            flags |= getattr(os, "MFD_EXEC", 0)
        memfd = os.memfd_create("fleet-read-image", flags)
        temp.callback(os.close, memfd)
        _copy_verified(source, memfd, expected_digest, limit)
        os.fchmod(memfd, 0o555 if executable else 0o444)
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
        fcntl.fcntl(memfd, fcntl.F_ADD_SEALS, seals)
        _require(fcntl.fcntl(memfd, fcntl.F_GET_SEALS) & seals == seals)
        reader = os.open(f"/proc/self/fd/{memfd}", os.O_RDONLY | os.O_CLOEXEC)
        try:
            _require(os.path.samestat(os.fstat(reader), os.fstat(memfd)))
            return reader
        except BaseException:
            os.close(reader)
            raise


@contextmanager
def open_installation():
    """Acquire only public inputs; descriptors live until this context exits."""
    with ExitStack() as resources:
        try:
            policy = _policy()
            _require(os.getresuid() == (0, 0, 0))
            with _directory() as directory:
                node = _snapshot(directory, "node", policy.node_sha256, _NODE_LIMIT, executable=True)
                resources.callback(os.close, node)
                worker = _snapshot(directory, "worker.cjs", policy.worker_sha256, _WORKER_LIMIT, executable=False)
                resources.callback(os.close, worker)
                enrollment = _public_record(directory, "enrollment.json", 128 * 1024)
                signature = _public_record(directory, "enrollment.sig", 64)
                _require(len(signature) == 64)
            image = hashlib.sha256(b"bootstrap-fleet-read-image-v1\0"
                                   + bytes.fromhex(policy.node_sha256)
                                   + bytes.fromhex(policy.worker_sha256)).hexdigest()
        except (OSError, AttributeError, ValueError) as error:
            raise InstallationUnavailable() from error
        # The broker verifies the exact signed bytes, key, epoch, org and image
        # before issuing any grants. No private key is opened by this supervisor.
        yield Installation(policy, node, worker, image, enrollment, signature)


def open_broker_signer():
    """After the privilege drop, give the broker sole ownership of a read descriptor."""
    try:
        policy = _policy()
        _require(os.getresuid() == (policy.broker_uid,) * 3
                 and os.getresgid() == (policy.broker_gid,) * 3 and not os.getgroups())
        with _directory() as directory:
            return _open_file(directory, "app-signing-key.pem", 16 * 1024, policy.broker_uid, private=True)
    except (OSError, AttributeError, ValueError) as error:
        raise InstallationUnavailable() from error
