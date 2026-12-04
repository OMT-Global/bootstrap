"""Run one enrolled fleet read under separate Linux controller and broker identities."""
import ctypes
import errno
import fcntl
import json
import math
import os
import selectors
import signal
import stat
import sys
import time


MAX_INPUT_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_WORKER_BYTES = 16 * 1024 * 1024
MAX_SECONDS = 300
BLOCK = 65536


class ReadLaunchError(Exception):
    """Startup, transport or cleanup could not be confirmed."""


def _require(condition):
    if not condition:
        raise ReadLaunchError("Fleet read process qualification failed.")


# Both roles read the same sealed open file description. Positional reads preserve
# independent offsets. The worker gets its normal CommonJS argv and builtin require.
# Check close-on-exec before executing its code; unsupported Node builds fail closed.
_BOOT = """
const fs = require('node:fs');
const role = process.argv[1];
for (const fd of role === 'broker' ? [3, 4] : [3]) {
  const info = fs.readFileSync('/proc/self/fdinfo/' + fd, 'utf8');
  const match = /^flags:\\s*([0-7]+)$/m.exec(info);
  if (!match || !(parseInt(match[1], 8) & 0o2000000)) process.exit(126);
}
const size = fs.fstatSync(5).size;
if (size < 1 || size > 16777216) process.exit(126);
const code = Buffer.alloc(size);
for (let offset = 0; offset < size;) {
  const n = fs.readSync(5, code, offset, size - offset, offset);
  if (!n) process.exit(126);
  offset += n;
}
fs.closeSync(5);
const filename = '/fleet/read-worker.cjs';
process.argv.splice(1, 0, filename);
const worker = {exports: {}};
require('node:vm').compileFunction(new TextDecoder('utf-8', {fatal: true}).decode(code),
  ['exports', 'require', 'module', '__filename', '__dirname'], {filename})
  .call(worker.exports, worker.exports, require, worker, filename, '/fleet');
"""


def _sealed(fd):
    _require(type(fd) is int and fd >= 0 and stat.S_ISREG(os.fstat(fd).st_mode))
    required = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
    _require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required == required)


def _unique_object(items):
    result = {}
    for name, value in items:
        _require(name not in result)
        result[name] = value
    return result


def _decode_envelope(raw, limit):
    _require(0 < len(raw) <= limit)
    envelope = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_unique_object)
    _require(isinstance(envelope, dict) and set(envelope) == {"exitCode", "output"})
    code = envelope["exitCode"]
    _require(type(code) is int and code in (0, 1) and type(envelope["output"]) is str)
    output = envelope["output"].encode("utf-8")
    _require(len(output) <= limit)
    return code, output


def _open_signer():
    if __package__:
        from .read_installation import open_broker_signer
    else:
        from read_installation import open_broker_signer
    return open_broker_signer()


def _child(role, uid, gid, endpoint, input_fd, output_fd, node_fd, worker_fd, parent):
    os.setpgid(0, 0)
    os.chdir("/")
    os.umask(0o077)
    # Load libc before dropping privileges, use only fixed, numeric process controls.
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    _require(prctl(38, 1, 0, 0, 0) == 0)  # PR_SET_NO_NEW_PRIVS
    mappings = {
        0: input_fd, 1: output_fd, 2: os.open("/dev/null", os.O_WRONLY | os.O_CLOEXEC),
        3: endpoint, 5: worker_fd,
    }
    executable = fcntl.fcntl(node_fd, fcntl.F_DUPFD_CLOEXEC, 16)
    # Move all sources clear of the fixed ABI before replacing any low-numbered fd.
    safe = {dest: fcntl.fcntl(src, fcntl.F_DUPFD_CLOEXEC, 16) for dest, src in mappings.items()}
    for dest, src in safe.items():
        os.dup2(src, dest, inheritable=True)
    keep = set(mappings) | {executable}
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise
    # Purge incidental root-owned descriptors before the worker UID ever owns the process.
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    _require(os.getgroups() == [] and os.getresgid() == (gid,) * 3 and os.getresuid() == (uid,) * 3)
    # Linux clears this flag when credentials change. Arm it after the identity drop.
    _require(prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent)
    with open("/proc/self/status", encoding="ascii") as proc:
        status = dict(line.split(":", 1) for line in proc if ":" in line)
    _require(all(int(status[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapAmb", "CapInh")))
    _require(status["NoNewPrivs"].strip() == "1")
    if role == "broker":
        key = _open_signer()
        if key != 4:
            os.dup2(key, 4)
            os.close(key)
        os.set_inheritable(4, True)
    os.execve(executable, ["node", "--input-type=commonjs", "--eval", _BOOT, role], {})


def _stop_and_reap(children):
    # Keep exited processes waitable during supervision. Their PIDs and group IDs
    # cannot be recycled while we signal the original group/direct child here.
    for pid in children:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (PermissionError, ProcessLookupError):
            # Some kernels refuse a signal to a group containing only a zombie.
            # Confirm the group actually disappears below before releasing output.
            pass
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    pending = set(children)
    deadline = time.monotonic() + 2
    while pending:
        for pid in tuple(pending):
            found, _ = os.waitpid(pid, os.WNOHANG)
            if found:
                pending.remove(pid)
        if pending:
            _require(time.monotonic() < deadline)
            time.sleep(0.01)
    for pid in children:
        while True:
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                break
            _require(time.monotonic() < deadline)
            time.sleep(0.01)


def _monitor(children, streams, deadline, limit):
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        for fd, (name, data) in streams.items():
            os.set_blocking(fd, False)
            if data is None:
                selector.register(fd, selectors.EVENT_READ, (name, None))
            else:
                selector.register(fd, selectors.EVENT_WRITE, (name, memoryview(data)))
        completed = set()
        while selector.get_map() or len(completed) != len(children):
            remaining = deadline - time.monotonic()
            _require(remaining > 0)
            for pid in children:
                if pid in completed:
                    continue
                state = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if state is not None:
                    _require(state.si_code == os.CLD_EXITED and state.si_status == 0)
                    completed.add(pid)
            for key, _ in selector.select(min(0.05, remaining)):
                name, data = key.data
                fd = key.fd
                try:
                    if data is None:
                        chunk = os.read(fd, BLOCK)
                        if chunk:
                            _require(name == "controller" and len(output) + len(chunk) <= limit)
                            output.extend(chunk)
                            continue
                    else:
                        sent = os.write(fd, data[:BLOCK])
                        _require(sent > 0)
                        if sent < len(data):
                            selector.modify(fd, selectors.EVENT_WRITE, (name, data[sent:]))
                            continue
                except BlockingIOError:
                    continue
                selector.unregister(fd)
                os.close(fd)
                del streams[fd]
    return _decode_envelope(output, limit)


def _run(*, node_fd, worker_fd, controller_uid, controller_gid, broker_uid, broker_gid,
         controller_input, broker_input, timeout_seconds, max_output_bytes):
    import socket

    _require(sys.platform == "linux" and os.execve in os.supports_fd and os.getresuid() == (0, 0, 0))
    _require(len(os.listdir("/proc/self/task")) == 1 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)
    identities = ((controller_uid, controller_gid), (broker_uid, broker_gid))
    _require(all(type(n) is int and 0 < n < 2**32 - 1 for pair in identities for n in pair))
    _require(controller_uid != broker_uid and controller_gid != broker_gid)
    _require(all(type(data) is bytes and 0 < len(data) <= MAX_INPUT_BYTES for data in (controller_input, broker_input)))
    _require(type(timeout_seconds) in (int, float) and math.isfinite(timeout_seconds) and 0 < timeout_seconds <= MAX_SECONDS)
    _require(type(max_output_bytes) is int and 0 < max_output_bytes <= MAX_OUTPUT_BYTES)
    _sealed(node_fd)
    _sealed(worker_fd)
    _require(os.pread(node_fd, 4, 0) == b"\x7fELF" and 0 < os.fstat(worker_fd).st_size <= MAX_WORKER_BYTES)
    deadline = time.monotonic() + timeout_seconds
    parent = os.getpid()
    children = []
    streams = {}
    transient = set()
    try:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with left, right:
            roles = (("broker", left, broker_uid, broker_gid, broker_input),
                     ("controller", right, controller_uid, controller_gid, controller_input))
            for role, endpoint, uid, gid, data in roles:
                reader, writer = os.pipe2(os.O_CLOEXEC)
                transient.update((reader, writer))
                stdout, out_writer = os.pipe2(os.O_CLOEXEC)
                transient.update((stdout, out_writer))
                pid = os.fork()
                if pid == 0:
                    try:
                        _child(role, uid, gid, endpoint.fileno(), reader, out_writer, node_fd, worker_fd, parent)
                    except BaseException:
                        os._exit(125)
                    os._exit(125)
                children.append(pid)
                try:
                    os.setpgid(pid, pid)
                except PermissionError:
                    _require(os.getpgid(pid) == pid)
                for fd in (reader, out_writer):
                    os.close(fd)
                    transient.remove(fd)
                streams[writer] = (role, data)
                streams[stdout] = (role, None)
                transient.difference_update((writer, stdout))
        return _monitor(children, streams, deadline, max_output_bytes)
    finally:
        try:
            for fd in set(streams) | transient:
                os.close(fd)
        finally:
            _stop_and_reap(children)


def run_read_processes(*, node_fd, worker_fd, controller_uid, controller_gid, broker_uid, broker_gid,
                       controller_input, broker_input, timeout_seconds=MAX_SECONDS,
                       max_output_bytes=MAX_OUTPUT_BYTES):
    """Return (domain exit code, UTF-8 report) after both workers have closed successfully.

    The protected caller owns and authenticates both sealed files and supplies the
    enrolled numeric identities. This function never opens a broker key in the caller.
    """
    try:
        return _run(node_fd=node_fd, worker_fd=worker_fd, controller_uid=controller_uid,
                    controller_gid=controller_gid, broker_uid=broker_uid, broker_gid=broker_gid,
                    controller_input=controller_input, broker_input=broker_input,
                    timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RuntimeError, RecursionError):
        raise ReadLaunchError("Fleet read processes did not complete.") from None
