"""Local process-supervisor checks. The privileged Linux path uses fabricated inputs only."""
import contextlib
import fcntl
import importlib.util
import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

PROCESSES = Path(__file__).resolve().parents[2] / "scripts/fleet/read_processes.py"
spec = importlib.util.spec_from_file_location("read_processes_fixture", PROCESSES)
processes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(processes)
GOOD = b'{"output":"fixture","exitCode":0}'
BLOCKED = b'{"output":"qualified block","exitCode":1}'


class Envelope(unittest.TestCase):
    def test_completed_and_blocked_are_both_reports(self):
        self.assertEqual(processes._decode_envelope(GOOD, 50), (0, b"fixture"))
        self.assertEqual(processes._decode_envelope(BLOCKED, 50), (1, b"qualified block"))

    def test_rejects_bad_frames(self):
        for frame in (b"", b"{}", b"[]", b"null", b'{"output":false,"exitCode":0}',
                      b'{"output":"x","exitCode":true}', b'{"output":"x","exitCode":2}',
                      b'{"output":"x","exitCode":0,"extra":true}', GOOD + GOOD,
                      b'{"output":"a","output":"b","exitCode":0}', b"\xff", b"X" * 65):
            with self.subTest(frame=frame), self.assertRaises((processes.ReadLaunchError, ValueError)):
                processes._decode_envelope(frame, 64)

    def test_unsupported_host_stops_before_opening_any_role(self):
        with patch.object(sys, "platform", "darwin"), patch.object(processes, "_open_signer") as open_key:
            with self.assertRaises(processes.ReadLaunchError):
                launch(-1, -1)
            open_key.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" or hasattr(os, "waitid"),
                     "non-Linux process fixture requires waitid to observe exits without reaping")
class PipeSupervisor(unittest.TestCase):
    def fixture(self, text=GOOD, broker_text=b"", broker_exit=0, controller_exit=0,
                delay=0.005, timeout=0.6, max_output=64):
        children = []
        streams = {}
        try:
            for name, data, code, hold in (("broker", broker_text, broker_exit, delay),
                                           ("controller", text, controller_exit, 0)):
                out, write_out = os.pipe()
                read_in, send = os.pipe()
                pid = os.fork()
                if pid == 0:
                    try:
                        os.setpgid(0, 0)
                        for fd in (out, send, *streams):
                            os.close(fd)
                        if os.read(read_in, 64) != b"input-" + name.encode():
                            os._exit(65)
                        os.write(write_out, data)
                        os.close(write_out)
                        time.sleep(hold)
                        os._exit(code)
                    except BaseException:
                        os._exit(66)
                children.append(pid)
                os.setpgid(pid, pid)
                os.close(write_out)
                os.close(read_in)
                streams[out] = (name, None)
                streams[send] = (name, b"input-" + name.encode())
            return processes._monitor(children, streams, time.monotonic() + timeout, max_output)
        finally:
            for fd in streams:
                os.close(fd)
            processes._stop_and_reap(children)
            for pid in children:
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)

    def test_reports_only_after_broker_exits(self):
        before = time.monotonic()
        self.assertEqual(self.fixture(delay=0.12), (0, b"fixture"))
        self.assertGreaterEqual(time.monotonic() - before, 0.12)

    def test_relay_domain_block(self):
        self.assertEqual(self.fixture(text=BLOCKED), (1, b"qualified block"))

    def test_rejects_broker_output_even_when_valid_controller_report_exists(self):
        with self.assertRaises(processes.ReadLaunchError):
            self.fixture(broker_text=b"suppressed")

    def test_rejects_child_exit_even_after_valid_controller_report(self):
        for overrides in (dict(broker_exit=9), dict(controller_exit=1)):
            with self.subTest(overrides=overrides), self.assertRaises(processes.ReadLaunchError):
                self.fixture(**overrides)

    def test_output_limit_and_timeout_reap_both_children(self):
        for overrides in (dict(max_output=len(GOOD) - 1), dict(delay=1, timeout=.08)):
            with self.subTest(overrides=overrides), self.assertRaises(processes.ReadLaunchError):
                self.fixture(**overrides)


def launch(node_fd, worker_fd, request=b"{}", **overrides):
    args = dict(node_fd=node_fd, worker_fd=worker_fd, controller_uid=59861, controller_gid=59861,
                broker_uid=59862, broker_gid=59862, controller_input=request, broker_input=b"{}",
                timeout_seconds=5)
    args.update(overrides)
    return processes.run_read_processes(**args)


# No identity, endpoint or authorizing data is shared with the external environment.
LINUX_WORKER = rb"""
const fs = require('node:fs');
const net = require('node:net');
const {spawnSync} = require('node:child_process');
const role = process.argv[2];
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const socket = new net.Socket({fd: 3, readable: true, writable: true});
const data = () => new Promise((resolve, reject) => {
  socket.once('data', bytes => resolve(bytes.toString())); socket.once('error', reject);
});
const euid = process.geteuid();
const roleUid = role === 'broker' ? 59862 : 59861;
if (euid !== roleUid || process.getgid() !== roleUid || process.cwd() !== '/' ||
    Object.keys(process.env).length || process.getgroups().some(gid => gid !== roleUid)) process.exit(24);
async function run() {
  if (role === 'broker') {
    const key = fs.readFileSync(4, 'utf8');
    fs.closeSync(4);
    if (key !== 'fabricated fixture marker') process.exit(25);
    if (await data() !== 'request') process.exit(26);
    socket.end('close-confirmed');
    return;
  }
  // A spawned target has only its standard streams. Linux /proc identifies the
  // inherited socket by inode even if the child reuses the original fd number.
  const ownSocket = fs.readlinkSync('/proc/self/fd/3');
  const script = `import os, sys
for fd in os.listdir('/proc/self/fd'):
    try:
        if os.readlink('/proc/self/fd/' + fd) == sys.argv[1]: sys.exit(28)
    except FileNotFoundError: pass`;
  const child=spawnSync('/usr/bin/python3', ['-I', '-c', script, ownSocket], {env: {}, stdio: 'ignore'});
  if (child.status !== 0) process.exit(29);
  // The broker marker must not be open in the controller; fd 4 may be reused by Node itself.
  for (const fd of fs.readdirSync('/proc/self/fd')) {
    try {if (fs.readlinkSync('/proc/self/fd/'+fd).includes('fixture-broker-marker')) process.exit(30);} catch {}
  }
  const ack = data();
  socket.write('request');
  if (await ack !== 'close-confirmed') process.exit(31);
  socket.end();
  process.stdout.write(JSON.stringify({output: 'qualified', exitCode: input.block ? 1 : 0}));
}
run().catch(() => process.exit(32));
"""


@contextlib.contextmanager
def sealed(data, name, executable=False):
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    if executable:
        flags |= getattr(os, "MFD_EXEC", 0)
    fd = os.memfd_create(name, flags)
    try:
        os.fchmod(fd, 0o555 if executable else 0o444)
        block = memoryview(data)
        while block:
            block = block[os.write(fd, block):]
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK |
                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        yield fd
    finally:
        os.close(fd)


def signer_marker():
    if os.getresuid() != (59862,) * 3 or os.getgroups():
        raise RuntimeError("Fixture signer called under wrong identity.")
    fd = os.memfd_create("fixture-broker-marker", os.MFD_CLOEXEC)
    os.write(fd, b"fabricated fixture marker")
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                     "Requires a root Linux process that can drop to the two fixture UIDs.")
class LinuxLaunch(unittest.TestCase):
    def test_sealed_runtime_two_roles_cleanup_and_domain_block(self):
        node = Path(shutil.which("node")).resolve(strict=True)
        with sealed(node.read_bytes(), "fixture-node", True) as runtime, sealed(LINUX_WORKER, "fixture-worker") as worker:
            with patch.object(processes, "_open_signer", signer_marker):
                self.assertEqual(launch(runtime, worker), (0, b"qualified"))
                self.assertEqual(launch(runtime, worker, b'{"block":true}'), (1, b"qualified"))

    def test_refuses_shared_roles_and_unsealed_sources(self):
        with self.assertRaises(processes.ReadLaunchError):
            launch(-1, -1, broker_uid=59861)
        with sealed(b"\x7fELF", "fixture-node") as runtime:
            fd = os.memfd_create("fixture-unsealed", os.MFD_CLOEXEC)
            try:
                with self.assertRaises(processes.ReadLaunchError):
                    launch(runtime, fd)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
