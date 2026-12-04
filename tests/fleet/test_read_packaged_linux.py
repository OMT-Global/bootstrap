"""The installed launcher and real CJS bundle run only inside disposable Linux namespaces."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).with_name("fixtures") / "packaged_read_namespace.py"


@unittest.skipUnless(sys.platform == "linux", "requires Linux user, mount, network and PID namespaces")
class PackagedReadLauncher(unittest.TestCase):
    def test_packaged_workers_run_under_separate_uids_and_leave_no_processes(self):
        unshare = shutil.which("unshare")
        if not unshare or not shutil.which("mount") or not hasattr(os, "memfd_create"):
            self.skipTest("requires util-linux unshare/mount and Python Linux memfd support")
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node is required to build and run the actual fleet worker")
        bundle = Path(os.environ.get("BOOTSTRAP_TEST_FLEET_WORKER", ROOT / "dist/fleet-read-worker.cjs")).resolve()
        self.assertTrue(bundle.is_file(), "build dist/fleet-read-worker.cjs before running qualification")

        namespaces = {kind: os.readlink(f"/proc/self/ns/{kind}") for kind in ("mnt", "pid", "net", "user")}
        flags = [unshare, "--user", "--mount", "--propagation", "private", "--net", "--pid", "--fork",
                 "--kill-child=KILL"]
        if os.getuid() == 0:
            mapping = ["--map-users=0,0,3", "--map-groups=0,0,3"]
        else:
            mapping = ["--map-auto", "--map-root-user"]
        probe = subprocess.run([*flags, *mapping, sys.executable, "-I", str(FIXTURE), "--probe",
                                json.dumps(namespaces)], capture_output=True, text=True, timeout=15)
        setup_errors = ("unshare:", "newuidmap:", "newgidmap:")
        if probe.returncode == 77 or (probe.returncode and probe.stderr.lstrip().startswith(setup_errors)):
            self.skipTest("isolated three-identity Linux namespace unavailable: " + probe.stderr.strip()[:240])
        self.assertEqual(probe.returncode, 0, probe.stderr)

        with tempfile.TemporaryDirectory(prefix="bootstrap-fleet-packaged-test-") as scratch:
            result = subprocess.run(
                [*flags, *mapping, sys.executable, "-I", str(FIXTURE), "--run", json.dumps(namespaces),
                 scratch, str(ROOT / "scripts/fleet"), str(Path(node).resolve()), str(bundle)],
                capture_output=True, text=True, timeout=90,
            )
        if result.returncode == 77:
            self.skipTest("isolated filesystem or privilege capability unavailable: " + result.stderr.strip()[:240])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"valid": "request-unavailable", "invalid": "withheld",
                                                      "workerUids": [1, 2], "remainingWorkers": 0})
