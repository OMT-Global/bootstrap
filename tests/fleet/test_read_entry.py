"""Exercise the operator-facing command and its protected role inputs with fabricated identities."""
from contextlib import nullcontext
import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / json.loads((ROOT / "package.json").read_text())["bin"]["bootstrap-fleet-read"]
spec = importlib.util.spec_from_file_location("launch_read", BIN)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class EntryTests(unittest.TestCase):
    def test_installed_help(self):
        result = subprocess.run([str(BIN), "--help"], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"upgrade-public-repository", result.stdout)
        self.assertIn(b"observe-fleet-pilot-ci", result.stdout)

    def test_authority_and_writes_are_not_command_arguments(self):
        for extra in (["--broker", "fixture"], ["--publish"], ["--owner-key", "fixture"]):
            with self.subTest(extra=extra):
                result = subprocess.run([str(BIN), "upgrade-public-repository", "--request", "case", *extra],
                                        capture_output=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(b"Invalid protected read command", result.stderr)
                self.assertNotIn(b"fixture", result.stderr)

    def test_policy_evidence_is_not_a_protected_read_argument(self):
        # --policy-evidence is an ordinary bootstrap dry-run flag only; the protected reader rejects
        # it as invalid usage BEFORE any installation access (synthetic nonexistent path, no enrollment).
        result = subprocess.run([str(BIN), "upgrade-public-repository", "--request",
                                 "/nonexistent/fabricated-request", "--policy-evidence", "--json"],
                                cwd="/", env={"NODE_OPTIONS": "--version", "PYTHONPATH": "/unused"},
                                capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"Invalid protected read command", result.stderr)
        self.assertNotIn(b"Protected fleet read unavailable", result.stderr)
        self.assertNotIn(b"fabricated-request", result.stderr)

    def test_default_installed_entry_without_enrollment(self):
        result = subprocess.run([str(BIN), "upgrade-public-repository", "--request", "fixture.json", "--json"],
                                cwd="/", env={"NODE_OPTIONS": "--version", "PYTHONPATH": "/unused"},
                                capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"Protected fleet read unavailable.\n")

    def test_pilot_needs_the_full_merge_commit(self):
        with self.assertRaises(entry.UsageError):
            entry.parse_command(["observe-fleet-pilot-ci", "--request", "case", "--merged-commit", "aaaaaaa"])

    def test_role_inputs_come_from_their_respective_authorities(self):
        pub = "11" * 32
        installed = SimpleNamespace(
            node_fd=15, worker_fd=16, controller_sha256="3" * 64,
            enrollment=b"synthetic enrollment", signature=b"S" * 64,
            policy=SimpleNamespace(controller_uid=1010, controller_gid=1011, broker_uid=1012, broker_gid=1013,
                                   owner_public_key_hex=pub, minimum_epoch=5, organization_id=90, app_id=7),
        )
        pipes = {}
        def run(**kwargs):
            pipes.update(kwargs)
            return 1, b"domain result"
        cmd = entry.parse_command(["observe-fleet-pilot-ci", "--request", "pilot.json", "--json",
                                   "--merged-commit", "a"*40])
        code, output = entry.launch(cmd, SimpleNamespace(open_installation=lambda: nullcontext(installed)),
                                    SimpleNamespace(run_read_processes=run))
        self.assertEqual((code, output), (1, b"domain result"))
        self.assertEqual(json.loads(pipes["controller_input"]), {
            "kind": "pilot-ci", "json": True, "requestPath": str(Path("pilot.json").absolute()),
            "mergedCommit": "a" * 40,
        })
        broker = json.loads(pipes["broker_input"])
        self.assertEqual(set(broker), {"minimumEpoch", "appId", "controllerSha256", "organizationId",
                                      "ownerPublicKey", "enrollment", "signature"})
        self.assertEqual(base64.b64decode(broker["enrollment"]), installed.enrollment)
        self.assertEqual(base64.b64decode(broker["signature"]), installed.signature)
        self.assertEqual(base64.b64decode(broker["ownerPublicKey"].splitlines()[1]),
                         bytes.fromhex("302a300506032b6570032100" + pub))
        self.assertEqual((broker["minimumEpoch"], broker["organizationId"], broker["appId"],
                          broker["controllerSha256"]), (5, 90, 7, "3"*64))
        self.assertEqual([pipes[k] for k in ("node_fd", "worker_fd", "controller_uid", "controller_gid",
                                             "broker_uid", "broker_gid")],
                         [15, 16, 1010, 1011, 1012, 1013])
