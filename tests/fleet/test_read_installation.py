import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

MODULE = Path(__file__).resolve().parents[2] / "scripts/fleet/read_installation.py"
spec = importlib.util.spec_from_file_location("fleet_test_read_installation", MODULE)
loader = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = loader
spec.loader.exec_module(loader)

NODE = b"fabricated executable"
WORKER = b"fabricated bundled worker and dependencies"
ENROLLMENT = b'{"kind":"fabricated"}'
SIGNATURE = bytes(range(64))
def sha(value):
    return hashlib.sha256(value).hexdigest()

POLICY = loader.LaunchPolicy(sha(NODE), sha(WORKER), "ab" * 32, 2, 31, 41, 1051, 1051, 1052, 1052)


class InstallationTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.directory)
        for name, data in [("node", NODE), ("worker.cjs", WORKER),
                           ("enrollment.json", ENROLLMENT), ("enrollment.sig", SIGNATURE)]:
            (self.root / name).write_bytes(data)
            (self.root / name).chmod(0o444)

    def enrolled(self):
        self.enterContext(mock.patch.object(loader.sys, "platform", "linux"))
        self.enterContext(mock.patch.object(loader, "_PROFILE", POLICY))

    def test_unenrolled_profile_refuses_before_reading_inputs(self):
        with mock.patch.object(loader, "_directory", side_effect=AssertionError), \
                self.assertRaises(loader.InstallationUnavailable), loader.open_installation():
            self.fail("disabled read profile ran")

    def test_profile_rejects_unbounded_or_shared_authority(self):
        self.enrolled()
        for field, value in (("minimum_epoch", True), ("organization_id", 0), ("app_id", 2**53),
                             ("broker_uid", 0), ("controller_gid", POLICY.broker_gid),
                             ("owner_public_key_hex", "0" * 64), ("worker_sha256", "../worker")):
            with self.subTest(field=field), mock.patch.object(loader, "_PROFILE", replace(POLICY, **{field: value})), \
                    self.assertRaises(loader.InstallationUnavailable):
                loader._policy()

    def test_unprivileged_supervisor_cannot_open_profile(self):
        self.enrolled()
        with mock.patch.object(loader.os, "getresuid", return_value=(99, 99, 99), create=True), \
                mock.patch.object(loader, "_directory", side_effect=AssertionError), \
                self.assertRaises(loader.InstallationUnavailable), loader.open_installation():
            self.fail("unprivileged launcher ran")

    def test_caller_environment_does_not_select_an_enrollment_directory(self):
        self.enrolled()
        with mock.patch.dict(os.environ, {"BOOTSTRAP_FLEET_READ_ROOT": str(self.root)}), \
                mock.patch.object(loader.os, "getresuid", return_value=(0, 0, 0), create=True), \
                mock.patch.object(loader.os, "open", side_effect=OSError) as opener, \
                self.assertRaises(loader.InstallationUnavailable), loader.open_installation():
            self.fail("caller directory selected")
        self.assertEqual(opener.call_args.args[0], "/")
        self.assertEqual(loader._DIRECTORY, ("etc", "bootstrap", "fleet-read"))

    def test_open_input_rejects_links_wrong_owner_permissions_and_oversize(self):
        p = self.root / "worker.cjs"
        (self.root / "link").symlink_to(p)
        with self.assertRaises(OSError):
            loader._open_file(self.directory, "link", 1024, os.getuid())
        os.link(p, self.root / "copy")
        with self.assertRaises(loader.InstallationUnavailable):
            loader._open_file(self.directory, p.name, 1024, os.getuid())
        (self.root / "copy").unlink()
        for max_size, uid, mode in ((1, os.getuid(), 0o444), (1024, os.getuid() + 1, 0o444),
                                    (1024, os.getuid(), 0o666)):
            p.chmod(mode)
            with self.subTest(max_size=max_size, uid=uid, mode=mode), self.assertRaises(loader.InstallationUnavailable):
                loader._open_file(self.directory, p.name, max_size, uid)

    def test_replaced_public_path_does_not_supply_replacement_bytes(self):
        fd = loader._open_file(self.directory, "enrollment.json", 1024, os.getuid())
        self.addCleanup(os.close, fd)
        renamed = self.root / "renamed"
        renamed.write_bytes(b"different")
        renamed.replace(self.root / "enrollment.json")
        data = bytearray()
        loader._read_stable(fd, 1024, data.extend)
        self.assertEqual(data, ENROLLMENT)

    def test_substituted_bundled_dependency_fails_pinned_image_capture(self):
        path = self.root / "worker.cjs"
        path.chmod(0o644)
        path.write_bytes(WORKER + b";require('substitute')")
        with path.open("rb") as source, tempfile.TemporaryFile() as image:
            with self.assertRaises(loader.InstallationUnavailable):
                loader._copy_verified(source.fileno(), image.fileno(), sha(WORKER), 1024)

    def test_script_cannot_substitute_for_the_native_node_binary(self):
        path = self.root / "node"
        path.chmod(0o755)
        path.write_bytes(b"#!/bin/sh\nexit 0\n")
        original_open = loader._open_file
        with mock.patch.object(loader, "_open_file",
                               side_effect=lambda d, n, limit: original_open(d, n, limit, os.getuid())), \
                self.assertRaises(loader.InstallationUnavailable):
            loader._snapshot(self.directory, "node", sha(path.read_bytes()), 1024, executable=True)

    def test_in_place_mutation_during_capture_is_refused(self):
        p = self.root / "worker.cjs"
        p.chmod(0o600)
        fd = loader._open_file(self.directory, p.name, 1024, os.getuid())
        self.addCleanup(os.close, fd)
        with self.assertRaises(loader.InstallationUnavailable):
            loader._read_stable(fd, 1024, lambda _: p.write_bytes(b"replacement data of a different size"))

    def test_only_dedicated_broker_identifiers_can_reach_signer_path(self):
        self.enrolled()
        b, g = POLICY.broker_uid, POLICY.broker_gid
        cases = [((0, 0, 0), (0, 0, 0), []),
                 ((POLICY.controller_uid,) * 3, (POLICY.controller_gid,) * 3, []),
                 ((b, b, 0), (g, g, g), []), ((b, b, b), (g, g, 0), []),
                 ((b, b, b), (g, g, g), [17])]
        for uids, gids, groups in cases:
            with self.subTest(uids=uids, gids=gids, groups=groups), \
                    mock.patch.object(loader.os, "getresuid", return_value=uids, create=True), \
                    mock.patch.object(loader.os, "getresgid", return_value=gids, create=True), \
                    mock.patch.object(loader.os, "getgroups", return_value=groups), \
                    mock.patch.object(loader, "_directory", side_effect=AssertionError), \
                    self.assertRaises(loader.InstallationUnavailable):
                loader.open_broker_signer()

    def test_broker_signer_requires_owner_only_read_mode_exact_owner_and_size(self):
        path = self.root / "test-key"
        path.write_bytes(b"fabricated test material")
        for mode in (0o600, 0o444, 0o640):
            path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(loader.InstallationUnavailable):
                loader._open_file(self.directory, path.name, 1024, os.getuid(), private=True)
        path.chmod(0o400)
        fd = loader._open_file(self.directory, path.name, 1024, os.getuid(), private=True)
        self.addCleanup(os.close, fd)
        self.assertFalse(os.get_inheritable(fd))
        self.assertEqual(os.read(fd, 32), b"fabricated test material")

    def test_supervisor_returns_exact_public_bytes_and_never_opens_signer(self):
        self.enrolled()
        owned = loader._open_file
        opened = []

        def public_file(directory, name, limit):
            opened.append(name)
            return owned(directory, name, limit, owner=os.getuid())

        def capture(directory, name, expected_digest, limit, *, executable):
            self.assertIn((name, executable), (("node", True), ("worker.cjs", False)))
            fd = public_file(directory, name, limit)
            self.assertEqual(sha(os.pread(fd, limit, 0)), expected_digest)
            return fd

        with mock.patch.object(loader.os, "getresuid", return_value=(0, 0, 0), create=True), \
                mock.patch.object(loader, "_directory", return_value=contextlib.nullcontext(self.directory)), \
                mock.patch.object(loader, "_open_file", side_effect=public_file), \
                mock.patch.object(loader, "_snapshot", side_effect=capture):
            with loader.open_installation() as acquired:
                self.assertEqual((acquired.enrollment, acquired.signature), (ENROLLMENT, SIGNATURE))
                image = sha(b"bootstrap-fleet-read-image-v1\0" + hashlib.sha256(NODE).digest()
                            + hashlib.sha256(WORKER).digest())
                self.assertEqual(acquired.controller_sha256, image)
                self.assertEqual(opened, ["node", "worker.cjs", "enrollment.json", "enrollment.sig"])
                self.assertNotEqual(acquired.node_fd, acquired.worker_fd)
            for fd in [acquired.node_fd, acquired.worker_fd]:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "memfd_create"), "Linux sealed descriptor ABI")
    def test_sealed_build_survives_replacement_and_refuses_substituted_bundle(self):
        original_open = loader._open_file
        with mock.patch.object(loader, "_open_file",
                               side_effect=lambda d, n, limit: original_open(d, n, limit, os.getuid())):
            fd = loader._snapshot(self.directory, "worker.cjs", sha(WORKER), 1024, executable=False)
            self.addCleanup(os.close, fd)
            with self.assertRaises(OSError):
                os.write(fd, b"change")
            replacement = self.root / "other"
            replacement.write_bytes(b"changed imported dependencies")
            replacement.replace(self.root / "worker.cjs")
            self.assertEqual(os.pread(fd, 1024, 0), WORKER)
            with self.assertRaises(loader.InstallationUnavailable):
                loader._snapshot(self.directory, "worker.cjs", sha(WORKER), 1024, executable=False)


if __name__ == "__main__":
    unittest.main()
