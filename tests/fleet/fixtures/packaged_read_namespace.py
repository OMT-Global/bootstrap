"""Internal child for test_read_packaged_linux. All mounts are below private scratch."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time


def unavailable(message):
    print(message, file=sys.stderr)
    raise SystemExit(77)


def check_namespace(parent):
    if os.getpid() != 1 or os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0):
        unavailable("fixture must be PID 1 and root in its private user namespace")
    if set(parent) != {"pid", "net", "mnt", "user"}:
        raise ValueError("missing original namespace identities")
    for kind, old in parent.items():
        if os.readlink(f"/proc/self/ns/{kind}") == old:
            unavailable(f"fixture shares the original {kind} namespace")
    if any(" shared:" in line for line in Path("/proc/self/mountinfo").read_text().splitlines()):
        unavailable("fixture mount propagation is shared")
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        unavailable("fixture network namespace has external interfaces")
    # Verify that the actual child can set *all* IDs and clear inherited groups.
    for identity in (1, 2):
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setresgid(identity, identity, identity)
                os.setresuid(identity, identity, identity)
                os._exit(0)
            except OSError:
                os._exit(1)
        if os.waitpid(pid, 0)[1]:
            unavailable("cannot clear groups and drop to both mapped worker identities")


def mount(*arguments):
    result = subprocess.run(["mount", *map(str, arguments)], capture_output=True, text=True)
    if result.returncode:
        if any(term in result.stderr.lower() for term in ("permission denied", "not permitted", "must be superuser")):
            unavailable("private mount refused: " + result.stderr.strip()[:180])
        raise RuntimeError(result.stderr)


def make_root(root):
    # Nothing is mounted on a host /etc, /opt, /proc, or device path. The chroot
    # is built on a tmpfs and exposes readonly system programs/libraries only.
    mount("-t", "tmpfs", "-o", "size=384m,mode=0755,nosuid", "tmpfs", root)
    for name in ("etc", "opt", "dev", "proc", "tmp", "usr"):
        (root / name).mkdir()
    (root / "tmp").chmod(0o1777)
    for name in ("usr", "lib", "lib64", "bin"):
        outside, inside = Path("/") / name, root / name
        if outside.is_symlink():
            inside.symlink_to(os.readlink(outside))
        elif outside.is_dir():
            inside.mkdir(exist_ok=True)
            mount("--bind", outside, inside)
            mount("-o", "remount,bind,ro,nosuid,nodev", inside)
    for name in ("null", "zero", "random", "urandom"):
        inside = root / "dev" / name
        inside.touch()
        mount("--bind", Path("/dev") / name, inside)
    mount("-t", "proc", "-o", "nosuid,nodev,noexec", "proc", root / "proc")
    (root / "etc/passwd").write_text("root:x:0:0::/:/bin/false\nfleetbroker:x:1:1::/:/bin/false\n"
                                     "fleetcontroller:x:2:2::/:/bin/false\n")


def sha_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h


def install(root, sources, node, bundle):
    fixture = root / "etc/bootstrap/fleet-read"
    fixture.mkdir(parents=True)
    shutil.copyfile(node, fixture / "node")
    (fixture / "node").chmod(0o555)
    shutil.copyfile(bundle, fixture / "worker.cjs")
    node_hash, bundle_hash = sha_file(node), sha_file(bundle)
    image = hashlib.sha256(b"bootstrap-fleet-read-image-v1\0" + node_hash.digest() + bundle_hash.digest()).hexdigest()
    now = datetime.datetime.now(datetime.timezone.utc)
    def wall(seconds):
        return (now + datetime.timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    enrollment = {
        "domain": "bootstrap-fleet-public-read", "version": 1, "canonicalization": "sorted-json-v1", "epoch": 3,
        "issuedAt": wall(-10), "expiresAt": wall(300), "controllerSha256": image,
        "app": {"appId": 3, "installationId": 4, "organizationId": 500, "organization": "OMT-Global",
                "permissions": {"metadata": "read", "contents": "read", "issues": "read", "actions": "read",
                                "checks": "read"}},
        "repositories": [
            {"id": 1194768990, "repository": "OMT-Global/bootstrap", "inventory": True, "pilot": True,
             "governanceIssue": 62},
            {"id": 1232476439, "repository": "OMT-Global/flow", "inventory": True, "pilot": False},
        ],
    }
    (fixture / "enrollment.json").write_text(json.dumps(enrollment, sort_keys=True, separators=(",", ":")))
    # Neither generated key has an external identity. Produce signatures only
    # for these fabricated bytes, inside the disposable network and mount namespaces.
    script = """
const c = require('node:crypto'), fs = require('node:fs');
const owner = c.generateKeyPairSync('ed25519'), app = c.generateKeyPairSync('rsa', {modulusLength:2048});
fs.writeFileSync('enrollment.sig', c.sign(null, fs.readFileSync('enrollment.json'), owner.privateKey));
fs.writeFileSync('app-signing-key.pem', app.privateKey.export({type:'pkcs8',format:'pem'}), {mode:0o400});
process.stdout.write(owner.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('hex'));
"""
    key = subprocess.check_output([node, "-e", script], cwd=fixture, text=True, env={})
    os.chown(fixture / "app-signing-key.pem", 1, 1)
    target = root / "opt/fleet-read"
    target.mkdir()
    for name in ("launch_read.py", "read_processes.py", "read_installation.py"):
        body = (sources / name).read_text()
        if name == "read_installation.py":
            anchor = "_PROFILE: LaunchPolicy | None = None"
            if body.count(anchor) != 1:
                raise AssertionError("source enrollment is not disabled at its expected declaration")
            policy = (node_hash.hexdigest(), bundle_hash.hexdigest(), key, 3, 500, 3, 1, 1, 2, 2)
            body = body.replace(anchor, "_PROFILE = LaunchPolicy" + repr(policy))
        (target / name).write_text(body)
        (target / name).chmod(0o555 if name == "launch_read.py" else 0o444)


def invoke(expected_signed_result, *, pilot=False):
    pid1 = os.getpid()
    mode = "observe-fleet-pilot-ci" if pilot else "upgrade-public-repository"
    command = ["/usr/bin/python3", "-ISB", "/opt/fleet-read/launch_read.py", mode,
               "--request", "/absent-fabricated-request.json", "--json"]
    if pilot:
        command.extend(["--merged-commit", "a" * 40])
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={}) as proc:
        seen = set()
        deadline = time.monotonic() + 25
        while proc.poll() is None:
            if time.monotonic() >= deadline:
                proc.kill()
                raise AssertionError("protected launch exceeded qualification deadline")
            for candidate in Path("/proc").glob("[0-9]*/status"):
                try:
                    fields = dict(line.split(":", 1) for line in candidate.read_text().splitlines() if ":" in line)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                uids = list(map(int, fields["Uid"].split()))
                gids = list(map(int, fields["Gid"].split()))
                if uids[0] in (1, 2) and uids == gids == [uids[0]] * 4 and fields.get("NoNewPrivs","").strip() == "1":
                    seen.add(uids[0])
            time.sleep(0.004)
        output, errors = proc.communicate(timeout=2)
    remaining = {int(p.name) for p in Path("/proc").iterdir() if p.name.isdecimal()} - {pid1}
    if remaining:
        raise AssertionError(f"processes survived launcher completion: {sorted(remaining)}")
    if expected_signed_result:
        if proc.returncode != 1 or errors:
            raise AssertionError(f"expected the domain exit code, got {proc.returncode}; stderr length {len(errors)}")
        if json.loads(output) != {"schemaVersion": 1, "authority": "none", "publication": "unavailable",
                                  "status": "blocked", "reason": "request-unavailable"}:
            raise AssertionError("expected the controller's blocked request report")
        if seen != {1, 2}:
            raise AssertionError(f"did not observe both restricted workers: {sorted(seen)}")
    elif proc.returncode != 2 or output or errors != b"Protected fleet read unavailable.\n":
        raise AssertionError("invalid enrollment signature released a result")


def main():
    mode, parents, *args = sys.argv[1:]
    check_namespace(json.loads(parents))
    if mode == "--probe":
        return
    if mode != "--run" or len(args) != 4:
        raise ValueError("fixture invocation")
    root, sources, node, bundle = map(Path, args)
    make_root(root)
    install(root, sources, node, bundle)
    os.chdir(root)
    os.chroot(".")
    os.chdir("/")
    invoke(True)
    invoke(True, pilot=True)
    signature = Path("/etc/bootstrap/fleet-read/enrollment.sig")
    data = bytearray(signature.read_bytes())
    data[0] ^= 1
    signature.write_bytes(data)
    invoke(False)
    print(json.dumps({"valid": "request-unavailable", "invalid": "withheld",
                      "workerUids": [1, 2], "remainingWorkers": 0}))


if __name__ == "__main__":
    main()
