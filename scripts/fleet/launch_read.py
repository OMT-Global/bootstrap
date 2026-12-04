#!/usr/bin/python3 -ISB
"""Operator entry point installed by the owner of the optional fleet read service."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import stat
import sys
import types


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError()


def parse_command(args):
    parser = Parser(prog="bootstrap-fleet-read", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("upgrade-public-repository", "observe-fleet-pilot-ci"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--request", required=True, metavar="PATH")
        command.add_argument("--json", action="store_true")
        if name == "observe-fleet-pilot-ci":
            command.add_argument("--merged-commit", required=True, metavar="SHA")
    options = parser.parse_args(args)
    if not options.request or len(os.fsencode(options.request)) > 4096:
        raise UsageError()
    request = {"requestPath": os.path.abspath(options.request), "json": options.json}
    if options.command == "upgrade-public-repository":
        return {**request, "kind": "dry-run"}
    if not re.fullmatch("[0-9a-f]{40}", options.merged_commit):
        raise UsageError()
    return {**request, "kind": "pilot-ci", "mergedCommit": options.merged_commit}


def _owned(path, *, directory):
    info = os.lstat(path)
    is_expected = stat.S_ISDIR if directory else stat.S_ISREG
    if info.st_uid or info.st_mode & 0o022 or not is_expected(info.st_mode):
        raise PermissionError()


def _protected_modules():
    if sys.platform != "linux" or sys.version_info < (3, 10) or os.geteuid() != 0:
        raise PermissionError()
    entry = Path(__file__).resolve(strict=True)
    for parent in reversed(entry.parents):
        _owned(parent, directory=True)
    _owned(entry, directory=False)
    # Load only these owner-installed sources. Avoid Python path discovery and
    # cached bytecode, which need not describe the sources just admitted.
    for name in ("read_installation", "read_processes"):
        source = entry.with_name(name + ".py")
        _owned(source, directory=False)
        module = types.ModuleType(name)
        module.__file__ = str(source)
        sys.modules[name] = module
        exec(compile(source.read_bytes(), str(source), "exec"), module.__dict__)
    return sys.modules["read_installation"], sys.modules["read_processes"]


def _wire(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def launch(command, installation, processes):
    with installation.open_installation() as installed:
        policy = installed.policy
        # RFC 8410 SubjectPublicKeyInfo for the source-pinned raw Ed25519 key.
        pub = bytes.fromhex("302a300506032b6570032100" + policy.owner_public_key_hex)
        pem = ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(pub).decode("ascii")
               + "\n-----END PUBLIC KEY-----\n")
        return processes.run_read_processes(
            node_fd=installed.node_fd, worker_fd=installed.worker_fd,
            broker_uid=policy.broker_uid, broker_gid=policy.broker_gid,
            controller_uid=policy.controller_uid, controller_gid=policy.controller_gid,
            controller_input=_wire(command),
            broker_input=_wire({
                "enrollment": base64.b64encode(installed.enrollment).decode("ascii"),
                "signature": base64.b64encode(installed.signature).decode("ascii"),
                "ownerPublicKey": pem,
                "minimumEpoch": policy.minimum_epoch,
                "organizationId": policy.organization_id,
                "controllerSha256": installed.controller_sha256,
                "appId": policy.app_id,
            }),
        )


def main(args):
    try:
        command = parse_command(args)
    except UsageError:
        print("Invalid protected read command. Run bootstrap-fleet-read --help.", file=sys.stderr)
        return 2
    try:
        installation, processes = _protected_modules()
        code, result = launch(command, installation, processes)
    except Exception:
        # Both protected modules use domain-specific exceptions. Keep errors,
        # provider data and partially collected output inside the service.
        code, result = 2, None
    if result is None:
        print("Protected fleet read unavailable.", file=sys.stderr)
    else:
        sys.stdout.buffer.write(result + b"\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
