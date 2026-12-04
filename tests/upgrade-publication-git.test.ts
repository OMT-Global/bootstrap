import { execFileSync } from "node:child_process";
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const owned = vi.hoisted(() => ({
  review: new WeakMap<object, { facts: { candidate: Record<string, string | number> }; checked: object }>(),
  bundles: new WeakMap<object, Buffer>(),
  scratch: [] as string[]
}));
vi.mock("../src/upgrade-review.js", () => ({
  readReviewedCandidate(candidate: object) {
    const result = owned.review.get(candidate);
    if (!result) throw new Error("Fixture review is not owned.");
    return result;
  }
}));
vi.mock("../src/upgrade-validation.js", () => ({
  copyCheckedCandidateBundle(checked: object) {
    const bundle = owned.bundles.get(checked);
    if (!bundle) throw new Error("Fixture bundle is not owned.");
    return Buffer.from(bundle);
  }
}));
vi.mock("../src/upgrade-host.js", async (original) => {
  const actual = await original<typeof import("../src/upgrade-host.js")>();
  return {
    ...actual,
    requireLinuxHost: async () => ({ git: "/usr/bin/git", prlimit: "/fixture/prlimit" }),
    trustedExecutable: async (value: string) => value,
    async boundedGitCommand(_tool: string, args: string[], options: { cwd: string; env: NodeJS.ProcessEnv; signal?: AbortSignal }) {
      options.signal?.throwIfAborted();
      if (args.includes("init")) owned.scratch.push(options.cwd);
      const index = args.indexOf("/usr/bin/git");
      expect(index).toBeGreaterThan(0);
      return execFileSync("/usr/bin/git", args.slice(index + 1), {
        cwd: options.cwd, env: options.env, stdio: ["ignore", "pipe", "pipe"]
      });
    }
  };
});
import { neutralEnvironment } from "../src/upgrade-host.js";
import {
  assertReviewedGitTransportCleanup, claimPendingPublicationGitCommand, describeReviewedGitTransport, disposeReviewedGitTransport, GitPublicationReconciliationRequired,
  observeReviewedGitRefCreation, prepareReviewedGitTransport, type PublicationGitCommand
} from "../src/upgrade-publication-git.js";
import type { ReviewedCandidate } from "../src/upgrade-review.js";

const repository = "OMT-Global/fixture";
const origin = `https://github.com/${repository}.git`;
const ref = "refs/heads/codex/fixture-policy-upgrade";
const workflow = ".github/workflows/ci.yml";
let root: string;
let source: string;
let remote: string;
let key: string;
let env: NodeJS.ProcessEnv;
const git = (cwd: string, args: string[]) =>
  execFileSync("/usr/bin/git", args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
beforeEach(async () => {
  root = await mkdtemp(path.join(await realpath(os.tmpdir()), "publication-git-fixture-"));
  source = path.join(root, "source");
  remote = path.join(root, "remote");
  key = path.join(root, "test-key");
  const empty = path.join(root, "empty");
  await Promise.all([source, remote, empty].map((directory) => mkdir(directory)));
  env = { ...neutralEnvironment(empty, root), GIT_AUTHOR_NAME: "Fabricated Operator", GIT_AUTHOR_EMAIL: "fixture@example.invalid",
    GIT_COMMITTER_NAME: "Fabricated Operator", GIT_COMMITTER_EMAIL: "fixture@example.invalid" };
  git(source, ["init", "--quiet", "--object-format=sha1", `--template=${empty}`]);
  git(remote, ["init", "--bare", "--quiet", "--object-format=sha1", `--template=${empty}`]);
  execFileSync("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key],
    { cwd: root, env, stdio: ["ignore", "pipe", "pipe"] });
});

afterEach(async () => {
  await Promise.all([root, ...owned.scratch.splice(0)].map((directory) => rm(directory, { recursive: true, force: true })));
});
async function write(name: string, bytes: string) {
  const file = path.join(source, name);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, bytes);
}
async function candidate(kind: "ordinary" | "workflow-add" | "workflow-delete" | "rename-in" | "rename-out" | "workflow-mode", branch = ref.slice(11)) {
  await write("README.md", "base\n");
  if (["workflow-delete", "rename-out", "workflow-mode"].includes(kind)) await write(workflow, "workflow\n");
  if (kind === "rename-in") await write("ci.yml", "workflow\n");
  git(source, ["add", "--all"]);
  git(source, ["-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "base"]);
  const baseCommit = git(source, ["rev-parse", "HEAD"]).toString().trim();
  git(source, ["update-ref", "refs/heads/codex/bootstrap-public-base", baseCommit]);
  await write("README.md", "reviewed\n");
  if (kind === "workflow-add" || kind === "rename-in") await write(workflow, "workflow\n");
  if (kind === "workflow-delete" || kind === "rename-out") await rm(path.join(source, workflow));
  if (kind === "rename-in") await rm(path.join(source, "ci.yml"));
  if (kind === "rename-out") await write("ci.yml", "workflow\n");
  git(source, ["add", "--all"]);
  if (kind === "workflow-mode") git(source, ["update-index", "--chmod=+x", workflow]);
  git(source, ["-c", "gpg.format=ssh", "-c", `user.signingkey=${key}`, "commit", "--quiet", "-S", "-m", "signed candidate"]);
  const candidateCommit = git(source, ["rev-parse", "HEAD"]).toString().trim();
  const preparedTree = git(source, ["rev-parse", "HEAD^{tree}"]).toString().trim();
  git(source, ["update-ref", "refs/heads/codex/bootstrap-signed-candidate", candidateCommit]);
  const bundle = git(source, ["bundle", "create", "--version=2", "-", "refs/heads/codex/bootstrap-public-base", "refs/heads/codex/bootstrap-signed-candidate"]);
  const checked = Object.freeze({});
  const review = Object.freeze({}) as ReviewedCandidate;
  owned.bundles.set(checked, bundle);
  owned.review.set(review, { facts: { candidate: { repository, repositoryId: 42, baseCommit, candidateCommit, preparedTree, branch } }, checked });
  return { review, checked, baseCommit, candidateCommit, bundle };
}

// Run the planned Git command against a disposable local bare fixture. Network
// protocols remain disabled, and any non-fixture destination fails immediately.
function runLocal(plan: PublicationGitCommand): Buffer {
  const index = plan.argv.indexOf("/usr/bin/git");
  const action = plan.argv.findIndex((part) => part === "push" || part === "ls-remote");
  expect(index).toBeGreaterThan(0);
  expect(action).toBeGreaterThan(index);
  expect(plan.argv[action + (plan.argv[action] === "push" ? 6 : 4)]).toBe(origin);
  const changed = plan.argv.slice(action).map((part) => part === origin ? remote : part);
  return execFileSync("/usr/bin/git", [...plan.argv.slice(index + 1, action), "-c", "protocol.file.allow=always", ...changed], {
    cwd: plan.options.cwd, env: plan.options.env, stdio: ["ignore", "pipe", "pipe"]
  });
}
function recordedPush(output: Buffer): Buffer {
  expect(output.toString().startsWith(`To ${remote}\n`)).toBe(true);
  return Buffer.concat([Buffer.from(`To ${origin}\n`), output.subarray(Buffer.byteLength(`To ${remote}\n`))]);
}

async function localExecution(command: PublicationGitCommand): Promise<Buffer> {
  const output = runLocal(command);
  return command.action === "create-ref" ? recordedPush(output) : output;
}

describe("fixed create-only Git branch publication protocol", () => {
  it("transports the identical SSH-signed commit and accepts only a new ref plus matching readback", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    expect(describeReviewedGitTransport(transport)).toMatchObject({ repositoryId: 42, workflowWriteRequired: false });
    const execute = vi.fn(localExecution);
    const observed = await observeReviewedGitRefCreation(transport, execute);
    expect(execute.mock.calls.map(([cmd]) => cmd.action)).toEqual(["create-ref", "read-ref"]);
    expect(observed).toMatchObject({ candidateCommit: fixture.candidateCommit, authority: "none" });
    const exact = git(remote, ["cat-file", "commit", fixture.candidateCommit]);
    expect(exact).toEqual(git(source, ["cat-file", "commit", fixture.candidateCommit]));
    const allowed = path.join(root, "allowed_signers");
    await writeFile(allowed, `fixture ${await readFile(key + ".pub", "utf8")}`);
    git(remote, ["-c", "gpg.format=ssh", "-c", `gpg.ssh.allowedSignersFile=${allowed}`, "verify-commit", fixture.candidateCommit]);
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
    const working = execute.mock.calls[0]![0].options.cwd;
    await disposeReviewedGitTransport(transport);
    await expect(lstat(working)).rejects.toHaveProperty("code", "ENOENT");
  });
  it("accepts one original pending command per phase and expires its final check", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const created: Array<ReturnType<typeof claimPendingPublicationGitCommand>> = [];
    try {
      await observeReviewedGitRefCreation(transport, async (command) => {
        expect(() => claimPendingPublicationGitCommand(transport, { ...command })).toThrow();
        const claimed = claimPendingPublicationGitCommand(transport, command);
        expect(() => claimPendingPublicationGitCommand(transport, command)).toThrow();
        await claimed.recheck();
        if (command.action === "create-ref") claimed.beforeCreate();
        else expect(() => claimed.beforeCreate()).toThrow();
        created.push(claimed);
        return localExecution(command);
      });
      expect(created).toHaveLength(2);
      for (const claimed of created) await expect(claimed.recheck()).rejects.toThrow();
    } finally {
      await disposeReviewedGitTransport(transport);
    }
  });
  it("preserves nested reviewed refs", async () => {
    const branch = `codex/${"a".repeat(121)}/nested`;
    const fixture = await candidate("ordinary", branch);
    const transport = await prepareReviewedGitTransport(fixture.review);
    expect((await observeReviewedGitRefCreation(transport, localExecution)).branch).toBe(branch);
    expect(git(remote, ["rev-parse", "--verify", `refs/heads/${branch}`]).toString().trim()).toBe(fixture.candidateCommit);
    await disposeReviewedGitTransport(transport);
  });
  it.each(["workflow-add", "workflow-delete", "rename-in", "rename-out", "workflow-mode"] as const)("requests workflow permission for %s", async (kind) => {
    const fixture = await candidate(kind);
    const transport = await prepareReviewedGitTransport(fixture.review);
    expect(describeReviewedGitTransport(transport).workflowWriteRequired).toBe(true);
    await disposeReviewedGitTransport(transport);
  });
  it("rejects exit-zero same-commit ref creation, even when independent readback matches", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      git(source, ["push", "--quiet", "--", remote, `${fixture.candidateCommit}:${ref}`]);
      const existing = await localExecution(command);
      expect(existing.toString()).toContain("[up to date]");
      return existing;
    });
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow(GitPublicationReconciliationRequired);
    expect(execute).toHaveBeenCalledTimes(1);
    expect(git(remote, ["show-ref", "--verify", ref]).toString().trim()).toBe(`${fixture.candidateCommit} ${ref}`);
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
    expect(execute).toHaveBeenCalledTimes(1);
    await disposeReviewedGitTransport(transport);
  });
  it("does not overwrite a branch that appeared after local preparation", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      git(source, ["push", "--quiet", "--", remote, `${fixture.baseCommit}:${ref}`]);
      return localExecution(command);
    });
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow(GitPublicationReconciliationRequired);
    expect(execute).toHaveBeenCalledTimes(1);
    expect(git(remote, ["show-ref", "--verify", ref]).toString().trim()).toBe(`${fixture.baseCommit} ${ref}`);
    await disposeReviewedGitTransport(transport);
  });
  it("rejects ambiguous NEW-ref output permanently", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      const success = await localExecution(command);
      return Buffer.concat([success, success]);
    });
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow(GitPublicationReconciliationRequired);
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
    expect(execute).toHaveBeenCalledTimes(1);
    await disposeReviewedGitTransport(transport);
  });
  it("stops if readback reports a different commit after a genuine new-ref result", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      if (command.action === "read-ref") git(remote, ["update-ref", ref, fixture.baseCommit, fixture.candidateCommit]);
      return localExecution(command);
    });
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow(GitPublicationReconciliationRequired);
    expect(execute.mock.calls.map(([cmd]) => cmd.action)).toEqual(["create-ref", "read-ref"]);
    await disposeReviewedGitTransport(transport);
  });
  it("refuses changed Git config before handing either command to the executor", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      expect(command.action).toBe("create-ref");
      const pushed = await localExecution(command);
      const config = path.join(command.options.cwd, "git/config");
      await writeFile(config, '[url "https://wrong.example.invalid/"]\n  insteadOf = https://github.com/\n', { flag: "a" });
      return pushed;
    });
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow(GitPublicationReconciliationRequired);
    expect(execute).toHaveBeenCalledTimes(1);
    await disposeReviewedGitTransport(transport);
  });
  it("cancels and drains the owned attempt before removing the disposable repository", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    let announce!: (command: PublicationGitCommand) => void;
    const entered = new Promise<PublicationGitCommand>((resolve) => { announce = resolve; });
    let release!: () => void;
    const stopped = new Promise<void>((resolve) => { release = resolve; });
    const execute = vi.fn(async (command: PublicationGitCommand) => {
      announce(command);
      await stopped;
      command.options.signal.throwIfAborted();
      throw new Error("Unexpected executor completion.");
    });
    const pending = observeReviewedGitRefCreation(transport, execute);
    const rejected = expect(pending).rejects.toThrow(GitPublicationReconciliationRequired);
    const command = await entered;
    const cleanup = disposeReviewedGitTransport(transport);
    const simultaneousCleanup = disposeReviewedGitTransport(transport);
    expect(command.options.signal.aborted).toBe(true);
    expect((await lstat(command.options.cwd)).isDirectory()).toBe(true);
    release();
    await rejected;
    const proof = await cleanup;
    expect(await simultaneousCleanup).toBe(proof);
    expect(() => assertReviewedGitTransportCleanup(proof, transport)).not.toThrow();
    expect(execute).toHaveBeenCalledTimes(1);
    await expect(lstat(command.options.cwd)).rejects.toHaveProperty("code", "ENOENT");
  });
  it("binds cleanup to the exact transport even when both carry the same reviewed candidate", async () => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const equivalent = await prepareReviewedGitTransport(fixture.review);
    expect(describeReviewedGitTransport(transport)).toEqual(describeReviewedGitTransport(equivalent));
    const proof = await disposeReviewedGitTransport(transport);
    expect(() => assertReviewedGitTransportCleanup(proof, transport)).not.toThrow();
    expect(() => assertReviewedGitTransportCleanup({ ...proof }, transport)).toThrow();
    expect(() => assertReviewedGitTransportCleanup(proof, { ...transport })).toThrow();
    expect(() => assertReviewedGitTransportCleanup(proof, equivalent)).toThrow();
    await expect(disposeReviewedGitTransport(transport)).rejects.toThrow();
    const other = await disposeReviewedGitTransport(equivalent);
    expect(() => assertReviewedGitTransportCleanup(other, equivalent)).not.toThrow();
  });
  it.each([false, true])("refuses cleanup proof if the workspace was moved (replacement=%s)", async (replace) => {
    const fixture = await candidate("ordinary");
    const transport = await prepareReviewedGitTransport(fixture.review);
    const workspace = owned.scratch.at(-1)!;
    const moved = path.join(root, "moved-workspace");
    await rename(workspace, moved);
    if (replace) await mkdir(workspace, { mode: 0o700 });
    await expect(disposeReviewedGitTransport(transport)).rejects.toThrow("Publication Git cleanup is unconfirmed.");
    expect((await lstat(path.join(moved, "git"))).isDirectory()).toBe(true);
    if (replace) expect((await lstat(workspace)).isDirectory()).toBe(true);
  });
  it("refuses a temporary root another local user could rename children from", async () => {
    const fixture = await candidate("ordinary");
    const unsafeRoot = path.join(root, "unsafe");
    await mkdir(unsafeRoot);
    await chmod(unsafeRoot, 0o777);
    const tmpdir = vi.spyOn(os, "tmpdir").mockReturnValue(unsafeRoot);
    try {
      await expect(prepareReviewedGitTransport(fixture.review)).rejects.toThrow("Reviewed candidate Git transport is unavailable.");
      expect(owned.scratch).toHaveLength(0);
    } finally { tmpdir.mockRestore(); }
  });
  it("rejects copying owned inputs and prevents command execution after cancellation", async () => {
    const fixture = await candidate("ordinary");
    await expect(prepareReviewedGitTransport({ ...fixture.review })).rejects.toThrow();
    const controller = new AbortController();
    const transport = await prepareReviewedGitTransport(fixture.review, controller.signal);
    const execute = vi.fn(localExecution);
    await expect(observeReviewedGitRefCreation({ ...transport }, execute)).rejects.toThrow();
    controller.abort();
    await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
    expect(execute).not.toHaveBeenCalled();
    await disposeReviewedGitTransport(transport);
  });
  it("refuses a bundle that changes the signed candidate ref", async () => {
    const fixture = await candidate("ordinary");
    const changed = Buffer.from(fixture.bundle);
    const offset = changed.indexOf(fixture.candidateCommit);
    changed.write(fixture.baseCommit, offset);
    owned.bundles.set(fixture.checked, changed);
    await expect(prepareReviewedGitTransport(fixture.review)).rejects.toThrow();
    expect(owned.scratch).toHaveLength(0);
  });
});
