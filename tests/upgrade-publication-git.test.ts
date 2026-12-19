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


import * as journal from "../src/upgrade-publication-state.js";
import * as runtimePolicy from "../src/upgrade-runtime-policy.js";
import * as nativeOperation from "../src/upgrade-native-operation.js";
import * as lifecycleFs from "node:fs/promises";

// Explicit test orchestration, not a production publisher or publication authority.
// Real signed Git objects, local transport and journal APIs compose below; only
// policy/operation ownership and PR observations are synthetic test inputs.
describe("offline Git-to-journal lifecycle composition", () => {
  const policyFixtures = new WeakMap<object, ReturnType<typeof runtimePolicy.readRuntimePolicy>>();
  const operationFixtures = new WeakMap<object, Awaited<ReturnType<typeof nativeOperation.readNativePrepublicationOperation>>>();
  beforeEach(() => {
    const readPolicy = runtimePolicy.readRuntimePolicy;
    const readOperation = nativeOperation.readNativePrepublicationOperation;
    vi.spyOn(runtimePolicy, "readRuntimePolicy").mockImplementation((handle) => policyFixtures.get(handle) ?? readPolicy(handle));
    vi.spyOn(nativeOperation, "readNativePrepublicationOperation").mockImplementation(async (handle) =>
      operationFixtures.get(handle) ?? await readOperation(handle));
  });
  afterEach(() => { vi.restoreAllMocks(); });

  const publisher = { workflowId: 201, workflowSha: "e".repeat(40), actorId: 202 };
  const target = { ref: "refs/tags/v1.2.3", commit: "c".repeat(40), sha256: "c".repeat(64) };
  function stages(commit: string): journal.NativePublicationStage[] {
    const signingIntentSha256 = "1".repeat(64), publicEnvelopeSha256 = "2".repeat(64), admissionSha256 = "3".repeat(64);
    const receiptSha256 = "4".repeat(64), captureControlSha256 = "5".repeat(64), dispatchInputSha256 = "6".repeat(64);
    const authorizationSha256 = "7".repeat(64), correlationNonce = "a".repeat(32);
    return [
      { phase: "queue-write-attempted", signingIntentSha256, evidenceRunId: "fixture-evidence", controllerRunId: 203,
        controllerRunAttempt: 1, controllerWorkflowSha: "d".repeat(40) },
      { phase: "queue-confirmed", signingIntentSha256, publicEnvelopeSha256, publicReadyVersionId: "fixture-ready" },
      { phase: "capture-write-attempted", admissionSha256, publicEnvelopeSha256 },
      { phase: "capture-confirmed", admissionSha256, publicEnvelopeSha256, payloadVersionId: "fixture-payload",
        receiptSha256, captureControlSha256 },
      { phase: "export-dispatch-attempted", authorizationId: "fixture-export", authorizationSha256, dispatchInputSha256,
        correlationNonce, publicEnvelopeSha256, publicReadyVersionId: "fixture-ready", receiptSha256, captureControlSha256 },
      { phase: "export-confirmed", authorizationSha256, dispatchInputSha256, correlationNonce, publisherRunId: 301,
        publisherAttempt: 1, ...publisher, artifactId: 302, archiveSha256: "8".repeat(64), envelopeSha256: publicEnvelopeSha256,
        artifactPath: `provenance/runs/${commit}/fixture-evidence/public-envelope.json` }
    ];
  }
  async function lifecycle(run: (value: {
    fixture: Awaited<ReturnType<typeof candidate>>; transport: Awaited<ReturnType<typeof prepareReviewedGitTransport>>;
    handle: journal.PublicationAttempt; controller: AbortController; barrier: string;
    execute: ReturnType<typeof vi.fn<(command: PublicationGitCommand) => Promise<Buffer>>>;
    close: () => Promise<journal.PublicationRecoveryFacts>;
  }) => Promise<void>) {
    const fixture = await candidate("ordinary"); const controller = new AbortController();
    const transport = await prepareReviewedGitTransport(fixture.review, controller.signal);
    const working = owned.scratch.at(-1)!;
    let pending: journal.PublicationAttempt | undefined;
    const directory = path.join(root, "journal"); await mkdir(directory, { mode: 0o700 });
    const projection = { attemptDirectory: directory, repositories: [{ id: 42 }] };
    const policy = Object.freeze({ controllerCommit: "f".repeat(40), projectionDigest: runtimePolicy.runtimeDigest(projection),
      requests: 0, receivedBytes: 0 });
    policyFixtures.set(policy, { projection } as ReturnType<typeof runtimePolicy.readRuntimePolicy>);
    const operation = Object.freeze({}) as nativeOperation.NativePrepublicationOperation;
    operationFixtures.set(operation, { operationId: "a".repeat(64), operationContextSha256: "d".repeat(64),
      context: { controllerCommit: policy.controllerCommit, controllerProjectionDigest: policy.projectionDigest,
        subject: { repository, commitSha: fixture.candidateCommit }, repositoryId: "42", baseSha: fixture.baseCommit,
        branch: ref, baseRef: "refs/heads/release/stable", targetPolicy: target }, enrollment: { publisher }
    } as Awaited<ReturnType<typeof nativeOperation.readNativePrepublicationOperation>>);
    const barrier = path.join(directory, "repository-42.unresolved");
    try {
      pending = await journal.claimPublicationAttempt(policy, operation, { signal: controller.signal });
      const handle = pending;
      expect(journal.describePublicationAttempt(handle).intent).toMatchObject({ repository, repositoryId: 42,
        baseCommit: fixture.baseCommit, candidateCommit: fixture.candidateCommit, branch: ref.slice(11) });
      for (const stage of stages(fixture.candidateCommit)) await journal.recordNativePublicationStage(handle, stage);
      const execute = vi.fn(async (command: PublicationGitCommand) => {
        expect(JSON.parse(await readFile(path.join(barrier, "007-branch-write-attempted.json"), "utf8")))
          .toMatchObject({ phase: "branch-write-attempted", lastAttempt: "branch" });
        expect(journal.describePublicationAttempt(handle).phase).toBe("branch-write-attempted");
        const claimed = claimPendingPublicationGitCommand(transport, command);
        await claimed.recheck(); if (command.action === "create-ref") claimed.beforeCreate();
        return localExecution(command);
      });
      await run({ fixture, transport, handle, controller, barrier, execute, close: async () => {
        pending = undefined;
        return journal.closePublicationAttempt(handle);
      } });
    } finally {
      try {
        if (pending) {
          expect(await journal.closePublicationAttempt(pending)).toMatchObject({ authority: "none", barrier: "retained" });
        }
        expect(await journal.publicationRepositoryBlocked(policy, 42)).toBe(true);
        // A fresh claim after descriptor cleanup is still blocked by durable evidence.
        await expect(journal.claimPublicationAttempt(policy, operation)).rejects.toThrow();
      } finally {
        const proof = await disposeReviewedGitTransport(transport);
        expect(() => assertReviewedGitTransportCleanup(proof, transport)).not.toThrow();
        await expect(lstat(working)).rejects.toHaveProperty("code", "ENOENT");
      }
    }
  }
  function prRecord(fixture: Awaited<ReturnType<typeof candidate>>) {
    const repo = () => ({ id: 42, full_name: repository, visibility: "public", private: false, fork: false, default_branch: "release/stable" });
    return { id: 501, number: 17, html_url: `https://github.com/${repository}/pull/17`, state: "open", merged: false,
      closed_at: null, merged_at: null, head: { ref: ref.slice(11), sha: fixture.candidateCommit, repo: repo() },
      base: { ref: "release/stable", sha: fixture.baseCommit, repo: repo() }, body: "UNTRUSTED-PR-METADATA", draft: true };
  }
  async function signedRemote(fixture: Awaited<ReturnType<typeof candidate>>) {
    expect(git(remote, ["cat-file", "commit", fixture.candidateCommit])).toEqual(git(source, ["cat-file", "commit", fixture.candidateCommit]));
    const allowed = path.join(root, "lifecycle-allowed-signers");
    await writeFile(allowed, `fixture ${await readFile(key + ".pub", "utf8")}`);
    git(remote, ["-c", "gpg.format=ssh", "-c", `gpg.ssh.allowedSignersFile=${allowed}`, "verify-commit", fixture.candidateCommit]);
  }

  it.each(["matched", "lost", "conflicting"] as const)("composes signed branch transport and %s PR readback", async (kind) => {
    await lifecycle(async ({ fixture, transport, handle, barrier, execute, close }) => {
      await journal.recordPublicationBranchAttempt(handle);
      const branch = await observeReviewedGitRefCreation(transport, execute);
      expect(execute.mock.calls.map(([command]) => command.action)).toEqual(["create-ref", "read-ref"]);
      await signedRemote(fixture);
      await journal.recordPublicationBranchObserved(handle, { branch: branch.branch, commitSha: branch.candidateCommit });
      expect(JSON.parse(await readFile(path.join(barrier, "008-branch-confirmed.json"), "utf8"))).toMatchObject({ phase: "branch-confirmed" });
      await journal.recordPublicationPullRequestAttempt(handle);
      expect(JSON.parse(await readFile(path.join(barrier, "009-pr-write-attempted.json"), "utf8"))).toMatchObject({ phase: "pr-write-attempted" });
      const created = prRecord(fixture), readback = kind === "lost" ? undefined : prRecord(fixture);
      if (kind === "conflicting") readback!.id++;
      if (kind === "matched") readback!.draft = false;
      const result = await journal.recordPublicationPullRequestReadback(handle, created, readback);
      const phase = kind === "matched" ? "published" : "reconcile-required";
      const evidence = { number: 17, url: `https://github.com/${repository}/pull/17` };
      expect(result).toMatchObject({ phase, lastAttempt: "pull-request", authority: "none", barrier: "retained", pullRequest: evidence });
      expect(Object.isFrozen(result.pullRequest)).toBe(true);
      const record = JSON.parse(await readFile(path.join(barrier, `010-${phase}.json`), "utf8"));
      expect(record).toMatchObject({ phase, lastAttempt: "pull-request", pullRequest: evidence });
      expect(Object.keys(record).sort()).toEqual(["schemaVersion", "operationId", "owner", "sequence", "previousSha256", "phase",
        "lastAttempt", "pullRequest", ...(kind === "matched" ? [] : ["reason"])].sort());
      expect(record.pullRequest).toEqual(evidence); expect(JSON.stringify(record)).not.toContain("UNTRUSTED-PR-METADATA");
      await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
      expect(execute).toHaveBeenCalledTimes(2);
      expect(await close()).toMatchObject({ phase, lastAttempt: "pull-request", pullRequest: evidence,
        authority: "none", barrier: "retained" });
      await expect(journal.recordPublicationPullRequestAttempt(handle)).rejects.toThrow();
    });
  });

  it.each(["preexisting", "lost-branch-readback"] as const)("reconciles %s without advancing to PR", async (kind) => {
    await lifecycle(async ({ fixture, transport, handle, barrier, execute, close }) => {
      if (kind === "preexisting") git(source, ["push", "--quiet", "--", remote, `${fixture.candidateCommit}:${ref}`]);
      await journal.recordPublicationBranchAttempt(handle);
      const run = vi.fn(async (command: PublicationGitCommand) => {
        const output = await execute(command);
        if (command.action === "read-ref") throw new Error("Synthetic lost branch observation after real local read");
        return output;
      });
      await expect(observeReviewedGitRefCreation(transport, run)).rejects.toThrow(GitPublicationReconciliationRequired);
      expect(run.mock.calls.map(([command]) => command.action)).toEqual(kind === "preexisting" ? ["create-ref"] : ["create-ref", "read-ref"]);
      expect(git(remote, ["rev-parse", "--verify", ref]).toString().trim()).toBe(fixture.candidateCommit);
      await signedRemote(fixture);
      await journal.recordPublicationReconciliation(handle, kind === "preexisting" ? "verification-failed" : "transport-uncertain");
      await expect(journal.recordPublicationPullRequestAttempt(handle)).rejects.toThrow();
      await expect(observeReviewedGitRefCreation(transport, run)).rejects.toThrow();
      expect(run).toHaveBeenCalledTimes(kind === "preexisting" ? 1 : 2);
      expect((await lifecycleFs.readdir(barrier)).some((name) => /branch-confirmed|pr-write-attempted|published/.test(name))).toBe(false);
      const closed = await close();
      expect(closed).toMatchObject({ phase: "reconcile-required", lastAttempt: "branch", authority: "none", barrier: "retained" });
      expect(closed.pullRequest).toBeUndefined();
    });
  });

  it("cancels after a flushed branch marker but before the local push", async () => {
    await lifecycle(async ({ transport, handle, controller, execute, barrier, close }) => {
      await journal.recordPublicationBranchAttempt(handle); controller.abort();
      await expect(observeReviewedGitRefCreation(transport, execute)).rejects.toThrow();
      expect(execute).not.toHaveBeenCalled(); expect(() => git(remote, ["show-ref", "--verify", ref])).toThrow();
      await journal.recordPublicationReconciliation(handle, "cancelled");
      expect(JSON.parse(await readFile(path.join(barrier, "008-reconcile-required.json"), "utf8"))).toMatchObject({ reason: "cancelled" });
      const closed = await close();
      expect(closed).toMatchObject({ phase: "reconcile-required", lastAttempt: "branch", authority: "none", barrier: "retained" });
      expect(closed.pullRequest).toBeUndefined();
    });
  });

  it("does not invoke transport if flushing the branch marker fails", async () => {
    await lifecycle(async ({ transport, handle, execute, barrier, close }) => {
      const marker = path.join(barrier, "007-branch-write-attempted.json");
      await writeFile(marker, "{conflicting-marker");
      // This await boundary is explicit test orchestration, not an implicit transport guard.
      const orchestrate = async () => {
        await journal.recordPublicationBranchAttempt(handle);
        return observeReviewedGitRefCreation(transport, execute);
      };
      await expect(orchestrate()).rejects.toThrow("manual reconciliation");
      expect(await readFile(marker, "utf8")).toBe("{conflicting-marker");
      expect(execute).not.toHaveBeenCalled(); expect(() => git(remote, ["show-ref", "--verify", ref])).toThrow();
      expect((await lifecycleFs.readdir(barrier)).some((name) => /branch-confirmed|pr-write-attempted|published/.test(name))).toBe(false);
      const closed = await close();
      expect(closed).toMatchObject({ phase: "reconcile-required", lastAttempt: "native-export", authority: "none", barrier: "retained" });
      expect(closed.pullRequest).toBeUndefined();
    });
  });
});
