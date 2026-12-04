import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { lstat, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { ISOLATION_LIMITS } from "./isolation/node-profile.js";
import { decodeGitPath } from "./upgrade-git.js";
import { boundedGitCommand, decode, demand, gitArguments, HOST_LIMITS, neutralEnvironment, PRLIMIT_ARGS, readRegular,
  requireLinuxHost, trustedExecutable } from "./upgrade-host.js";
import { readReviewedCandidate, type ReviewedCandidate } from "./upgrade-review.js";
import { readRuntimePolicy } from "./upgrade-runtime-policy.js";
import { copyCheckedCandidateBundle } from "./upgrade-validation.js";

declare const transportBrand: unique symbol;
declare const cleanupBrand: unique symbol;
export type ReviewedGitTransport = { readonly [transportBrand]: true };
export type ReviewedGitTransportCleanup = { readonly [cleanupBrand]: true };
export interface PublicationGitFacts {
  readonly repository: string;
  readonly repositoryId: number;
  readonly baseCommit: string;
  readonly candidateCommit: string;
  readonly branch: string;
  readonly workflowWriteRequired: boolean;
}
export interface PublicationGitBranchObservation extends PublicationGitFacts {
  readonly observation: "new-ref-readback-matched";
  readonly authority: "none";
}
export interface PublicationGitCommand {
  readonly action: "create-ref" | "read-ref";
  readonly executable: string;
  readonly argv: readonly string[];
  readonly options: Readonly<{ cwd: string; env: Readonly<NodeJS.ProcessEnv>; signal: AbortSignal; output: number; combinedOutput: number }>;
}
interface State {
  reviewed: ReviewedCandidate;
  facts: Readonly<PublicationGitFacts>;
  directory: string;
  directoryIdentity: { dev: bigint; ino: bigint };
  gitdir: string;
  empty: string;
  git: string;
  prlimit: string;
  env: Readonly<NodeJS.ProcessEnv>;
  signal: AbortSignal;
  cancellation: AbortController;
  configSha256: string;
  used: boolean;
  pending: Set<Promise<unknown>>;
  dispose?: Promise<ReviewedGitTransportCleanup>;
}
const states = new WeakMap<ReviewedGitTransport, State>();
const cleanups = new WeakMap<ReviewedGitTransportCleanup, ReviewedGitTransport>();
const commands = new WeakMap<PublicationGitCommand, { state: State; claimed: boolean }>();
const baseRef = "refs/heads/codex/bootstrap-public-base";
const candidateRef = "refs/heads/codex/bootstrap-signed-candidate";
const zero = "0".repeat(40);
const sha1 = /^[a-f0-9]{40}$/;
const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const error = () => new Error("Reviewed candidate Git transport is unavailable.");
export class GitPublicationReconciliationRequired extends Error {
  constructor() { super("Git branch creation is unconfirmed and requires reconciliation."); }
}
function active(state: State): void {
  demand(!state.dispose && !state.signal.aborted);
  readReviewedCandidate(state.reviewed);
}
async function assertTrustedTemporaryRoot(directory: string): Promise<void> {
  for (let current = directory;; current = path.dirname(current)) {
    const stat = await lstat(current);
    demand(stat.isDirectory() && (stat.uid === 0 || stat.uid === process.getuid?.()) &&
      (!(stat.mode & 0o022) || (stat.uid === 0 && !!(stat.mode & 0o1000))));
    if (current === path.dirname(current)) return;
  }
}
function stateFor(transport: ReviewedGitTransport): State {
  const state = states.get(transport);
  demand(state);
  active(state);
  return state;
}
async function assertConfig(state: State): Promise<void> {
  active(state);
  if (state.configSha256)
    demand(sha256(await readRegular(path.join(state.gitdir, "config"), 65536)) === state.configSha256);
  active(state);
}
/** Recheck bounded neutral config without yielding before the credentialed create-ref spawn. */
function assertConfigAtSpawn(state: State): void {
  const directory = lstatSync(state.directory, { bigint: true });
  const gitdir = lstatSync(state.gitdir, { bigint: true });
  demand(directory.isDirectory() && directory.dev === state.directoryIdentity.dev &&
    directory.ino === state.directoryIdentity.ino && directory.uid === BigInt(process.getuid!()) &&
    !(directory.mode & 0o077n) && gitdir.isDirectory() && gitdir.uid === directory.uid && !(gitdir.mode & 0o022n));
  const config = path.join(state.gitdir, "config");
  const fd = openSync(config, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, { bigint: true });
    demand(before.isFile() && before.nlink === 1n && before.size > 0n && before.size <= 65536n);
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const size = readSync(fd, bytes, offset, bytes.length - offset, null);
      demand(size > 0); offset += size;
    }
    const after = fstatSync(fd, { bigint: true });
    const found = lstatSync(config, { bigint: true });
    demand(after.size === before.size && after.mtimeNs === before.mtimeNs && after.ctimeNs === before.ctimeNs &&
      found.dev === after.dev && found.ino === after.ino && found.nlink === 1n &&
      found.mtimeNs === after.mtimeNs && found.ctimeNs === after.ctimeNs && sha256(bytes) === state.configSha256);
  } finally { closeSync(fd); }
  active(state);
}
async function git(state: State, args: readonly string[], output = HOST_LIMITS.output): Promise<Buffer> {
  await assertConfig(state);
  const task = boundedGitCommand(state.prlimit, [...PRLIMIT_ARGS, state.git, ...gitArguments(state, args)], {
    cwd: state.directory, env: state.env, signal: state.signal, output, combinedOutput: output + HOST_LIMITS.output
  });
  state.pending.add(task);
  try { const result = await task; active(state); return result; }
  finally { state.pending.delete(task); }
}
function verifyBundleHeader(bytes: Buffer, base: string, candidate: string): void {
  demand(bytes.length > 0 && bytes.length <= ISOLATION_LIMITS.bundleBytes);
  const end = bytes.indexOf("\n\n");
  demand(end > 0 && end <= 4096 && bytes.subarray(end + 2, end + 6).equals(Buffer.from("PACK")));
  const lines = decode(bytes.subarray(0, end)).split("\n");
  demand(lines.length === 3 && lines[0] === "# v2 git bundle" &&
    lines.slice(1).includes(`${base} ${baseRef}`) && lines.slice(1).includes(`${candidate} ${candidateRef}`));
}
function workflowWriteRequired(delta: Buffer): boolean {
  demand(delta.length > 0 && delta.at(-1) === 0);
  const records = delta.subarray(0, -1).toString("latin1").split("\0");
  demand(records.length % 2 === 0 && records.length <= 4 * ISOLATION_LIMITS.entries);
  const seen = new Set<string>();
  let workflow = false;
  for (let i = 0; i < records.length; i += 2) {
    const fields = /^:(000000|100644|100755) (000000|100644|100755) ([a-f0-9]{40}) ([a-f0-9]{40}) ([ADM])$/.exec(records[i]!);
    demand(fields);
    const [, oldMode, newMode, oldHash, newHash, change] = fields;
    demand((oldMode === "000000") === (oldHash === zero) && (newMode === "000000") === (newHash === zero) &&
      (oldMode === "000000") === (change === "A") && (newMode === "000000") === (change === "D") &&
      (oldMode !== newMode || oldHash !== newHash));
    const name = decodeGitPath(Buffer.from(records[i + 1]!, "latin1"));
    demand(!seen.has(name));
    seen.add(name);
    // With rename detection disabled, a rename is one deletion and one addition.
    workflow ||= name === ".github/workflows" || name.startsWith(".github/workflows/");
  }
  return workflow;
}
async function verifyObjects(state: State, tree: string): Promise<void> {
  const { baseCommit, candidateCommit } = state.facts;
  demand(decode(await git(state, ["rev-parse", "--verify", `${baseCommit}^{commit}`])) === `${baseCommit}\n`);
  const raw = await git(state, ["cat-file", "commit", candidateCommit]);
  const hash = createHash("sha1").update(`commit ${raw.length}\0`).update(raw).digest("hex");
  const boundary = raw.indexOf("\n\n");
  demand(hash === candidateCommit && boundary > 0);
  const headers = decode(raw.subarray(0, boundary)).split("\n");
  demand(headers[0] === `tree ${tree}` && headers[1] === `parent ${baseCommit}` &&
    headers.filter((line) => line.startsWith("parent ")).length === 1 &&
    headers.filter((line) => line.startsWith("gpgsig ")).length === 1);
}
function origin(state: State): string { return `https://github.com/${state.facts.repository}.git`; }
async function executeFixed(state: State, action: PublicationGitCommand["action"], args: string[],
  execute: (command: PublicationGitCommand) => Promise<Buffer>): Promise<Buffer> {
  const command = Object.freeze({ action, executable: state.prlimit,
    argv: Object.freeze([...PRLIMIT_ARGS, state.git, ...gitArguments(state, args)]),
    options: Object.freeze({ cwd: state.directory, env: state.env, signal: state.signal, output: 16384, combinedOutput: 32768 }) });
  commands.set(command, { state, claimed: false });
  try { return await execute(command); }
  finally { commands.delete(command); }
}

/** Claim the still-pending original command once and recheck it after access validation. */
export function claimPendingPublicationGitCommand(transport: ReviewedGitTransport, command: PublicationGitCommand) {
  const state = stateFor(transport);
  const entry = commands.get(command);
  demand(entry && entry.state === state && !entry.claimed);
  entry.claimed = true;
  const checkPending = () => {
    demand(commands.get(command) === entry);
    active(state);
  };
  return {
    async recheck() {
      checkPending();
      await assertConfig(state);
      checkPending();
    },
    beforeCreate() {
      demand(command.action === "create-ref");
      checkPending();
      assertConfigAtSpawn(state);
      checkPending();
    }
  };
}

/** Build an isolated bare repository from the exact signed objects covered by owned review. */
export async function prepareReviewedGitTransport(reviewed: ReviewedCandidate, signal?: AbortSignal): Promise<ReviewedGitTransport> {
  let directory: string | undefined;
  try {
    const owned = readReviewedCandidate(reviewed);
    const { repository, repositoryId, baseCommit, candidateCommit, branch, preparedTree } = owned.facts.candidate;
    demand(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/.test(repository) &&
      Number.isSafeInteger(repositoryId) && repositoryId > 0 && sha1.test(baseCommit) && sha1.test(candidateCommit) &&
      sha1.test(preparedTree) && baseCommit !== candidateCommit && branch.length <= 4096 && /^codex\/[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(branch));
    const bundle = copyCheckedCandidateBundle(owned.checked);
    verifyBundleHeader(bundle, baseCommit, candidateCommit);
    const cancellation = new AbortController();
    const activeSignal = AbortSignal.any([cancellation.signal, AbortSignal.timeout(ISOLATION_LIMITS.operationMs),
      ...(owned.signal ? [owned.signal] : []), ...(signal ? [signal] : [])]);
    activeSignal.throwIfAborted();
    const host = await requireLinuxHost();
    const temporaryRoot = await realpath(os.tmpdir());
    await assertTrustedTemporaryRoot(temporaryRoot);
    directory = await mkdtemp(path.join(temporaryRoot, "bootstrap-publication-git-"));
    const stat = await lstat(directory, { bigint: true });
    demand(stat.isDirectory() && stat.uid === BigInt(process.getuid!()) && !(stat.mode & 0o077n));
    const directoryIdentity = { dev: stat.dev, ino: stat.ino };
    const empty = path.join(directory, "empty");
    const gitdir = path.join(directory, "git");
    await mkdir(empty, { mode: 0o700 });
    const neutral = neutralEnvironment(empty, directory);
    const execPath = decode(await boundedGitCommand(host.prlimit, [...PRLIMIT_ARGS, host.git, "--exec-path"], {
      cwd: directory, env: neutral, signal: activeSignal
    })).trim();
    demand(path.isAbsolute(execPath));
    await trustedExecutable(path.join(execPath, "git-remote-https"));
    const state: State = { ...host, directory, directoryIdentity, gitdir, empty, reviewed, cancellation, signal: activeSignal,
      env: Object.freeze({ ...neutral, GIT_DIR: gitdir, GIT_EXEC_PATH: execPath }),
      facts: Object.freeze({ repository, repositoryId, baseCommit, candidateCommit, branch, workflowWriteRequired: false }),
      used: false, configSha256: "", pending: new Set() };
    await git(state, ["init", "--quiet", "--bare", "--object-format=sha1", "--initial-branch=codex/bootstrap-publication", `--template=${empty}`]);
    state.configSha256 = sha256(await readRegular(path.join(gitdir, "config"), 65536));
    await git(state, ["check-ref-format", `refs/heads/${branch}`]);
    const bundlePath = path.join(directory, "candidate.bundle");
    await writeFile(bundlePath, bundle, { flag: "wx", mode: 0o600 });
    const imported = decode(await git(state, ["bundle", "unbundle", bundlePath])).trim().split("\n").sort();
    demand(JSON.stringify(imported) === JSON.stringify([`${baseCommit} ${baseRef}`, `${candidateCommit} ${candidateRef}`].sort()));
    await rm(bundlePath);
    await git(state, ["update-ref", baseRef, baseCommit, zero]);
    await git(state, ["update-ref", candidateRef, candidateCommit, zero]);
    await git(state, ["fsck", "--strict", "--full", "--no-reflogs"]);
    await verifyObjects(state, preparedTree);
    const delta = await git(state, ["diff-tree", "--raw", "-r", "-z", "--no-renames", "--no-commit-id",
      "--no-ext-diff", "--no-textconv", baseCommit, candidateCommit], HOST_LIMITS.bytes);
    state.facts = Object.freeze({ ...state.facts, workflowWriteRequired: workflowWriteRequired(delta) });
    active(state);
    const transport = Object.freeze({}) as ReviewedGitTransport;
    states.set(transport, state);
    return transport;
  } catch {
    if (directory) await rm(directory, { recursive: true, force: true }).catch(() => { throw new Error("Publication Git cleanup is unconfirmed."); });
    throw error();
  }
}
export function describeReviewedGitTransport(transport: ReviewedGitTransport): Readonly<PublicationGitFacts> {
  return stateFor(transport).facts;
}
export function describeReviewedGitPublicationPolicy(transport: ReviewedGitTransport) {
  const { policy } = readReviewedCandidate(stateFor(transport).reviewed);
  const app = readRuntimePolicy(policy).projection.app;
  demand(app);
  return Object.freeze({ controllerCommit: policy.controllerCommit, controllerProjectionDigest: policy.projectionDigest,
    appId: app.appId, installationId: app.installationId, profile: app.profile });
}

// Internal continuation, with no CLI or package entry. The eventual App-bound
// executor owns scoped credentials and waits for each Git process to exit.
// The publication owner must flush the attempted-write record before calling.
// These transport observations do not establish App identity or provenance.
export async function observeReviewedGitRefCreation(transport: ReviewedGitTransport,
  execute: (command: PublicationGitCommand) => Promise<Buffer>): Promise<Readonly<PublicationGitBranchObservation>> {
  const state = stateFor(transport);
  demand(!state.used);
  state.used = true;
  const operation = (async () => {
    const { branch, candidateCommit } = state.facts;
    const ref = `refs/heads/${branch}`;
    const url = origin(state);
    try {
      await verifyObjects(state, readReviewedCandidate(state.reviewed).facts.candidate.preparedTree);
      await assertConfig(state);
      active(state);
      const pushed = await executeFixed(state, "create-ref", ["push", "--porcelain", "--no-verify", "--recurse-submodules=no",
        `--force-with-lease=${ref}:`, "--", url, `${candidateCommit}:${ref}`], execute);
      demand(Buffer.isBuffer(pushed) && pushed.equals(Buffer.from(`To ${url}\n*\t${candidateCommit}:${ref}\t[new branch]\nDone\n`)));
      await assertConfig(state);
      active(state);
      const found = await executeFixed(state, "read-ref", ["ls-remote", "--refs", "--exit-code", "--", url, ref], execute);
      demand(Buffer.isBuffer(found) && found.equals(Buffer.from(`${candidateCommit}\t${ref}\n`)));
      active(state);
      return Object.freeze({ ...state.facts, observation: "new-ref-readback-matched", authority: "none" } as const);
    } catch { throw new GitPublicationReconciliationRequired(); }
  })();
  state.pending.add(operation);
  try { return await operation; }
  finally { state.pending.delete(operation); }
}
export async function disposeReviewedGitTransport(transport: ReviewedGitTransport): Promise<ReviewedGitTransportCleanup> {
  const state = states.get(transport);
  demand(state);
  state.cancellation.abort();
  state.dispose ??= (async () => {
    await Promise.allSettled([...state.pending]);
    await assertTrustedTemporaryRoot(path.dirname(state.directory));
    const stat = await lstat(state.directory, { bigint: true });
    demand(stat.isDirectory() && stat.uid === BigInt(process.getuid!()) && !(stat.mode & 0o077n) &&
      stat.dev === state.directoryIdentity.dev && stat.ino === state.directoryIdentity.ino);
    await rm(state.directory, { recursive: true });
    const removed = await lstat(state.directory).then(() => false, (failure: NodeJS.ErrnoException) => {
      if (failure.code === "ENOENT") return true;
      throw failure;
    });
    demand(removed);
    const proof = Object.freeze({}) as ReviewedGitTransportCleanup;
    cleanups.set(proof, transport);
    states.delete(transport);
    return proof;
  })().catch(() => { delete state.dispose; throw new Error("Publication Git cleanup is unconfirmed."); });
  return state.dispose;
}

/** Verify only the cleanup of the exact original transport object. */
export function assertReviewedGitTransportCleanup(proof: ReviewedGitTransportCleanup, transport: ReviewedGitTransport): void {
  const owned = cleanups.get(proof);
  demand(owned && owned === transport);
}
