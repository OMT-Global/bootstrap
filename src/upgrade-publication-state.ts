import { createHash, randomBytes } from "node:crypto";
import { constants, type Stats } from "node:fs";
import { lstat, mkdir, open, opendir, realpath, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { containsCredential } from "./provenance.js";
import { readNativePrepublicationOperation, type NativePrepublicationOperation } from "./upgrade-native-operation.js";
import { readRuntimePolicy, type RuntimePolicy } from "./upgrade-runtime-policy.js";
import { compareUpgradePrReadback, inspectUpgradePrCreation } from "./upgrade-pr-readback.js";

const oid = z.string().regex(/^[a-f0-9]{40}$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const positive = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const repository = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/);
const branch = z.string().min(1).max(240).refine((value) => !value.startsWith("/") && !value.endsWith("/") && !value.endsWith(".") &&
  !value.includes("..") && !value.includes("@{") && !/[\x00-\x20\x7f~^:?*\[\\]/.test(value) &&
  value !== "@" && value.split("/").every((part) => part && !part.startsWith(".") && !part.endsWith(".lock")));
const intentSchema = z.object({ repository, repositoryId: positive, baseCommit: oid, candidateCommit: oid, branch,
  target: z.object({ ref: z.string().max(128).regex(/^(?:[0-9a-f]{40}|refs\/tags\/v[0-9]+\.[0-9]+\.[0-9]+)$/), commit: oid, sha256: digest }).strict(),
  operationContextSha256: digest }).strict();
const branchObservation = z.object({ branch, commitSha: oid }).strict();
const pullRequestObservation = z.object({ number: positive, url: z.string().max(256) }).strict();
export type PublicationAttemptIntent = z.infer<typeof intentSchema>;
const versionId = z.string().min(1).refine((value) => Buffer.byteLength(value) <= 1024 && value !== "null" &&
  !/[\x00-\x1f\x7f-\x9f]/.test(value) && !containsCredential(value));
const authorizationId = z.string().regex(/^[A-Za-z0-9._-]{1,128}$/).refine((value) => !containsCredential(value));
const runId = z.string().regex(/^[A-Za-z0-9._-]{1,128}$/).refine((value) => value !== "." && value !== "..");
const nonce = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const stageSchema = z.discriminatedUnion("phase", [
  z.object({ phase: z.literal("queue-write-attempted"), signingIntentSha256: digest, evidenceRunId: runId,
    controllerRunId: positive, controllerRunAttempt: positive, controllerWorkflowSha: oid }).strict(),
  z.object({ phase: z.literal("queue-confirmed"), signingIntentSha256: digest, publicEnvelopeSha256: digest,
    publicReadyVersionId: versionId }).strict(),
  z.object({ phase: z.literal("capture-write-attempted"), admissionSha256: digest, publicEnvelopeSha256: digest }).strict(),
  z.object({ phase: z.literal("capture-confirmed"), admissionSha256: digest, publicEnvelopeSha256: digest,
    payloadVersionId: versionId, receiptSha256: digest, captureControlSha256: digest }).strict(),
  z.object({ phase: z.literal("export-dispatch-attempted"), authorizationId, authorizationSha256: digest, dispatchInputSha256: digest,
    correlationNonce: nonce, publicEnvelopeSha256: digest, publicReadyVersionId: versionId, receiptSha256: digest,
    captureControlSha256: digest }).strict(),
  z.object({ phase: z.literal("export-confirmed"), authorizationSha256: digest, dispatchInputSha256: digest, correlationNonce: nonce,
    publisherRunId: positive, publisherAttempt: z.literal(1), workflowId: positive, workflowSha: oid, actorId: positive,
    artifactId: positive, archiveSha256: digest, envelopeSha256: digest, artifactPath: z.string().max(256) }).strict()
]);
export type NativePublicationStage = z.infer<typeof stageSchema>;
export type PublicationAttemptPhase = "ready" | NativePublicationStage["phase"] | "branch-write-attempted" | "branch-confirmed" |
  "pr-write-attempted" | "published" | "reconcile-required";
const stagePredecessors = {
  "queue-write-attempted": "ready", "queue-confirmed": "queue-write-attempted", "capture-write-attempted": "queue-confirmed",
  "capture-confirmed": "capture-write-attempted", "export-dispatch-attempted": "capture-confirmed", "export-confirmed": "export-dispatch-attempted"
} as const satisfies Record<NativePublicationStage["phase"], PublicationAttemptPhase>;
const effectAttempt = {
  "queue-write-attempted": "native-queue", "capture-write-attempted": "native-capture", "export-dispatch-attempted": "native-export",
  "branch-write-attempted": "branch", "pr-write-attempted": "pull-request"
} as const satisfies Partial<Record<PublicationAttemptPhase, PublicationRecoveryFacts["lastAttempt"]>>;

export type PublicationReconciliationReason = "transport-uncertain" | "verification-failed" | "cleanup-uncertain" | "cancelled" | "recording-uncertain";
export interface PublicationRecoveryFacts {
  readonly operationId: string; readonly intent: Readonly<PublicationAttemptIntent>; readonly phase: PublicationAttemptPhase;
  readonly lastAttempt: "none" | "native-queue" | "native-capture" | "native-export" | "branch" | "pull-request";
  readonly pullRequest?: Readonly<{ number: number; url: string }>;
  readonly barrier: "retained"; readonly authority: "none";
}
declare const attemptBrand: unique symbol;
export type PublicationAttempt = { readonly [attemptBrand]: true };
type Directory = { location: string; handle: FileHandle; stat: Stats };
type RecordData = { schemaVersion: 2; operationId: string; owner: string; sequence: number; previousSha256: string;
  phase: PublicationAttemptPhase; lastAttempt: PublicationRecoveryFacts["lastAttempt"]; pullRequest?: { number: number; url: string };
  nativeStage?: NativePublicationStage; reason?: PublicationReconciliationReason };
type StoredFile = { bytes: Buffer; stat: Stats };
type Publisher = Readonly<{ workflowId: number; workflowSha: string; actorId: number }>;
type AttemptData = { root: Directory; barrier: Directory; intent: PublicationAttemptIntent; operationId: string; owner: string;
  operation: NativePrepublicationOperation; prDefaultBranch?: string;
  publisher: Publisher; stages: NativePublicationStage[]; files: Map<string, StoredFile>; record: RecordData;
  failed: boolean; busy: boolean; signal?: AbortSignal };
const attempts = new WeakMap<PublicationAttempt, AttemptData>();
const MAX_RECORD_BYTES = 16 * 1024;
const fail = () => new Error("Publication recovery requires manual reconciliation.");
const demand = (value: unknown): void => { if (!value) throw fail(); };
const hash = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const encode = (value: unknown): Buffer => Buffer.from(JSON.stringify(value) + "\n");
const barrierName = (repositoryId: number): string => `repository-${positive.parse(repositoryId)}.unresolved`;
const same = (a: Stats, b: Stats): boolean => a.dev === b.dev && a.ino === b.ino;
const reasonSchema = z.enum(["transport-uncertain", "verification-failed", "cleanup-uncertain", "cancelled", "recording-uncertain"]);

function privateEntry(stat: Stats, directory: boolean): void {
  demand(typeof process.getuid === "function" && stat.uid === process.getuid() &&
    (directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1) && (stat.mode & 0o777) === (directory ? 0o700 : 0o600));
}
async function checkedDirectory(location: string): Promise<Directory> {
  demand(path.isAbsolute(location) && path.resolve(location) === location && await realpath(location) === location);
  const before = await lstat(location); privateEntry(before, true);
  const handle = await open(location, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat(); privateEntry(stat, true); demand(same(before, stat));
    return { location, handle, stat };
  } catch (error) { await handle.close(); throw error; }
}
async function checkDirectory(value: Directory): Promise<void> {
  const current = await lstat(value.location); privateEntry(current, true);
  const held = await value.handle.stat(); privateEntry(held, true);
  demand(same(current, value.stat) && same(held, value.stat) && await realpath(value.location) === value.location);
}
async function readImmutable(location: string): Promise<Buffer> {
  const before = await lstat(location); privateEntry(before, false); demand(before.size <= MAX_RECORD_BYTES);
  const handle = await open(location, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat(); privateEntry(stat, false); demand(same(stat, before) && stat.size <= MAX_RECORD_BYTES);
    const bytes = Buffer.alloc(MAX_RECORD_BYTES + 1); const result = await handle.read(bytes, 0, bytes.length, 0);
    demand(result.bytesRead === stat.size && result.bytesRead <= MAX_RECORD_BYTES);
    const after = await handle.stat(); privateEntry(after, false);
    demand(same(after, stat) && after.size === stat.size && after.mtimeMs === stat.mtimeMs && after.ctimeMs === stat.ctimeMs);
    demand(same(await lstat(location), stat)); return Buffer.from(bytes.subarray(0, result.bytesRead));
  } finally { await handle.close(); }
}
async function audit(value: AttemptData): Promise<void> {
  await checkDirectory(value.root); await checkDirectory(value.barrier);
  let count = 0;
  for await (const entry of await opendir(value.barrier.location)) demand(++count <= value.files.size && value.files.has(entry.name));
  demand(count === value.files.size);
  for (const [name, stored] of value.files) {
    const location = path.join(value.barrier.location, name); demand(same(await lstat(location), stored.stat));
    demand((await readImmutable(location)).equals(stored.bytes));
  }
  await checkDirectory(value.root); await checkDirectory(value.barrier);
}
async function writeImmutable(directory: Directory, name: string, bytes: Buffer): Promise<StoredFile> {
  demand(bytes.length <= MAX_RECORD_BYTES); await checkDirectory(directory);
  const handle = await open(path.join(directory.location, name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  let created: Stats;
  try { created = await handle.stat(); privateEntry(created, false); await handle.writeFile(bytes); await handle.sync(); }
  finally { await handle.close(); }
  await directory.handle.sync(); await checkDirectory(directory);
  const location = path.join(directory.location, name); demand((await readImmutable(location)).equals(bytes));
  const stat = await lstat(location); demand(same(stat, created)); return { bytes, stat };
}
function facts(value: AttemptData): PublicationRecoveryFacts {
  return Object.freeze({ operationId: value.operationId, intent: value.intent, phase: value.failed || value.signal?.aborted ? "reconcile-required" : value.record.phase,
    lastAttempt: value.record.lastAttempt, ...(value.record.pullRequest ? { pullRequest: Object.freeze({ ...value.record.pullRequest }) } : {}),
    barrier: "retained", authority: "none" });
}
function owned(handle: PublicationAttempt): AttemptData {
  const value = attempts.get(handle); demand(value && !value.busy); return value!;
}
/** The owned policy fixes a single recovery root. The operation reader verifies
 * ownership and refreshes governance before any local mutation. */
export async function claimPublicationAttempt(policy: RuntimePolicy, operation: NativePrepublicationOperation,
  options: { signal?: AbortSignal } = {}): Promise<PublicationAttempt> {
  let root: Directory | undefined; let barrier: Directory | undefined;
  try {
    const requestedSignal = options.signal;
    demand(requestedSignal === undefined || requestedSignal instanceof AbortSignal);
    const { projection, signal: policySignal } = readRuntimePolicy(policy);
    const signal = requestedSignal && policySignal ? AbortSignal.any([requestedSignal, policySignal]) : requestedSignal ?? policySignal;
    signal?.throwIfAborted();
    const rootPath = projection.attemptDirectory;
    if (!rootPath) throw fail();
    const { operationId, operationContextSha256, context, enrollment } = await readNativePrepublicationOperation(operation);
    demand(policy.controllerCommit === context.controllerCommit && policy.projectionDigest === context.controllerProjectionDigest);
    digest.parse(operationId);
    demand(context.branch.startsWith("refs/heads/") && /^[1-9][0-9]{0,15}$/.test(context.repositoryId));
    const parsed = intentSchema.parse({ repository: context.subject.repository, repositoryId: Number(context.repositoryId),
      baseCommit: context.baseSha, candidateCommit: context.subject.commitSha, branch: context.branch.slice("refs/heads/".length),
      target: { ref: context.targetPolicy.ref, commit: context.targetPolicy.commit, sha256: context.targetPolicy.sha256 },
      operationContextSha256 });
    Object.freeze(parsed.target); Object.freeze(parsed);
    // Optional private binding for creation reconciliation only; old claims remain compatible.
    const baseRef = context.baseRef;
    const shortBase = typeof baseRef === "string" && baseRef.startsWith("refs/heads/")
      ? baseRef.slice("refs/heads/".length) : undefined;
    const prDefaultBranch = shortBase !== undefined && branch.safeParse(shortBase).success &&
      !shortBase.startsWith("refs/") && shortBase !== parsed.branch ? shortBase : undefined;
    const { workflowId, workflowSha, actorId } = enrollment.publisher;
    const publisher = Object.freeze({ workflowId, workflowSha, actorId });
    root = await checkedDirectory(rootPath); signal?.throwIfAborted();
    const location = path.join(root.location, barrierName(parsed.repositoryId));
    // An existing or partially initialized directory is always an unresolved barrier. Never remove it here.
    await mkdir(location, { mode: 0o700 }); await root.handle.sync(); await checkDirectory(root);
    barrier = await checkedDirectory(location); signal?.throwIfAborted();
    const owner = randomBytes(32).toString("hex"); const intentBytes = encode({ schemaVersion: 2, operationId, owner, intent: parsed, publisher });
    const storedIntent = await writeImmutable(barrier, "intent.json", intentBytes);
    const record: RecordData = { schemaVersion: 2, operationId, owner, sequence: 0, previousSha256: hash(intentBytes), phase: "ready", lastAttempt: "none" };
    const recordBytes = encode(record); const storedReady = await writeImmutable(barrier, "000-ready.json", recordBytes);
    const value: AttemptData = { root, barrier, intent: parsed, operationId, operation, owner, publisher, stages: [],
      files: new Map([["intent.json", storedIntent], ["000-ready.json", storedReady]]),
      record, failed: false, busy: false, ...(prDefaultBranch !== undefined ? { prDefaultBranch } : {}), ...(signal ? { signal } : {}) };
    await audit(value); signal?.throwIfAborted();
    const handle = Object.freeze({}) as PublicationAttempt; attempts.set(handle, value); root = undefined; barrier = undefined; return handle;
  } catch { throw fail(); }
  finally {
    const closed = await Promise.allSettled([barrier?.handle.close(), root?.handle.close()]);
    if (closed.some((result) => result.status === "rejected")) throw fail();
  }
}
async function transition(handle: PublicationAttempt, expected: PublicationAttemptPhase[], next: PublicationAttemptPhase,
  detail: Pick<RecordData, "pullRequest" | "nativeStage" | "reason"> = {}): Promise<PublicationRecoveryFacts> {
  const value = owned(handle); demand(!value.failed); value.busy = true;
  try {
    if (next !== "reconcile-required") value.signal?.throwIfAborted();
    demand(expected.includes(value.record.phase)); await audit(value);
    if (next === "branch-write-attempted" || next === "pr-write-attempted") {
      const current = await readNativePrepublicationOperation(value.operation);
      demand(current.operationId === value.operationId && current.operationContextSha256 === value.intent.operationContextSha256);
      value.signal?.throwIfAborted();
    }
    const previous = [...value.files.values()].at(-1)!.bytes;
    const record: RecordData = { schemaVersion: 2, operationId: value.operationId, owner: value.owner, sequence: value.record.sequence + 1,
      previousSha256: hash(previous), phase: next,
      lastAttempt: Object.hasOwn(effectAttempt, next) ? effectAttempt[next as keyof typeof effectAttempt] : value.record.lastAttempt,
      ...(value.record.pullRequest ? { pullRequest: value.record.pullRequest } : {}), ...detail };
    const name = `${String(record.sequence).padStart(3, "0")}-${next}.json`; const bytes = encode(record);
    // Consume the transition before I/O. Any failure, including after fsync, is terminal for this process.
    value.record = record; value.failed = true;
    const stored = await writeImmutable(value.barrier, name, bytes); value.files.set(name, stored); await audit(value);
    if (next !== "reconcile-required") value.signal?.throwIfAborted();
    if (record.nativeStage) value.stages.push(record.nativeStage);
    value.failed = false; return facts(value);
  } catch { value.failed = true; throw fail(); }
  finally { value.busy = false; }
}
function recorded<Phase extends NativePublicationStage["phase"]>(value: AttemptData, phase: Phase): Extract<NativePublicationStage, { phase: Phase }> {
  const stage = value.stages.find((row): row is Extract<NativePublicationStage, { phase: Phase }> => row.phase === phase);
  if (!stage) throw fail();
  return stage;
}

/** Audit bookkeeping only. The controller independently verifies each provider
 * response, and awaits the flushed intent before initiating its one effect. */
export async function recordNativePublicationStage(handle: PublicationAttempt, input: NativePublicationStage): Promise<PublicationRecoveryFacts> {
  const value = owned(handle);
  try {
    const stage = Object.freeze(stageSchema.parse(input));
    demand(value.record.phase === stagePredecessors[stage.phase]);
    switch (stage.phase) {
      case "queue-write-attempted": break;
      case "queue-confirmed":
        demand(stage.signingIntentSha256 === recorded(value, "queue-write-attempted").signingIntentSha256);
        break;
      case "capture-write-attempted":
        demand(stage.publicEnvelopeSha256 === recorded(value, "queue-confirmed").publicEnvelopeSha256);
        break;
      case "capture-confirmed": {
        const admission = recorded(value, "capture-write-attempted");
        demand(stage.admissionSha256 === admission.admissionSha256 && stage.publicEnvelopeSha256 === admission.publicEnvelopeSha256);
        break;
      }
      case "export-dispatch-attempted": {
        const queue = recorded(value, "queue-confirmed"); const capture = recorded(value, "capture-confirmed");
        demand(stage.publicEnvelopeSha256 === queue.publicEnvelopeSha256 && stage.publicReadyVersionId === queue.publicReadyVersionId &&
          stage.receiptSha256 === capture.receiptSha256 && stage.captureControlSha256 === capture.captureControlSha256);
        break;
      }
      case "export-confirmed": {
        const dispatch = recorded(value, "export-dispatch-attempted");
        const { evidenceRunId, controllerRunId } = recorded(value, "queue-write-attempted");
        const { workflowId, workflowSha, actorId } = value.publisher;
        demand(stage.authorizationSha256 === dispatch.authorizationSha256 && stage.dispatchInputSha256 === dispatch.dispatchInputSha256 &&
          stage.correlationNonce === dispatch.correlationNonce &&
          stage.envelopeSha256 === dispatch.publicEnvelopeSha256 && stage.workflowId === workflowId && stage.workflowSha === workflowSha &&
          stage.actorId === actorId && stage.publisherRunId !== controllerRunId &&
          stage.artifactPath === `provenance/runs/${value.intent.candidateCommit}/${evidenceRunId}/public-envelope.json`);
        break;
      }
    }
    return await transition(handle, [stagePredecessors[stage.phase]], stage.phase, { nativeStage: stage });
  } catch { value.failed = true; throw fail(); }
}
/** The caller must await this flushed record before invoking its one create-only push. */
export async function recordPublicationBranchAttempt(handle: PublicationAttempt): Promise<PublicationRecoveryFacts> {
  return transition(handle, ["export-confirmed"], "branch-write-attempted");
}
/** Records the publisher's exact branch verification; this function does not perform or authorize it. */
export async function recordPublicationBranchObserved(handle: PublicationAttempt, observed: { branch: string; commitSha: string }): Promise<PublicationRecoveryFacts> {
  const value = owned(handle);
  try {
    const parsed = branchObservation.parse(observed);
    demand(parsed.branch === value.intent.branch && parsed.commitSha === value.intent.candidateCommit);
  }
  catch { value.failed = true; throw fail(); }
  return transition(handle, ["branch-write-attempted"], "branch-confirmed");
}
/** The caller must await this flushed record before invoking its one PR POST. */
export async function recordPublicationPullRequestAttempt(handle: PublicationAttempt): Promise<PublicationRecoveryFacts> {
  return transition(handle, ["branch-confirmed"], "pr-write-attempted");
}
/** A recorded published claim retains the barrier: it is not an owned verification/cleanup receipt. */
export async function recordPublicationPullRequestObserved(handle: PublicationAttempt, observed: { number: number; url: string }): Promise<PublicationRecoveryFacts> {
  const value = owned(handle);
  try {
    const parsed = pullRequestObservation.parse(observed);
    demand(parsed.url === `https://github.com/${value.intent.repository}/pull/${parsed.number}`);
    return await transition(handle, ["pr-write-attempted"], "published", { pullRequest: parsed });
  } catch { value.failed = true; throw fail(); }
}
/** Retains validated creation evidence after lost/failed readback, not verified publication.
 * Snapshot before any await. This neither authorizes retries nor releases the barrier. */
export async function recordPublicationPullRequestReconciliation(handle: PublicationAttempt, created: unknown,
  reason: PublicationReconciliationReason): Promise<PublicationRecoveryFacts> {
  const value = owned(handle);
  try {
    demand(value.record.phase === "pr-write-attempted");
    if (value.prDefaultBranch === undefined) throw fail();
    const observed = inspectUpgradePrCreation({ repository: value.intent.repository, repositoryId: value.intent.repositoryId,
      baseCommit: value.intent.baseCommit, candidateCommit: value.intent.candidateCommit, branch: value.intent.branch,
      defaultBranch: value.prDefaultBranch }, created);
    if (!observed) throw fail();
    const parsedReason = reasonSchema.parse(reason);
    return await transition(handle, ["pr-write-attempted"], "reconcile-required", { pullRequest: observed, reason: parsedReason });
  } catch { value.failed = true; throw fail(); }
}
/** Structural pair agreement is bookkeeping, not independent transport, freshness or authority.
 * Invalid/lost readback retains only validated creation facts for reconciliation, never a retry. */
export async function recordPublicationPullRequestReadback(handle: PublicationAttempt, created: unknown,
  readback: unknown): Promise<PublicationRecoveryFacts> {
  const value = owned(handle);
  try {
    demand(!value.failed && value.record.phase === "pr-write-attempted");
    const expected = value.prDefaultBranch === undefined ? undefined : {
      repository: value.intent.repository, repositoryId: value.intent.repositoryId, baseCommit: value.intent.baseCommit,
      candidateCommit: value.intent.candidateCommit, branch: value.intent.branch, defaultBranch: value.prDefaultBranch
    };
    // Both pure inspections and the retained snapshot precede the first await.
    const creation = expected ? inspectUpgradePrCreation(expected, created) : undefined;
    const pair = expected ? compareUpgradePrReadback(expected, created, readback) : undefined;
    // Keep known public facts even if the transition fails during its initial audit.
    if (creation) value.record = { ...value.record, pullRequest: creation };
    if (!value.signal?.aborted && creation && pair && pair.number === creation.number && pair.url === creation.url) {
      return await transition(handle, ["pr-write-attempted"], "published", { pullRequest: creation });
    }
    return await transition(handle, ["pr-write-attempted"], "reconcile-required", {
      ...(creation ? { pullRequest: creation } : {}), reason: value.signal?.aborted ? "cancelled" : "verification-failed"
    });
  } catch { value.failed = true; throw fail(); }
}
export async function recordPublicationReconciliation(handle: PublicationAttempt, reason: PublicationReconciliationReason): Promise<PublicationRecoveryFacts> {
  return transition(handle, ["ready", ...Object.keys(stagePredecessors) as NativePublicationStage["phase"][],
    "branch-write-attempted", "branch-confirmed", "pr-write-attempted", "published"], "reconcile-required", { reason: reasonSchema.parse(reason) });
}
/** Public, redacted facts only. This does not reacquire a crashed attempt or release its barrier. */
export function describePublicationAttempt(handle: PublicationAttempt): PublicationRecoveryFacts { return facts(owned(handle)); }
/** Closes local descriptors and invalidates the handle. Every barrier remains for the eventual genuine finalizer or a human. */
export async function closePublicationAttempt(handle: PublicationAttempt): Promise<PublicationRecoveryFacts> {
  const value = owned(handle); value.busy = true; attempts.delete(handle);
  const results = await Promise.allSettled([value.barrier.handle.close(), value.root.handle.close()]);
  if (results.some((result) => result.status === "rejected")) { value.failed = true; throw fail(); }
  return facts(value);
}
/** Dry-run observation is conservative even when a prior record is incomplete, corrupt or inaccessible. */
export async function publicationRepositoryBlocked(policy: RuntimePolicy, repositoryId: number): Promise<boolean> {
  let root: Directory | undefined; let blocked = true;
  try {
    const { projection } = readRuntimePolicy(policy);
    if (!projection.attemptDirectory || !projection.repositories.some((repository) => repository.id === repositoryId)) return true;
    const rootPath = projection.attemptDirectory;
    const name = barrierName(repositoryId); root = await checkedDirectory(rootPath);
    try { await lstat(path.join(root.location, name)); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") { await checkDirectory(root); blocked = false; }
    }
  } catch { blocked = true; }
  finally { try { await root?.handle.close(); } catch { blocked = true; } }
  return blocked;
}
