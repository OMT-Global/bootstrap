import { createHash } from "node:crypto";
import { chmod, link, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const fixtures = vi.hoisted(() => new WeakMap<object, () => unknown>());
const policies = vi.hoisted(() => new WeakMap<object, unknown>());
vi.mock("../src/upgrade-runtime-policy.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/upgrade-runtime-policy.js")>();
  return { ...real, readRuntimePolicy: (policy: Parameters<typeof real.readRuntimePolicy>[0]) =>
    policies.get(policy) ?? real.readRuntimePolicy(policy) };
});
vi.mock("../src/upgrade-native-operation.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/upgrade-native-operation.js")>();
  return { ...real, readNativePrepublicationOperation: async (operation: Parameters<typeof real.readNativePrepublicationOperation>[0]) => {
    const observe = fixtures.get(operation);
    return observe ? await observe() : await real.readNativePrepublicationOperation(operation);
  } };
});

const io = vi.hoisted(() => ({ fault: undefined as undefined | { method: "writeFile" | "sync" | "close"; part: string; exact?: boolean; fired?: boolean },
  onSync: undefined as undefined | ((location: string) => void), events: [] as string[] }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  return { ...real, open: async (...args: Parameters<typeof real.open>) => {
    const handle = await real.open(...args); const location = String(args[0]);
    return new Proxy(handle, { get(target, prop) {
      const member = Reflect.get(target, prop, target);
      if (typeof member !== "function") return member;
      return async (...values: unknown[]) => {
        if (["writeFile", "sync", "close"].includes(String(prop))) io.events.push(`${String(prop)}:${location}`);
        if (io.fault && !io.fault.fired && prop === io.fault.method && (io.fault.exact ? location === io.fault.part : location.includes(io.fault.part))) {
          io.fault.fired = true;
          if (prop === "writeFile") await target.writeFile("{partial");
          if (prop === "close") await target.close();
          throw new Error("Fabricated storage interruption");
        }
        const result = await member.apply(target, values);
        if (prop === "sync") io.onSync?.(location);
        return result;
      };
    } });
  } };
});

import { claimPublicationAttempt, closePublicationAttempt, describePublicationAttempt, recordNativePublicationStage,
  publicationRepositoryBlocked, recordPublicationBranchAttempt, recordPublicationBranchObserved, recordPublicationPullRequestAttempt,
  recordPublicationPullRequestObserved, recordPublicationReconciliation, type NativePublicationStage, type PublicationAttempt,
  type PublicationAttemptIntent } from "../src/upgrade-publication-state.js";
import type { NativePrepublicationOperation } from "../src/upgrade-native-operation.js";
import { runtimeDigest, type RuntimePolicy } from "../src/upgrade-runtime-policy.js";

const directories: string[] = []; const handles: PublicationAttempt[] = [];
const envelope = (): PublicationAttemptIntent => ({ repository: "acme/example", repositoryId: 123,
  baseCommit: "a".repeat(40), candidateCommit: "b".repeat(40), branch: "codex/upgrade-reviewed-plan",
  target: { ref: "refs/tags/v1.2.3", commit: "c".repeat(40), sha256: "c".repeat(64) }, operationContextSha256: "d".repeat(64) });
const hex = (value: string): string => value.repeat(64);
const publisher = { workflowId: 201, workflowSha: "e".repeat(40), actorId: 202 };
const evidenceRunId = "_native-evidence-77";
const controllerRunId = 203;
const readyVersion = " public-queue-(v+$)/1 ";
const payloadVersion = "private-payload-version-2";
const operationId = hex("a");
function runtimePolicy(attemptDirectory?: string, signal?: AbortSignal): RuntimePolicy {
  const projection = Object.freeze({ attemptDirectory, repositories: [{ id: 123 }, { id: 124 }] });
  const handle = Object.freeze({ controllerCommit: "f".repeat(40), projectionDigest: runtimeDigest(projection), requests: 0, receivedBytes: 0 });
  policies.set(handle, { projection, signal });
  return handle;
}
function operation(policy: RuntimePolicy, value = envelope(), observe?: () => unknown): NativePrepublicationOperation {
  const handle = Object.freeze({}) as NativePrepublicationOperation;
  fixtures.set(handle, observe ?? (() => ({ operationId, operationContextSha256: value.operationContextSha256,
    context: { controllerCommit: policy.controllerCommit, controllerProjectionDigest: policy.projectionDigest,
      subject: { repository: value.repository, commitSha: value.candidateCommit }, repositoryId: String(value.repositoryId),
      baseSha: value.baseCommit, branch: `refs/heads/${value.branch}`, targetPolicy: { ...value.target } }, enrollment: { publisher } })));
  return handle;
}
function nativeStages(): NativePublicationStage[] {
  const signingIntentSha256 = hex("1"); const publicEnvelopeSha256 = hex("2"); const admissionSha256 = hex("3");
  const receiptSha256 = hex("4"); const captureControlSha256 = hex("5"); const dispatchInputSha256 = hex("6");
  const correlationNonce = "a".repeat(32);
  return [
    { phase: "queue-write-attempted", signingIntentSha256, evidenceRunId, controllerRunId, controllerRunAttempt: 1, controllerWorkflowSha: "d".repeat(40) },
    { phase: "queue-confirmed", signingIntentSha256, publicEnvelopeSha256, publicReadyVersionId: readyVersion },
    { phase: "capture-write-attempted", admissionSha256, publicEnvelopeSha256 },
    { phase: "capture-confirmed", admissionSha256, publicEnvelopeSha256, payloadVersionId: payloadVersion, receiptSha256, captureControlSha256 },
    { phase: "export-dispatch-attempted", authorizationId: "export-authorization.1", authorizationSha256: hex("7"), dispatchInputSha256, correlationNonce, publicEnvelopeSha256,
      publicReadyVersionId: readyVersion, receiptSha256, captureControlSha256 },
    { phase: "export-confirmed", authorizationSha256: hex("7"), dispatchInputSha256, correlationNonce, publisherRunId: 301, publisherAttempt: 1, ...publisher, artifactId: 302,
      archiveSha256: hex("8"), envelopeSha256: publicEnvelopeSha256, artifactPath: `provenance/runs/${envelope().candidateCommit}/${evidenceRunId}/public-envelope.json` }
  ];
}
const barrier = (root: string, id = 123): string => path.join(root, `repository-${id}.unresolved`);
async function directory(): Promise<string> {
  const root = await mkdtemp(path.join(await realpath(os.tmpdir()), "bootstrap-publication-state-")); directories.push(root); await chmod(root, 0o700); return root;
}
async function claim(root: string, value = envelope(), signal?: AbortSignal): Promise<PublicationAttempt> {
  const policy = runtimePolicy(root);
  const handle = await claimPublicationAttempt(policy, operation(policy, value), signal ? { signal } : {}); handles.push(handle); return handle;
}
function blocked(root: string, repositoryId: number): Promise<boolean> {
  return publicationRepositoryBlocked(runtimePolicy(root), repositoryId);
}
async function advanceNative(handle: PublicationAttempt, count = 6): Promise<PublicationAttempt> {
  for (const stage of nativeStages().slice(0, count)) await recordNativePublicationStage(handle, stage);
  return handle;
}
async function throughExport(root: string): Promise<PublicationAttempt> {
  return advanceNative(await claim(root));
}
async function throughBranch(root: string): Promise<PublicationAttempt> {
  const handle = await throughExport(root); await recordPublicationBranchAttempt(handle);
  await recordPublicationBranchObserved(handle, { branch: envelope().branch, commitSha: envelope().candidateCommit }); return handle;
}
beforeEach(() => { io.fault = undefined; io.onSync = undefined; io.events = []; });
afterEach(async () => {
  io.fault = undefined; io.onSync = undefined;
  await Promise.all(handles.splice(0).map((handle) => closePublicationAttempt(handle).catch(() => {})));
  await Promise.all(directories.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe("one-repository native publication recovery bookkeeping", () => {
  it("uses a fresh owned operation before claiming and preserves its exact identifiers", async () => {
    const root = await directory(); const policy = runtimePolicy(root);
    const stale = operation(policy, envelope(), () => { throw new Error("Fabricated governance drift."); });
    for (const invalid of [stale, { ...operation(policy) }, envelope() as unknown as NativePrepublicationOperation]) {
      await expect(claimPublicationAttempt(policy, invalid)).rejects.toThrow("manual reconciliation");
      expect(await readdir(root)).toEqual([]);
    }
    const handle = await claim(root);
    expect(describePublicationAttempt(handle)).toMatchObject({ operationId, intent: envelope(), authority: "none", barrier: "retained" });
    const intent = JSON.parse(await readFile(path.join(barrier(root), "intent.json"), "utf8"));
    expect(intent).toMatchObject({ schemaVersion: 2, operationId, intent: envelope(), publisher });
  });

  it("rejects an alternate recovery root, copied policy, or missing enrollment for the same operation", async () => {
    const root = await directory(); const policy = runtimePolicy(root); const native = operation(policy);
    const alternate = await directory();
    for (const inconsistent of [runtimePolicy(alternate), { ...policy }, runtimePolicy()]) {
      await expect(claimPublicationAttempt(inconsistent, native)).rejects.toThrow();
      expect(await readdir(root)).toEqual([]);
      expect(await readdir(alternate)).toEqual([]);
    }
    const claimed = await claimPublicationAttempt(policy, native); handles.push(claimed);
    await expect(claimPublicationAttempt(runtimePolicy(alternate), native)).rejects.toThrow();
    expect(await readdir(alternate)).toEqual([]);
    expect(await publicationRepositoryBlocked({ ...policy }, 123)).toBe(true);
  });

  it.each([
    { repositoryId: 0 }, { repositoryId: Number.MAX_SAFE_INTEGER + 1 }, { repository: "acme/../private" }, { candidateCommit: "short" },
    { branch: "bad branch" }, { branch: "x/../y" }, { branch: "x.lock" }, { branch: "x/.hidden" }, { branch: "x//y" },
    { branch: "@" }, { branch: "x@{0}" }, { branch: "/x" }, { branch: "x/" }, { target: { ...envelope().target, ref: "main" } },
    { target: { ...envelope().target, commit: "short" } }, { operationContextSha256: "bad" }
  ])("rejects unsupported operation projection fields before claiming a barrier (%j)", async (changed) => {
    const root = await directory();
    await expect(claim(root, { ...envelope(), ...changed })).rejects.toThrow("manual reconciliation");
    expect(await readdir(root)).toEqual([]);
  });

  it("claims the numeric repository once across concurrent candidates and renamed repositories", async () => {
    const root = await directory();
    const outcomes = await Promise.allSettled(Array.from({ length: 12 }, (_, i) => claim(root, { ...envelope(), branch: `codex/attempt-${i}` })));
    expect(outcomes.filter((item) => item.status === "fulfilled")).toHaveLength(1);
    await expect(claim(root, { ...envelope(), repository: "another/new-name", candidateCommit: "e".repeat(40),
      target: { ...envelope().target, ref: "refs/tags/v2.0.0", sha256: "f".repeat(64) } })).rejects.toThrow();
    expect(await blocked(root, 123)).toBe(true);
    expect(await blocked(root, 124)).toBe(false);
    await expect(claim(root, { ...envelope(), repositoryId: 124 })).resolves.toBeDefined();
  });

  it.each([0, 1, 2, 3, 4, 5])("blocks a branch intent before native export confirmation at step %i", async (count) => {
    const root = await directory(); const handle = await advanceNative(await claim(root), count);
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
    expect((await readdir(barrier(root))).some((name) => name.includes("branch-write"))).toBe(false);
  });

  it.each([
    [1, { signingIntentSha256: hex("a") }], [1, { publicReadyVersionId: "null" }], [1, { publicReadyVersionId: "v\u0000" }],
    [1, { publicReadyVersionId: "é".repeat(513) }], [0, { evidenceRunId: ".." }],
    [2, { publicEnvelopeSha256: hex("a") }], [3, { admissionSha256: hex("a") }], [3, { privateLocation: "not-allowed" }],
    [4, { receiptSha256: hex("a") }], [4, { captureControlSha256: hex("a") }], [4, { publicReadyVersionId: payloadVersion }],
    [4, { authorizationId: undefined }], [4, { authorizationId: "unsupported/id" }],
    [4, { authorizationId: ["AK", "IA"].join("") + "ABCDEFGHIJKLMNOP" }],
    [5, { authorizationSha256: undefined }], [5, { authorizationSha256: hex("a") }],
    [5, { dispatchInputSha256: hex("a") }], [5, { correlationNonce: "b".repeat(32) }], [5, { publisherAttempt: 2 }],
    [5, { workflowId: 999 }], [5, { workflowSha: "f".repeat(40) }], [5, { actorId: 999 }], [5, { publisherRunId: controllerRunId }],
    [5, { archiveSha256: "bad" }], [5, { envelopeSha256: hex("a") }], [5, { artifactPath: "provenance/runs/substituted.json" }]
  ] as const)("rejects mismatched or unknown stage evidence (%i %j)", async (index, override) => {
    const root = await directory(); const handle = await advanceNative(await claim(root), index);
    const current = nativeStages()[index]!;
    await expect(recordNativePublicationStage(handle, { ...current, ...override } as NativePublicationStage)).rejects.toThrow();
    await expect(recordNativePublicationStage(handle, current)).rejects.toThrow();
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
    expect((await readdir(barrier(root))).some((name) => name.endsWith(`-${current.phase}.json`))).toBe(false);
    expect(await blocked(root, 123)).toBe(true);
  });

  it("permits only one concurrent intent record and retains the repository claim after a lost effect response", async () => {
    const root = await directory(); const handle = await advanceNative(await claim(root), 4);
    const dispatch = nativeStages()[4]!;
    const concurrent = await Promise.allSettled([recordNativePublicationStage(handle, dispatch), recordNativePublicationStage(handle, dispatch)]);
    expect(concurrent.filter((item) => item.status === "fulfilled")).toHaveLength(1);
    expect(describePublicationAttempt(handle)).toMatchObject({ phase: "export-dispatch-attempted", lastAttempt: "native-export" });
    const recovery = await recordPublicationReconciliation(handle, "transport-uncertain");
    await closePublicationAttempt(handle);
    const persisted = JSON.parse(await readFile(path.join(barrier(root), "005-export-dispatch-attempted.json"), "utf8"));
    expect(persisted.nativeStage).toEqual(dispatch);
    expect(persisted.nativeStage.authorizationId).toBe("export-authorization.1");
    expect(JSON.stringify(recovery)).not.toContain("export-authorization.1");
    await expect(claim(root, { ...envelope(), candidateCommit: "f".repeat(40), branch: "codex/restarted" })).rejects.toThrow();
    expect(await blocked(root, 123)).toBe(true);
  });

  it.each([0, 2, 4])("does not allow progression after cancellation during the flush at step %i", async (index) => {
    const root = await directory(); const signal = new AbortController();
    const handle = await advanceNative(await claim(root, envelope(), signal.signal), index);
    const stage = nativeStages()[index]!;
    io.onSync = (location) => { if (location.endsWith(`-${stage.phase}.json`)) signal.abort(); };
    await expect(recordNativePublicationStage(handle, stage)).rejects.toThrow();
    expect(signal.signal.aborted).toBe(true);
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
    await expect(recordNativePublicationStage(handle, nativeStages()[index + 1]!)).rejects.toThrow();
    await closePublicationAttempt(handle);
    await expect(claim(root)).rejects.toThrow();
  });

  it("retains exact private observations with owner-only permissions and omits them from public facts", async () => {
    const root = await directory(); const handle = await throughExport(root);
    const record = JSON.parse(await readFile(path.join(barrier(root), "004-capture-confirmed.json"), "utf8"));
    expect(record.nativeStage).toEqual(nativeStages()[3]);
    const result = JSON.stringify(describePublicationAttempt(handle));
    for (const detail of [payloadVersion, readyVersion, hex("3"), hex("4"), hex("5")]) expect(result).not.toContain(detail);
    // A live handle rechecks the inode, mode and exact bytes of each record before a further effect.
    await chmod(path.join(barrier(root), "004-capture-confirmed.json"), 0o644);
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
  });

  it("flushes complete intent and phase records before returning at each required write boundary", async () => {
    const root = await directory(); const input = envelope(); const handle = await claim(root, input);
    input.branch = "codex/mutated-input"; input.target.sha256 = "0".repeat(64);
    const ready = describePublicationAttempt(handle); expect(ready.intent.branch).toBe(envelope().branch); expect(ready.intent.target.sha256).toBe(envelope().target.sha256);
    expect(Object.isFrozen(ready.intent.target)).toBe(true); expect(ready.authority).toBe("none");
    await advanceNative(handle);
    await recordPublicationBranchAttempt(handle);
    const branchSync = io.events.lastIndexOf(`sync:${path.join(barrier(root), "007-branch-write-attempted.json")}`);
    expect(branchSync).toBeGreaterThan(-1); expect(io.events.indexOf(`sync:${barrier(root)}`, branchSync)).toBeGreaterThan(branchSync);
    await recordPublicationBranchObserved(handle, { branch: envelope().branch, commitSha: envelope().candidateCommit });
    await recordPublicationPullRequestAttempt(handle);
    expect(io.events).toContain(`sync:${path.join(barrier(root), "009-pr-write-attempted.json")}`);
    const published = await recordPublicationPullRequestObserved(handle, { number: 15, url: "https://github.com/acme/example/pull/15" });
    expect(published).toMatchObject({ phase: "published", lastAttempt: "pull-request", barrier: "retained", authority: "none" });
    expect(JSON.stringify(published)).not.toContain(payloadVersion);
    expect(JSON.stringify(published)).not.toContain(readyVersion);
    const names = (await readdir(barrier(root))).filter((name) => name !== "intent.json").sort();
    let previous = await readFile(path.join(barrier(root), "intent.json"));
    for (const name of names) {
      const bytes = await readFile(path.join(barrier(root), name));
      expect(JSON.parse(bytes.toString()).previousSha256).toBe(createHash("sha256").update(previous).digest("hex")); previous = bytes;
    }
    await closePublicationAttempt(handle);
    expect(await blocked(root, 123)).toBe(true);
    await expect(claim(root)).rejects.toThrow();
  });

  it("does not allow copied handles, a second write attempt, or out-of-order PR mutation", async () => {
    const root = await directory(); const handle = await claim(root);
    await expect(recordPublicationBranchAttempt({ ...handle })).rejects.toThrow();
    await expect(recordPublicationPullRequestAttempt(handle)).rejects.toThrow();
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
    const second = await claim(root, { ...envelope(), repositoryId: 124 });
    await advanceNative(second); await recordPublicationBranchAttempt(second); await expect(recordPublicationBranchAttempt(second)).rejects.toThrow();
    expect(describePublicationAttempt(second)).toMatchObject({ phase: "reconcile-required", lastAttempt: "branch" });
  });

  it.each([
    ["branch", "governance"], ["branch", "operationId"], ["branch", "operationContextSha256"],
    ["pull-request", "governance"], ["pull-request", "operationId"], ["pull-request", "operationContextSha256"],
  ] as const)("withholds the %s intent when the owned %s changes", async (write, changed) => {
    const root = await directory();
    const policy = runtimePolicy(root);
    const native = operation(policy);
    const original = fixtures.get(native)!;
    const attempt = await claimPublicationAttempt(policy, native);
    handles.push(attempt);
    await advanceNative(attempt);
    if (write === "pull-request") {
      await recordPublicationBranchAttempt(attempt);
      await recordPublicationBranchObserved(attempt, { branch: envelope().branch, commitSha: envelope().candidateCommit });
    }
    const before = await readdir(barrier(root));
    const lastAttempt = describePublicationAttempt(attempt).lastAttempt;
    fixtures.set(native, () => {
      if (changed === "governance") throw new Error("The pilot is no longer eligible");
      return { ...(original() as object), [changed]: hex("f") };
    });
    const recordIntent = write === "branch" ? recordPublicationBranchAttempt : recordPublicationPullRequestAttempt;
    await expect(recordIntent(attempt)).rejects.toThrow("manual reconciliation");
    expect(await readdir(barrier(root))).toEqual(before);
    expect(describePublicationAttempt(attempt)).toMatchObject({ phase: "reconcile-required", barrier: "retained", lastAttempt });
    await expect(claim(root)).rejects.toThrow();
  });

  it("excludes a second intent and honors cancellation during the governance refresh", async () => {
    const root = await directory();
    const policy = runtimePolicy(root);
    const native = operation(policy);
    const abort = new AbortController();
    const attempt = await claimPublicationAttempt(policy, native, { signal: abort.signal });
    handles.push(attempt);
    await advanceNative(attempt);
    const original = fixtures.get(native)!;
    let entered!: () => void;
    let resume!: () => void;
    const refreshing = new Promise<void>((resolve) => { entered = resolve; });
    const pending = new Promise<void>((resolve) => { resume = resolve; });
    fixtures.set(native, async () => { entered(); await pending; return original(); });
    const intent = recordPublicationBranchAttempt(attempt);
    await refreshing;
    try {
      await expect(recordPublicationBranchAttempt(attempt)).rejects.toThrow();
      abort.abort();
    } finally { resume(); }
    await expect(intent).rejects.toThrow("manual reconciliation");
    expect(await readdir(barrier(root))).not.toContain("007-branch-write-attempted.json");
    expect(describePublicationAttempt(attempt)).toMatchObject({ phase: "reconcile-required", lastAttempt: "native-export" });
  });

  it.each([
    { branch: "codex/wrong", commitSha: envelope().candidateCommit }, { branch: envelope().branch, commitSha: "e".repeat(40) },
    { branch: envelope().branch, commitSha: envelope().candidateCommit, approved: true }
  ])("refuses a mismatched branch observation without releasing the barrier", async (observed) => {
    const root = await directory(); const handle = await throughExport(root); await recordPublicationBranchAttempt(handle);
    await expect(recordPublicationBranchObserved(handle, observed)).rejects.toThrow();
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required"); expect(await blocked(root, 123)).toBe(true);
  });

  it.each([
    { number: 0, url: "https://github.com/acme/example/pull/0" }, { number: 15, url: "https://github.com/acme/other/pull/15" },
    { number: 15, url: "https://github.com/acme/example/pull/15?token=fake" }, { number: 15, url: "https://github.com/acme/example/pull/15", extra: true }
  ])("refuses arbitrary PR URLs/extra recovery data", async (observed) => {
    const root = await directory(); const handle = await throughBranch(root); await recordPublicationPullRequestAttempt(handle);
    await expect(recordPublicationPullRequestObserved(handle, observed)).rejects.toThrow();
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
  });

  it("records the parsed PR URL once without re-reading a mutable observation", async () => {
    const root = await directory(); const handle = await throughBranch(root); await recordPublicationPullRequestAttempt(handle);
    const canonical = "https://github.com/acme/example/pull/15";
    let reads = 0;
    const observed = { number: 15, get url() { return reads++ === 0 ? canonical : "https://untrusted.test/changed"; } };
    expect(await recordPublicationPullRequestObserved(handle, observed)).toMatchObject({ pullRequest: { number: 15, url: canonical } });
    expect(reads).toBe(1);
  });

  it.each(["transport-uncertain", "verification-failed", "cleanup-uncertain"] as const)("preserves known public facts after %s", async (reason) => {
    const root = await directory(); const handle = await throughBranch(root); await recordPublicationPullRequestAttempt(handle);
    await recordPublicationPullRequestObserved(handle, { number: 15, url: "https://github.com/acme/example/pull/15" });
    expect(await recordPublicationReconciliation(handle, reason)).toMatchObject({ phase: "reconcile-required", lastAttempt: "pull-request", pullRequest: { number: 15 } });
    await expect(recordPublicationPullRequestAttempt(handle)).rejects.toThrow();
    await closePublicationAttempt(handle); await expect(claim(root, { ...envelope(), branch: "codex/new-attempt" })).rejects.toThrow();
  });

  it("preserves a cancelled owner and permits recording the cancellation without a further write", async () => {
    const root = await directory(); const controller = new AbortController(); const handle = await claim(root, envelope(), controller.signal);
    controller.abort(); expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
    await recordPublicationReconciliation(handle, "cancelled"); expect(await blocked(root, 123)).toBe(true);
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
  });

  it("does not create a barrier for already-cancelled work", async () => {
    const root = await directory(); await expect(claim(root, envelope(), AbortSignal.abort())).rejects.toThrow(); expect(await readdir(root)).toEqual([]);
  });

  it("does not create a barrier when cancellation arrives during the live owned-operation refresh", async () => {
    const root = await directory(); const policy = runtimePolicy(root);
    const cancellation = new AbortController(); const valid = operation(policy);
    const cancelled = operation(policy, envelope(), async () => {
      await Promise.resolve(); cancellation.abort(); return fixtures.get(valid)!();
    });
    await expect(claimPublicationAttempt(policy, cancelled, { signal: cancellation.signal })).rejects.toThrow();
    expect(cancellation.signal.aborted).toBe(true); expect(await readdir(root)).toEqual([]);
  });

  it("respects policy cancellation even with a separate caller signal", async () => {
    const root = await directory(); const policyCancellation = new AbortController(); const caller = new AbortController();
    const policy = runtimePolicy(root, policyCancellation.signal);
    const handle = await claimPublicationAttempt(policy, operation(policy), { signal: caller.signal }); handles.push(handle);
    policyCancellation.abort();
    await expect(recordNativePublicationStage(handle, nativeStages()[0]!)).rejects.toThrow();
    expect(caller.signal.aborted).toBe(false);
    expect(await readdir(barrier(root))).toEqual(expect.arrayContaining(["intent.json", "000-ready.json"]));
    expect((await readdir(barrier(root))).some((name) => name.endsWith("-queue-write-attempted.json"))).toBe(false);
  });

  it.each(["writeFile", "sync", "close"] as const)("keeps partial initialization after %s failure and blocks a regenerated candidate", async (method) => {
    const root = await directory(); io.fault = { method, part: "intent.json" };
    await expect(claim(root)).rejects.toThrow(); expect(io.fault.fired).toBe(true);
    io.fault = undefined; expect(await blocked(root, 123)).toBe(true);
    await expect(claim(root, { ...envelope(), candidateCommit: "e".repeat(40) })).rejects.toThrow();
  });

  it.each(["007-branch-write-attempted.json", "009-pr-write-attempted.json"])("does not continue after a partial %s record", async (name) => {
    const root = await directory(); const handle = name.startsWith("007") ? await throughExport(root) : await throughBranch(root);
    io.fault = { method: "writeFile", part: name };
    const record = name.startsWith("007") ? recordPublicationBranchAttempt : recordPublicationPullRequestAttempt;
    await expect(record(handle)).rejects.toThrow(); expect(await readFile(path.join(barrier(root), name), "utf8")).toBe("{partial");
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required"); io.fault = undefined;
    await expect(record(handle)).rejects.toThrow(); expect(await blocked(root, 123)).toBe(true);
  });

  it.each(["file", "directory"])("treats uncertainty during %s flush as terminal", async (kind) => {
    const root = await directory(); const handle = await throughExport(root);
    io.fault = { method: "sync", part: kind === "directory" ? barrier(root) : path.join(barrier(root), "007-branch-write-attempted.json"), exact: true };
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow(); expect(io.fault.fired).toBe(true); io.fault = undefined;
    expect(describePublicationAttempt(handle)).toMatchObject({ phase: "reconcile-required", lastAttempt: "branch" });
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
  });

  it("retains an exclusive directory when the first root flush fails", async () => {
    const root = await directory(); io.fault = { method: "sync", part: root, exact: true };
    await expect(claim(root)).rejects.toThrow(); expect(io.fault.fired).toBe(true); io.fault = undefined;
    expect(await readdir(barrier(root))).toEqual([]); await expect(claim(root)).rejects.toThrow();
  });

  it("does not report absence if closing a dry-run root descriptor fails", async () => {
    const root = await directory(); io.fault = { method: "close", part: root, exact: true };
    expect(await blocked(root, 123)).toBe(true); expect(io.fault.fired).toBe(true);
  });

  it("invalidates a handle and retains state when descriptor cleanup is uncertain", async () => {
    const root = await directory(); const handle = await claim(root); io.fault = { method: "close", part: ".unresolved" };
    await expect(closePublicationAttempt(handle)).rejects.toThrow(); expect(() => describePublicationAttempt(handle)).toThrow();
    io.fault = undefined; expect(await blocked(root, 123)).toBe(true);
  });

  it.each(["content", "replacement", "hardlink", "mode", "extra-file", "symlink"])("detects %s tampering before recording an attempted write", async (kind) => {
    const root = await directory(); const handle = await throughExport(root); const file = path.join(barrier(root), "intent.json");
    if (kind === "content") await writeFile(file, "{}");
    if (kind === "replacement") { const bytes = await readFile(file); await rename(file, `${file}.old`); await writeFile(file, bytes, { mode: 0o600 }); await rm(`${file}.old`); }
    if (kind === "hardlink") await link(file, path.join(root, "second-link"));
    if (kind === "mode") await chmod(file, 0o644);
    if (kind === "extra-file") await writeFile(path.join(barrier(root), "unknown"), "x", { mode: 0o600 });
    if (kind === "symlink") { await rename(file, `${file}.old`); await symlink(`${file}.old`, file); }
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
    expect((await readdir(barrier(root))).some((name) => name.includes("branch-write"))).toBe(false);
    expect(describePublicationAttempt(handle).phase).toBe("reconcile-required");
  });

  it("refuses renamed/replaced root or barrier identities", async () => {
    const root = await directory(); const handle = await throughExport(root);
    await rename(barrier(root), path.join(root, "saved-barrier")); await mkdir(barrier(root), { mode: 0o700 });
    await expect(recordPublicationBranchAttempt(handle)).rejects.toThrow();
    const otherRoot = await directory(); const other = await throughExport(otherRoot);
    await rename(otherRoot, `${otherRoot}-saved`); directories.push(`${otherRoot}-saved`); await mkdir(otherRoot, { mode: 0o700 });
    await expect(recordPublicationBranchAttempt(other)).rejects.toThrow();
  });

  it("rejects public roots, symlink roots, and pre-existing irregular barriers", async () => {
    const root = await directory(); await chmod(root, 0o755); await expect(claim(root)).rejects.toThrow();
    expect(await blocked(root, 123)).toBe(true); await chmod(root, 0o700);
    const container = await directory(); const shortcut = path.join(container, "shortcut"); await symlink(root, shortcut);
    await expect(claim(shortcut)).rejects.toThrow();
    await writeFile(barrier(root), "previous partial attempt"); await expect(claim(root)).rejects.toThrow();
    expect(await blocked(root, 123)).toBe(true);
    expect(await blocked(path.join(root, "absent-root"), 123)).toBe(true);
  });
});
