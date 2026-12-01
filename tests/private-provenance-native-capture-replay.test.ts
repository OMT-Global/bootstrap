import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import {
  GetObjectCommand, PutObjectCommand,
  type GetObjectCommandOutput, type PutObjectCommandOutput, type S3Client
} from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import type { NativeCaptureReplayIntent } from "../src/private-provenance-capture-ingress.js";
import { controlHash, controlWire, PrivateControlError } from "../src/private-provenance-control.js";
import { NATIVE_ADMISSION } from "../src/private-provenance-native-contract.js";
import { reserveNativeCaptureReplayMarkers } from "../src/private-provenance-native-capture-replay.js";

const scope = {
  bucket: "fabricated-state",
  accountId: "123456789012",
  serviceKey: "arn:aws:kms:us-east-2:123456789012:key/01234567-89ab-cdef-0123-456789abcdef"
};
const expiresAt = "2026-11-19T15:00:00.000Z";

function intent(admissionId = "admission-1", requestId = "request-1", configEpoch = 5): NativeCaptureReplayIntent {
  const domain = NATIVE_ADMISSION;
  const producerId = "producer-1";
  return {
    domain, operationId: "operation-1", operationContextSha256: "e".repeat(64), configEpoch,
    categoryPolicyId: "category-policy-1", publicEnvelopeSha256: "f".repeat(64),
    admission: {
      id: admissionId, expiresAt, digest: controlHash(controlWire({ admissionId, configEpoch })),
      replaySha256: controlHash(controlWire({ domain, admissionId }))
    },
    submission: {
      producerId, requestId, expiresAt, digest: controlHash(controlWire({ admissionId, requestId, configEpoch })),
      replaySha256: controlHash(controlWire({ domain, producerId, requestId }))
    }
  };
}

const admissionKey = (input: NativeCaptureReplayIntent) => `capture-replay/v1/native/admission/${input.admission.replaySha256}.json`;
const submissionKey = (input: NativeCaptureReplayIntent) => `capture-replay/v1/native/submission/${input.submission.replaySha256}.json`;
const checksum = (body: Uint8Array) => createHash("sha256").update(body).digest("base64");
const providerError = (name: string, httpStatusCode: number) =>
  Object.assign(new Error("synthetic provider failure"), { name, $metadata: { httpStatusCode } });
const expiration = 'expiry-date="Thu, 19 Nov 2026 15:00:00 GMT", rule-id="expire-markers"';

type ReplayCommand = PutObjectCommand | GetObjectCommand;
type ProviderResult = Omit<
  GetObjectCommandOutput & PutObjectCommandOutput, "Body"
> & { Body?: Readable };
type ProviderHook = (result: ProviderResult) => ProviderResult;
type StoredMarker = { versionId: string; body: Buffer };
type LeaseOverride = <T>(invoke: () => Promise<T>) => Promise<T>;

function fixture(markers = new Map<string, StoredMarker>(), maxAttempts = 1, followRegionRedirects = false) {
  const controller = new AbortController();
  const calls: ReplayCommand[] = [];
  const leases: { key: string; versionId: string | undefined }[] = [];
  const hooks = new Map<number, ProviderHook>();
  const afterLease = new Map<number, () => void>();
  const overrideLease = new Map<number, LeaseOverride>();
  const requireActive = () => { if (controller.signal.aborted) throw new Error("inactive intake"); };

  const run: Parameters<typeof reserveNativeCaptureReplayMarkers>[2] = async (key, versionId, execute) => {
    leases.push({ key, versionId });
    const lease = leases.length;
    const s3 = {
      config: { maxAttempts: async () => maxAttempts, followRegionRedirects },
      send: async (command: ReplayCommand, options: { abortSignal: AbortSignal }): Promise<ProviderResult> => {
        expect(options.abortSignal.aborted).toBe(false);
        expect(command.input.Key).toBe(key);
        const sequence = calls.push(command);
        let stored = markers.get(key);
        if (command instanceof PutObjectCommand) {
          expect(versionId).toBeUndefined();
          expect(command.input.IfNoneMatch).toBe("*");
          if (stored) throw providerError("PreconditionFailed", 412);
          if (!(command.input.Body instanceof Uint8Array)) throw new Error("expected bytes");
          stored = { body: Buffer.from(command.input.Body), versionId: `version-${markers.size + 1}` };
          markers.set(key, stored);
        } else {
          expect(command).toBeInstanceOf(GetObjectCommand);
          expect(command.input.VersionId).toBe(versionId);
          if (!stored || stored.versionId !== versionId) throw providerError("NoSuchVersion", 404);
        }
        const result: ProviderResult = {
          $metadata: { httpStatusCode: 200 },
          VersionId: stored.versionId,
          ServerSideEncryption: "aws:kms",
          SSEKMSKeyId: scope.serviceKey,
          BucketKeyEnabled: false,
          ChecksumType: "FULL_OBJECT",
          ChecksumSHA256: checksum(stored.body)
        };
        if (command instanceof GetObjectCommand) {
          result.ContentType = "application/json";
          result.ContentLength = stored.body.length;
          result.Body = Readable.from([stored.body.subarray(0, 64), stored.body.subarray(64)]);
        }
        return hooks.get(sequence)?.(result) ?? result;
      }
    } as unknown as Pick<S3Client, "send" | "config">;
    const invoke = () => execute(s3, controller.signal);
    const override = overrideLease.get(lease);
    const result = await (override ? override(invoke) : invoke());
    afterLease.get(lease)?.();
    return result;
  };

  return { calls, leases, controller, hooks, afterLease, overrideLease, markers, reserve: (input = intent(), bucketScope = scope) =>
    reserveNativeCaptureReplayMarkers(input, bucketScope, run, requireActive) };
}

describe("native capture replay markers", () => {
  it("writes each permanent claim once and verifies its exact version before the next step", async () => {
    const f = fixture();
    const source = intent();
    await expect(f.reserve(source)).resolves.toBeUndefined();
    const first = admissionKey(source);
    const second = submissionKey(source);
    const firstBody = f.markers.get(first)!.body;
    expect(f.markers.get(second)?.body).toEqual(firstBody);
    const record = JSON.parse(firstBody.toString("utf8"));
    expect(firstBody).toEqual(controlWire(record));
    expect(record).toEqual({
      domain: "bootstrap-fleet-native-capture-replay", version: 1, canonicalization: "sorted-json-v1",
      admissionReplaySha256: source.admission.replaySha256, submissionReplaySha256: source.submission.replaySha256,
      admissionSha256: source.admission.digest, submissionSha256: source.submission.digest,
      operationSha256: controlHash(controlWire({
        operationId: source.operationId, operationContextSha256: source.operationContextSha256,
        publicEnvelopeSha256: source.publicEnvelopeSha256
      })),
      configurationSha256: controlHash(controlWire({ configEpoch: source.configEpoch, categoryPolicyId: source.categoryPolicyId }))
    });
    expect(f.leases).toEqual([
      { key: first, versionId: undefined }, { key: first, versionId: "version-1" },
      { key: second, versionId: undefined }, { key: second, versionId: "version-2" }
    ]);
    expect(f.calls.map((call) => call.constructor)).toEqual([
      PutObjectCommand, GetObjectCommand, PutObjectCommand, GetObjectCommand
    ]);
    for (const [index, key] of [first, second].entries()) {
      const reference = { Bucket: scope.bucket, Key: key, ExpectedBucketOwner: scope.accountId };
      expect(f.calls[index * 2]?.input).toEqual({
        ...reference, Body: firstBody, ContentLength: firstBody.length, ContentType: "application/json",
        IfNoneMatch: "*", ChecksumAlgorithm: "SHA256", ChecksumSHA256: checksum(firstBody),
        ServerSideEncryption: "aws:kms", SSEKMSKeyId: scope.serviceKey, BucketKeyEnabled: false
      });
      expect(f.calls[index * 2 + 1]?.input).toEqual({
        ...reference, VersionId: `version-${index + 1}`, ChecksumMode: "ENABLED"
      });
    }
  });

  it.each([
    ["admission", intent("admission-1", "request-2"), 2],
    ["submission", intent("admission-2", "request-1"), 3]
  ] as const)("allows only one simultaneous success for a shared %s", async (_name, competing, storedCount) => {
    const f = fixture();
    const outcomes = await Promise.allSettled([f.reserve(), f.reserve(competing)]);
    expect(outcomes.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
    expect(f.markers.size).toBe(storedCount);
    expect(f.calls.filter((call) => call instanceof GetObjectCommand
      && call.input.Key?.startsWith("capture-replay/v1/native/submission/"))).toHaveLength(1);
  });

  it.each([1, 2, 3, 4])("stops at an uncertain operation %i and retains every occupied marker", async (phase) => {
    const f = fixture();
    f.hooks.set(phase, () => { throw providerError("TimeoutError", 503); });
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    expect(f.calls).toHaveLength(phase);
    expect(f.markers.size).toBe(phase <= 2 ? 1 : 2);

    const restarted = fixture(f.markers);
    await expect(restarted.reserve(intent("admission-1", "replacement", 6))).rejects.toThrow();
    expect(restarted.calls.map((call) => call.input.Key)).toEqual([admissionKey(intent())]);
    expect(restarted.markers.size).toBe(phase <= 2 ? 1 : 2);
  });

  it("denies a client configured to retry before sending the first write", async () => {
    const f = fixture(undefined, 2);
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    expect(f.calls).toHaveLength(0);
    expect(f.markers.size).toBe(0);
  });

  it("denies region redirects before sending the first write", async () => {
    const f = fixture(undefined, 1, true);
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    expect(f.calls).toHaveLength(0);
  });

  it("denies a runner that skips readback and closes the phase against late calls", async () => {
    const f = fixture();
    let invokeLater: (() => Promise<unknown>) | undefined;
    f.overrideLease.set(2, async <T>(invoke: () => Promise<T>) => {
      invokeLater = invoke;
      return undefined as T;
    });
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    await expect(invokeLater!()).rejects.toThrow(PrivateControlError);
    expect(f.calls.map((call) => call.constructor)).toEqual([PutObjectCommand]);
    expect(f.markers.size).toBe(1);
  });

  it("denies a runner that hides the readback failure", async () => {
    const f = fixture();
    f.hooks.set(2, (response) => ({ ...response, VersionId: "other-version" }));
    f.overrideLease.set(2, async <T>(invoke: () => Promise<T>) => invoke().catch(() => undefined as T));
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    expect(f.calls.map((call) => call.constructor)).toEqual([PutObjectCommand, GetObjectCommand]);
    expect(f.markers.size).toBe(1);
  });

  it.each([false, true])("refuses a repeated write callback when the first write reports failure = %s", async (fail) => {
    const f = fixture();
    if (fail) f.hooks.set(1, () => { throw providerError("TimeoutError", 503); });
    f.overrideLease.set(1, async <T>(invoke: () => Promise<T>) => {
      const result = await invoke().catch(() => undefined as T);
      await expect(invoke()).rejects.toThrow(PrivateControlError);
      return result;
    });
    await expect(f.reserve()).rejects.toThrow(PrivateControlError);
    expect(f.calls.map((call) => call.constructor)).toEqual([PutObjectCommand]);
    expect(f.markers.size).toBe(1);
  });

  it("uses the successfully verified write response version even if the runner returns another", async () => {
    const f = fixture();
    f.overrideLease.set(1, async <T>(invoke: () => Promise<T>) => {
      await invoke();
      return "runner-provided-placeholder" as T;
    });
    await expect(f.reserve()).resolves.toBeUndefined();
    expect((f.calls[1] as GetObjectCommand).input.VersionId).toBe("version-1");
  });

  it("denies a runner that exits while verification is still streaming", async () => {
    const f = fixture();
    let startReading!: () => void;
    const reading = new Promise<void>((resolve) => { startReading = resolve; });
    let finishReading!: () => void;
    const finish = new Promise<void>((resolve) => { finishReading = resolve; });
    let detached: Promise<unknown> | undefined;
    const body = Readable.from((async function* () {
      startReading();
      await finish;
      yield f.markers.get(admissionKey(intent()))!.body;
    })());
    f.hooks.set(2, (response) => ({ ...response, Body: body }));
    f.overrideLease.set(2, async <T>(invoke: () => Promise<T>) => {
      detached = invoke();
      await reading;
      return undefined as T;
    });
    try {
      await expect(f.reserve()).rejects.toThrow(PrivateControlError);
      expect(body.destroyed).toBe(true);
    } finally { finishReading(); }
    await expect(detached).rejects.toThrow();
    expect(f.calls.map((call) => call.constructor)).toEqual([PutObjectCommand, GetObjectCommand]);
    expect(f.markers.size).toBe(1);
  });

  it("keeps the original enrolled storage scope across awaited requests", async () => {
    const f = fixture();
    const bucketScope = { ...scope };
    f.afterLease.set(1, () => Object.assign(bucketScope, {
      bucket: "different-state", accountId: "999999999999", serviceKey: "different-key"
    }));
    await expect(f.reserve(intent(), bucketScope)).resolves.toBeUndefined();
    expect(f.calls).toHaveLength(4);
    for (const call of f.calls) {
      expect(call.input.Bucket).toBe(scope.bucket);
      expect(call.input.ExpectedBucketOwner).toBe(scope.accountId);
      if (call instanceof PutObjectCommand) expect(call.input.SSEKMSKeyId).toBe(scope.serviceKey);
    }
  });

  it.each([
    ["missing version", { VersionId: undefined }],
    ["unversioned object", { VersionId: "null" }],
    ["policy variable in version", { VersionId: "${aws:username}" }],
    ["unexpected status", { $metadata: { httpStatusCode: 204 } }],
    ["retried request", { $metadata: { httpStatusCode: 200, attempts: 2 } }],
    ["wrong key", { SSEKMSKeyId: "other-service-key" }],
    ["bucket key", { BucketKeyEnabled: true }],
    ["lifecycle expiration", { Expiration: expiration }],
    ["wrong checksum", { ChecksumSHA256: "invalid" }],
    ["composite checksum", { ChecksumType: "COMPOSITE" }]
  ] as const)("denies a create response with %s before any readback", async (_name, fields) => {
    const f = fixture();
    f.hooks.set(1, (result) => ({ ...result, ...fields }) as ProviderResult);
    await expect(f.reserve()).rejects.toThrow();
    expect(f.calls).toHaveLength(1);
    expect(f.markers.size).toBe(1);
  });

  it.each([
    ["unexpected version", (result: ProviderResult) => ({ ...result, VersionId: "other-version" })],
    ["delete marker", (result: ProviderResult) => ({ ...result, DeleteMarker: true })],
    ["partial content", (result: ProviderResult) => ({ ...result, ContentRange: "bytes 0-1/20" })],
    ["unexpected status", (result: ProviderResult) => ({ ...result, $metadata: { httpStatusCode: 206 } })],
    ["wrong key", (result: ProviderResult) => ({ ...result, SSEKMSKeyId: "other-service-key" })],
    ["bucket key", (result: ProviderResult) => ({ ...result, BucketKeyEnabled: true })],
    ["lifecycle expiration", (result: ProviderResult) => ({ ...result, Expiration: expiration })],
    ["omitted user metadata", (result: ProviderResult) => ({ ...result, MissingMeta: 1 })],
    ["wrong checksum", (result: ProviderResult) => ({ ...result, ChecksumSHA256: "invalid" })],
    ["composite checksum", (result: ProviderResult) => ({ ...result, ChecksumType: "COMPOSITE" })],
    ["early EOF", (result: ProviderResult) => ({ ...result, Body: Readable.from([Buffer.alloc(1)]) })],
    ["different bytes under the same response checksum", (result: ProviderResult) => ({
      ...result, Body: Readable.from([Buffer.alloc(result.ContentLength!)])
    })],
    ["oversized body", (result: ProviderResult) => ({
      ...result, Body: Readable.from([Buffer.alloc(result.ContentLength! + 1)])
    })]
  ] satisfies [string, ProviderHook][])("denies readback with %s before any submission write", async (_name, change) => {
    const f = fixture();
    f.hooks.set(2, change);
    await expect(f.reserve()).rejects.toThrow();
    expect(f.calls).toHaveLength(2);
    expect(f.markers.size).toBe(1);
  });

  it("cancels during verification and closes the read body", async () => {
    const f = fixture();
    let body: Readable | undefined;
    f.hooks.set(2, (result) => {
      const bytes = f.markers.get(admissionKey(intent()))!.body;
      const stream = Readable.from((async function* () {
        yield bytes.subarray(0, 1);
        f.controller.abort();
        yield bytes.subarray(1);
      })());
      body = stream;
      return { ...result, Body: stream };
    });
    await expect(f.reserve()).rejects.toThrow();
    expect(body?.destroyed).toBe(true);
    expect(f.calls).toHaveLength(2);
    expect(f.markers.size).toBe(1);
  });

  it.each([0, 1, 2, 3, 4])("rechecks the intake after %i completed calls", async (phase) => {
    const f = fixture();
    if (phase === 0) f.controller.abort();
    else f.afterLease.set(phase, () => f.controller.abort());
    await expect(f.reserve()).rejects.toThrow();
    expect(f.calls).toHaveLength(phase);
  });
});
