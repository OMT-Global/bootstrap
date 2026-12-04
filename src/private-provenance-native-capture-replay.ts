import { createHash } from "node:crypto";
import {
  GetObjectCommand, PutObjectCommand, type GetObjectCommandOutput, type PutObjectCommandOutput, type S3Client
} from "@aws-sdk/client-s3";
import type { NativeCaptureReplayIntent } from "./private-provenance-capture-ingress.js";
import { controlDigest, controlHash, controlWire, PrivateControlError, requireControl } from "./private-provenance-control.js";
import { NATIVE_ADMISSION, publicReadyVersion } from "./private-provenance-native-contract.js";
import { nativeCaptureReplayLeasePolicy, type NativeCaptureReplayStorage } from "./private-provenance-native-capture-replay-policy.js";

type ReplayClient = Pick<S3Client, "send" | "config">;
type BeforeReplaySend = (signal: AbortSignal) => Promise<void>;
type RunReplayRequest = <T>(key: string, versionId: string | undefined,
  execute: (s3: ReplayClient, signal: AbortSignal, beforeSend?: BeforeReplaySend) => Promise<T>, policy: string) => Promise<T>;

async function executeMarkerPhase<T>(run: RunReplayRequest, key: string, versionId: string | undefined, policy: string,
  requireActive: () => void, execute: (s3: ReplayClient, signal: AbortSignal, requireOpen: () => void) => Promise<T>): Promise<T> {
  let started = false;
  let closed = false;
  let repeated = false;
  let completion: { value: T } | undefined;
  const phase = new AbortController();
  async function invoke(s3: ReplayClient, leaseSignal: AbortSignal, beforeSend?: BeforeReplaySend): Promise<T> {
    if (started || closed) {
      repeated = true;
      phase.abort();
      throw new PrivateControlError();
    }
    started = true;
    const signal = AbortSignal.any([leaseSignal, phase.signal]);
    const requireOpen = () => {
      requireControl(!closed && !repeated && !signal.aborted);
      requireActive();
      requireControl(!signal.aborted);
    };
    requireOpen();
    const maxAttempts = await s3.config.maxAttempts();
    requireOpen();
    requireControl(maxAttempts === 1 && s3.config.followRegionRedirects === false);
    if (beforeSend) {
      await beforeSend(signal);
      requireOpen();
    }
    const value = await execute(s3, signal, requireOpen);
    requireOpen();
    completion = { value };
    return value;
  }

  requireActive();
  try {
    await run(key, versionId, (s3, signal, beforeSend) => {
      const pending = invoke(s3, signal, beforeSend);
      // A runner that abandons the callback must not cause an unhandled rejection.
      void pending.catch(() => {});
      return pending;
    }, policy);
  } finally {
    closed = true;
    if (!completion) phase.abort();
  }
  requireActive();
  requireControl(!repeated && completion);
  return completion.value;
}

function exactMarkerVersion(output: PutObjectCommandOutput | GetObjectCommandOutput, checksum: string, serviceKey: string) {
  requireControl(output.$metadata.httpStatusCode === 200 && (output.$metadata.attempts === undefined || output.$metadata.attempts === 1)
    && output.Expiration === undefined && output.ChecksumType === "FULL_OBJECT"
    && output.ChecksumSHA256 === checksum && output.ServerSideEncryption === "aws:kms" && output.SSEKMSKeyId === serviceKey
    && (output.BucketKeyEnabled === undefined || output.BucketKeyEnabled === false)
    && output.SSECustomerAlgorithm === undefined && output.SSECustomerKeyMD5 === undefined);
  const versionId = publicReadyVersion.parse(output.VersionId);
  // The scoped read may also bind the exact version in its session policy.
  requireControl(!versionId.includes("${") && Buffer.from(versionId, "utf8").toString("utf8") === versionId);
  return versionId;
}

async function verifyMarkerBody(output: GetObjectCommandOutput, bytes: Buffer, versionId: string,
  checksum: string, serviceKey: string, signal: AbortSignal, requireOpen: () => void) {
  const body = output.Body;
  const destroy = () => { if (body && "destroy" in body && typeof body.destroy === "function") body.destroy(); };
  signal.addEventListener("abort", destroy, { once: true });
  try {
    requireOpen();
    requireControl(exactMarkerVersion(output, checksum, serviceKey) === versionId
      && output.DeleteMarker !== true && output.ContentRange === undefined && output.PartsCount === undefined
      && output.ContentType === "application/json" && output.ContentLength === bytes.byteLength
      && output.ContentEncoding === undefined && (output.MissingMeta ?? 0) === 0
      && Object.keys(output.Metadata ?? {}).length === 0
      && body && Symbol.asyncIterator in body);
    let offset = 0;
    for await (const chunk of body as AsyncIterable<Uint8Array>) {
      requireOpen();
      requireControl(chunk instanceof Uint8Array && chunk.byteLength > 0
        && offset + chunk.byteLength <= bytes.byteLength && bytes.subarray(offset, offset + chunk.byteLength).equals(chunk));
      offset += chunk.byteLength;
    }
    requireOpen();
    requireControl(offset === bytes.byteLength);
  } finally {
    signal.removeEventListener("abort", destroy);
    destroy();
  }
}

/** Internal data plane. The hosted intake owns authority and leases single-attempt clients for each request. */
export async function reserveNativeCaptureReplayMarkers(intent: NativeCaptureReplayIntent, scope: NativeCaptureReplayStorage,
  run: RunReplayRequest, requireActive: () => void): Promise<void> {
  try {
    requireActive();
    requireControl(intent.domain === NATIVE_ADMISSION);
    const { bucket, accountId, serviceKey } = scope;
    const storage = { bucket, accountId, serviceKey };
    const admissionReplaySha256 = controlDigest.parse(intent.admission.replaySha256);
    const submissionReplaySha256 = controlDigest.parse(intent.submission.replaySha256);
    const bytes = controlWire({ domain: "bootstrap-fleet-native-capture-replay", version: 1, canonicalization: "sorted-json-v1",
      admissionReplaySha256, submissionReplaySha256, admissionSha256: controlDigest.parse(intent.admission.digest),
      submissionSha256: controlDigest.parse(intent.submission.digest),
      operationSha256: controlHash(controlWire({ operationId: intent.operationId, operationContextSha256: intent.operationContextSha256,
        publicEnvelopeSha256: intent.publicEnvelopeSha256 })),
      configurationSha256: controlHash(controlWire({ configEpoch: intent.configEpoch, categoryPolicyId: intent.categoryPolicyId })) });
    const checksum = createHash("sha256").update(bytes).digest("base64");
    const markers = [
      `capture-replay/v1/native/admission/${admissionReplaySha256}.json`,
      `capture-replay/v1/native/submission/${submissionReplaySha256}.json`
    ];
    for (const key of markers) {
      const reference = { Bucket: bucket, Key: key, ExpectedBucketOwner: accountId };
      const versionId = await executeMarkerPhase(run, key, undefined, nativeCaptureReplayLeasePolicy(storage, key, undefined),
        requireActive, async (s3, signal, requireOpen) => {
          const output = await s3.send(new PutObjectCommand({ ...reference, IfNoneMatch: "*", Body: Buffer.from(bytes),
            ContentLength: bytes.byteLength, ContentType: "application/json", ChecksumAlgorithm: "SHA256", ChecksumSHA256: checksum,
            ServerSideEncryption: "aws:kms", SSEKMSKeyId: serviceKey, BucketKeyEnabled: false }), { abortSignal: signal });
          requireOpen();
          return exactMarkerVersion(output, checksum, serviceKey);
        });
      requireActive();
      await executeMarkerPhase(run, key, versionId, nativeCaptureReplayLeasePolicy(storage, key, versionId),
        requireActive, async (s3, signal, requireOpen) => {
          const output = await s3.send(new GetObjectCommand({ ...reference, VersionId: versionId, ChecksumMode: "ENABLED" }),
            { abortSignal: signal });
          await verifyMarkerBody(output, bytes, versionId, checksum, serviceKey, signal, requireOpen);
          requireOpen();
        });
      requireActive();
    }
  } catch {
    // An existing marker or ambiguous response consumes this attempt. No rollback or retry follows either.
    throw new PrivateControlError();
  }
}
