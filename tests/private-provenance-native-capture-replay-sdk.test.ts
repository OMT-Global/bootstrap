import { ok } from "node:assert/strict";
import { Readable } from "node:stream";
import { S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import { NATIVE_ADMISSION } from "../src/private-provenance-native-contract.js";
import { PrivateControlError } from "../src/private-provenance-control.js";
import { reserveNativeCaptureReplayMarkers } from "../src/private-provenance-native-capture-replay.js";
import { nativeCaptureReplayLeasePolicy } from "../src/private-provenance-native-capture-replay-policy.js";
import type { NativeCaptureReplayIntent } from "../src/private-provenance-capture-ingress.js";

const scope = {
  bucket: "fabricated-state", accountId: "123456789012",
  serviceKey: "arn:aws:kms:us-east-2:123456789012:key/00000000-0000-0000-0000-000000000001"
};
const intent: NativeCaptureReplayIntent = {
  domain: NATIVE_ADMISSION, operationId: "operation-1", operationContextSha256: "1".repeat(64),
  configEpoch: 7, categoryPolicyId: "category-1", publicEnvelopeSha256: "2".repeat(64),
  admission: { id: "admission-1", digest: "3".repeat(64), expiresAt: "2030-01-01T00:00:00Z", replaySha256: "4".repeat(64) },
  submission: { producerId: "producer-1", requestId: "request-1", digest: "5".repeat(64),
    expiresAt: "2030-01-01T00:00:00Z", replaySha256: "6".repeat(64) }
};
const key = `capture-replay/v1/native/admission/${intent.admission.replaySha256}.json`;
const resource = `arn:aws:s3:::${scope.bucket}/${key}`;
const opaqueVersion = "synthetic-version/+==";
const kmsConditions = { StringEquals: {
  "kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:CallerAccount": scope.accountId,
  "kms:EncryptionContext:aws:s3:arn": resource
} };

type WireRequest = { method: string; path: string; hostname: string; headers: Record<string, string>;
  query: Record<string, unknown>; body?: Uint8Array };
type Run = Parameters<typeof reserveNativeCaptureReplayMarkers>[2];

async function withClient(maxAttempts: number, handle: (request: WireRequest) => Promise<unknown>,
  execute: (run: Run) => Promise<void>, followRegionRedirects = false) {
  const s3 = new S3Client({
    region: "us-east-2", endpoint: "https://s3.us-east-2.amazonaws.com", maxAttempts, retryMode: "standard",
    forcePathStyle: true, followRegionRedirects, useArnRegion: false,
    credentials: { accessKeyId: "fabricated", secretAccessKey: "fabricated" },
    requestHandler: { handle, destroy() {} }
  });
  try {
    const signal = new AbortController().signal;
    await execute((_key, _version, use) => use(s3, signal));
  } finally {
    s3.destroy();
  }
}

function statusResponse(statusCode: number, headers: Record<string, string>, body?: Buffer) {
  return { response: { statusCode, headers, ...(body && { body: Readable.from([body]) }) } };
}

describe("candidate replay session policies", () => {
  it("allows just conditional creation and encryption for the exact enrolled object", () => {
    expect(JSON.parse(nativeCaptureReplayLeasePolicy(scope, key, undefined))).toEqual({
      Version: "2012-10-17", Statement: [
        { Effect: "Allow", Action: "s3:PutObject", Resource: resource, Condition: { StringEquals: {
          "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms",
          "s3:x-amz-server-side-encryption-aws-kms-key-id": scope.serviceKey
        } } },
        { Effect: "Allow", Action: "kms:GenerateDataKey", Resource: scope.serviceKey, Condition: kmsConditions }
      ]
    });
  });

  it("allows readback only for the returned version and enrolled service key", () => {
    expect(JSON.parse(nativeCaptureReplayLeasePolicy(scope, key, opaqueVersion))).toEqual({
      Version: "2012-10-17", Statement: [
        { Effect: "Allow", Action: "s3:GetObjectVersion", Resource: resource,
          Condition: { StringEquals: { "s3:VersionId": opaqueVersion } } },
        { Effect: "Allow", Action: "kms:Decrypt", Resource: scope.serviceKey, Condition: kmsConditions }
      ]
    });
  });

  it.each([
    [scope, key.replace("/native/", "/pr/"), undefined],
    [scope, key.replace(/\.json$/, "/*"), undefined],
    [{ ...scope, bucket: "fabricated-state--x-s3" }, key, undefined],
    [{ ...scope, serviceKey: scope.serviceKey.replace("us-east-2", "us-west-2") }, key, undefined],
    [{ ...scope, accountId: "999999999999" }, key, undefined],
    [scope, key, "null"],
    [scope, key, "${aws:username}"],
    [scope, key, "👁"]
  ])("rejects scope or version outside the candidate lease", (suppliedScope, suppliedKey, versionId) => {
    expect(() => nativeCaptureReplayLeasePolicy(suppliedScope, suppliedKey, versionId)).toThrow(PrivateControlError);
  });
});

describe("replay through AWS SDK middleware with a fabricated transport", () => {
  it("serializes conditional writes and exact-version verified reads in order", async () => {
    const stored = new Map<string, { bytes: Buffer; checksum: string }>();
    const handle = vi.fn(async (request: WireRequest) => {
      expect(request.hostname).toBe("s3.us-east-2.amazonaws.com");
      expect(request.headers["x-amz-expected-bucket-owner"]).toBe(scope.accountId);
      if (request.method === "PUT") {
        expect(request.headers).toMatchObject({
          "if-none-match": "*", "content-type": "application/json", "x-amz-sdk-checksum-algorithm": "SHA256",
          "x-amz-server-side-encryption": "aws:kms", "x-amz-server-side-encryption-aws-kms-key-id": scope.serviceKey,
          "x-amz-server-side-encryption-bucket-key-enabled": "false"
        });
        expect(stored.has(request.path)).toBe(false);
        const checksum = request.headers["x-amz-checksum-sha256"];
        ok(request.body && checksum);
        stored.set(request.path, { bytes: Buffer.from(request.body), checksum });
      } else {
        expect(request.method).toBe("GET");
        expect(request.query.versionId).toBe(opaqueVersion);
        expect(request.headers["x-amz-checksum-mode"]).toBe("ENABLED");
      }
      const marker = stored.get(request.path)!;
      return statusResponse(200, {
        "x-amz-version-id": opaqueVersion, "x-amz-checksum-sha256": marker.checksum,
        "x-amz-checksum-type": "FULL_OBJECT", "x-amz-server-side-encryption": "aws:kms",
        "x-amz-server-side-encryption-aws-kms-key-id": scope.serviceKey, "x-amz-server-side-encryption-bucket-key-enabled": "false",
        ...(request.method === "GET" && { "content-type": "application/json", "content-length": String(marker.bytes.length) })
      }, request.method === "GET" ? marker.bytes : undefined);
    });
    await withClient(1, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {}));
    const admission = `/${scope.bucket}/${key}`;
    const submission = `/${scope.bucket}/capture-replay/v1/native/submission/${intent.submission.replaySha256}.json`;
    expect(handle.mock.calls.map(([request]) => [request.method, request.path])).toEqual([
      ["PUT", admission], ["GET", admission], ["PUT", submission], ["GET", submission]
    ]);
  });

  it.each([
    [409, "ConditionalRequestConflict"],
    [412, "PreconditionFailed"],
    [429, "SlowDown"],
    [503, "SlowDown"]
  ])("stops after one conditional write returns %s (%s)", async (statusCode, code) => {
    const handle = vi.fn(async (_request: WireRequest) => statusResponse(statusCode, { "content-type": "application/xml" },
      Buffer.from(`<Error><Code>${code}</Code><Message>Fabricated conditional write failure</Message></Error>`)));
    await expect(withClient(1, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {})))
      .rejects.toThrow(PrivateControlError);
    expect(handle.mock.calls.map(([request]) => [request.method, request.path])).toEqual([["PUT", `/${scope.bucket}/${key}`]]);
  });

  it("stops after one wire attempt when the write response is lost", async () => {
    const handle = vi.fn(async (_request: WireRequest) => {
      throw Object.assign(new Error("Fabricated transport timeout"), { name: "TimeoutError" });
    });
    await expect(withClient(1, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {})))
      .rejects.toThrow(PrivateControlError);
    expect(handle.mock.calls.map(([request]) => [request.method, request.path])).toEqual([["PUT", `/${scope.bucket}/${key}`]]);
  });

  it("makes one wire attempt when S3 reports a different bucket region", async () => {
    const handle = vi.fn(async () => statusResponse(301,
      { "content-type": "application/xml", "x-amz-bucket-region": "us-west-2" },
      Buffer.from("<Error><Code>PermanentRedirect</Code><Message>Fabricated region redirect</Message></Error>")));
    await expect(withClient(1, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {})))
      .rejects.toThrow(PrivateControlError);
    expect(handle).toHaveBeenCalledTimes(1);
  });

  it("rejects an otherwise single-attempt SDK client with region redirects enabled", async () => {
    const handle = vi.fn();
    await expect(withClient(1, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {}), true))
      .rejects.toThrow(PrivateControlError);
    expect(handle).not.toHaveBeenCalled();
  });

  it("stops before the HTTP transport when the SDK permits retries", async () => {
    const handle = vi.fn();
    await expect(withClient(2, handle, (run) => reserveNativeCaptureReplayMarkers(intent, scope, run, () => {})))
      .rejects.toThrow(PrivateControlError);
    expect(handle).not.toHaveBeenCalled();
  });
});
