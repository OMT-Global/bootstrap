import { expect, vi } from "vitest";
import { verifyNativeCaptureSource, type NativeCaptureSource } from "../../src/private-provenance-capture-ingress.js";
import { RETENTION_MS } from "../../src/private-provenance-codec.js";
import { controlHash } from "../../src/private-provenance-control.js";
import { disposePrivateRoleIdentity, inspectPrivateRoleCiphertext } from "../../src/private-provenance-identity.js";
import { verifyNativeCaptureCiphertext, type NativeCaptureReceiptUpload } from "../../src/private-provenance-native-receipt.js";
import * as storageApi from "../../src/private-provenance-storage.js";
import { payloadHarness, type Hook } from "./private-provenance-aws-fixture.js";

type CaptureHarness = Awaited<ReturnType<typeof payloadHarness>>;
type StoredObject = { bucket: string; key: string; versionId: string; retainUntil: Date; writtenAt: Date; bytes: Buffer };

/** Observe the hosted capture's actual PUT. The fixture never selects a locator or writes a payload. */
export function retainedCaptureFixture(outcome: "confirmed" | "uncertain") {
  let writes = 0;
  let verifierReads = 0;
  let verificationStarted = false;
  let object: StoredObject | undefined;
  const captureHook: Hook = (phase, response, command) => {
    if (phase !== "put" || !command.input.Key.startsWith("payloads/captures/")) return;
    writes++;
    expect(writes).toBe(1);
    const { Bucket: bucket, Key: key, Body: bytes, ObjectLockRetainUntilDate: retainUntil } = command.input;
    expect(key).toMatch(/^payloads\/captures\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json$/);
    expect(bytes).toBeInstanceOf(Uint8Array);
    expect(command.input).toMatchObject({ IfNoneMatch: "*", ObjectLockMode: "GOVERNANCE", ServerSideEncryption: "aws:kms" });
    object = { bucket, key, versionId: response.VersionId, bytes: Buffer.from(bytes),
      writtenAt: new Date(), retainUntil: new Date(retainUntil.getTime()) };
    if (outcome === "uncertain") throw new Error("Fabricated lost acknowledgement after storing the complete object");
  };

  function copyStoredCiphertext(): Buffer {
    if (!object) throw new Error("No payload PUT observed");
    return Buffer.from(object.bytes);
  }

  async function verify(capture: CaptureHarness, source: NativeCaptureSource, upload: NativeCaptureReceiptUpload) {
    if (outcome !== "confirmed" || !object || verificationStarted) throw new Error("No fresh confirmed upload to verify");
    verificationStarted = true;
    const stored = object;
    const current = capture.f.current(capture.f.pointer(), capture.installed);
    const { admission } = verifyNativeCaptureSource(current, source, new Date());
    const { aws: { region, buckets, keys, roles }, policy } = current.installed.binding;
    expect(stored.bucket).toBe(buckets.payload);
    expect(upload.storage).toEqual({ region, bucket: stored.bucket, key: stored.key, versionId: stored.versionId });
    expect(upload.ciphertextEnvelopeSha256).toBe(controlHash(stored.bytes));
    expect(upload.contentLength).toBe(stored.bytes.byteLength);
    expect(stored.retainUntil.getTime()).toBe(Date.parse(upload.capturedAt) + RETENTION_MS);
    const puts = capture.payloadCalls().filter(({ kind }) => kind === "PutObjectCommand");
    expect(puts).toHaveLength(1);
    expect(puts[0]!.input.SSEKMSKeyId).toBe(keys.serviceArn);
    const captureRole = roles.find((role) => role.purpose === "capture")!;
    expect(capture.stsCalls.at(-1)!.input.RoleArn).toBe(captureRole.arn);

    const reader = await payloadHarness("ciphertext-verifier", (phase, response, command) => {
      if (phase !== "get" && phase !== "retention") return;
      verifierReads++;
      expect(command.input).toMatchObject({ Bucket: stored.bucket, Key: stored.key, VersionId: stored.versionId });
      if (phase === "get") return { ...response, VersionId: stored.versionId, LastModified: stored.writtenAt };
      return { ...response, Retention: { Mode: "GOVERNANCE", RetainUntilDate: stored.retainUntil } };
    }, undefined, capture.f);
    expect(reader.installed.bindingSha256).toBe(capture.installed.bindingSha256);
    expect(reader.installed.localWorkloadId).not.toBe(capture.installed.localWorkloadId);
    const verifierIdentity = await reader.start();
    try {
      reader.setBytes(stored.bytes);
      // Record the real adapter's readback before its public method discards the ciphertext.
      const original = storageApi.createPrivateCiphertextVerifier;
      type Tuple = Awaited<ReturnType<ReturnType<typeof original>["read"]>>;
      const tuples: Tuple[] = [];
      const spy = vi.spyOn(storageApi, "createPrivateCiphertextVerifier").mockImplementation((config, transport) => {
        const actual = original(config, transport);
        return { ...actual, read: async (locator) => {
          const tuple = await actual.read(locator);
          tuples.push(tuple);
          return tuple;
        } };
      });
      try {
        const inspection = await inspectPrivateRoleCiphertext(verifierIdentity, upload.storage, upload.capturedAt);
        expect(tuples).toHaveLength(1);
        const tuple = tuples[0]!;
        expect(tuple.inspection).toBe(inspection);
        expect(tuple.bytes).toEqual(stored.bytes);
        const checked = verifyNativeCaptureCiphertext(admission, upload, tuple, { clientKeyArn: keys.clientArn,
          serviceKeyArn: keys.serviceArn, retentionPolicyId: policy.retentionPolicyId }, new Date());
        expect(reader.payloadCalls().map(({ kind }) => kind)).toEqual(["GetObjectCommand", "GetObjectRetentionCommand"]);
        expect(reader.stsCalls.at(-1)!.input.RoleArn).toBe(roles.find((role) => role.purpose === "ciphertext-verifier")!.arn);
        return checked;
      } finally { spy.mockRestore(); }
    } finally { disposePrivateRoleIdentity(verifierIdentity); }
  }
  return { captureHook, verify, copyStoredCiphertext, get writes() { return writes; }, get verifierReads() { return verifierReads; } };
}
