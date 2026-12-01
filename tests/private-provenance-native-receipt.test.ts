import { describe, expect, it } from "vitest";
import {
  BUNDLE_DOMAIN, CANON, encryptPrivateEnvelope, hash, PRIVATE_PROVENANCE_LIMITS,
  privateReceiptSigningKey, RECEIPT_DOMAIN, RETENTION_MS, signPrivateReceipt,
  type PrivateProvenanceBinding, type PrivateProvenanceReceipt
} from "../src/private-provenance-codec.js";
import { controlWire, PrivateControlError } from "../src/private-provenance-control.js";
import { NATIVE_ADMISSION, NATIVE_STAGE, nativeCaptureAdmissionSchema } from "../src/private-provenance-native-contract.js";
import {
  nativeCaptureReceiptUploadSchema, verifyNativeCaptureCiphertext, verifyNativeCaptureReceiptContent
} from "../src/private-provenance-native-receipt.js";
import { now as deploymentTime, privateRoleFixture } from "./helpers/private-provenance-aws-fixture.js";

const capturedAt = "2026-11-10T12:00:10.000Z";
const observedAt = new Date("2026-11-10T12:00:12.000Z");
const retainUntil = "2027-02-08T12:00:10.000Z";
const clientKeyArn = "arn:aws:kms:us-east-2:123456789012:key/11111111-1111-4111-8111-111111111111";
const serviceKeyArn = "arn:aws:kms:us-east-2:123456789012:key/22222222-2222-4222-8222-222222222222";
const storage = {
  region: "us-east-2", bucket: "fabricated-payloads", versionId: "fabricated-version",
  key: "payloads/captures/33333333-3333-4333-8333-333333333333.json"
} as const;
const admission = nativeCaptureAdmissionSchema.parse({
  domain: NATIVE_ADMISSION, canonicalization: CANON, version: 1, configEpoch: 4,
  nativeStageContractId: NATIVE_STAGE, controllerId: "fixture-controller",
  operationId: "1".repeat(64), operationContextSha256: "2".repeat(64), repositoryId: "123",
  subject: { repository: "fixture/control", commitSha: "a".repeat(40) },
  baseSha: "b".repeat(40), branch: "refs/heads/codex/fixture", controllerCommit: "c".repeat(40),
  controllerProjectionDigest: "3".repeat(64), nativeCompletionSha256: "4".repeat(64),
  targetPolicy: { ref: "refs/tags/v1.0.0", commit: "d".repeat(40), sha256: "5".repeat(64), canonicalization: "legacy" },
  controllerRun: { id: "100", attempt: 2, workflowSha: "e".repeat(40) }, runId: "gh-100-2",
  issuedAt: "2026-11-10T12:00:00.000Z", expiresAt: "2026-11-10T12:00:20.000Z",
  admissionId: "fixture-admission", recipientCaptureId: "fixture-capture", producerId: "fixture-producer",
  categoryPolicyId: "summary-v1", generator: { commit: "f".repeat(40), sourceSha256: "6".repeat(64) },
  governingIssue: { repositoryId: "123", number: 161 },
  nativeReview: {
    principal: "fixture-reviewer", login: "fixture-reviewer", helperSha256: "7".repeat(64),
    model: "gpt-6.1-sol", profile: "fleet-native-sol-high-v1", reportSha256: "8".repeat(64), statusSha256: "9".repeat(64),
    execution: "distinct", githubApproval: "not-issued"
  },
  publicEnvelopeSha256: "0".repeat(64)
});
const base: PrivateProvenanceBinding = {
  domain: BUNDLE_DOMAIN, envelopeVersion: 1, canonicalization: CANON, algorithm: "aes-256-gcm",
  subject: admission.subject, runId: admission.runId, publicEnvelopeSha256: admission.publicEnvelopeSha256
};
const binding = { clientKeyArn, serviceKeyArn, retentionPolicyId: "fixture-90d" };

function ciphertext(fields: Partial<PrivateProvenanceBinding> = {}, keyArn = clientKeyArn) {
  return encryptPrivateEnvelope({ ...base, ...fields }, keyArn, Buffer.alloc(32, 1), Buffer.from("wrapped fixture"),
    Buffer.from("fabricated encrypted content"));
}
function fixture(bytes = ciphertext()) {
  const sha256 = hash(bytes);
  return {
    upload: { storage, capturedAt, ciphertextEnvelopeSha256: sha256, contentLength: bytes.length },
    verified: { bytes, storage, inspection: { sha256, mode: "GOVERNANCE" as const, retainUntil, sseKeyArn: serviceKeyArn } }
  };
}

describe("native capture ciphertext facts", () => {
  it("reports only the observed ciphertext metadata", () => {
    const { upload, verified } = fixture();
    expect(verifyNativeCaptureCiphertext(admission, upload, verified, binding, observedAt)).toEqual({
      ciphertextEnvelopeSha256: hash(verified.bytes), contentLength: verified.bytes.length,
      storage, capturedAt, observedAt: observedAt.toISOString(),
      retention: { policyId: "fixture-90d", mode: "GOVERNANCE", retainUntil }
    });
  });

  it("rejects substituted bytes or a mismatched reported length or checksum", () => {
    const { upload, verified } = fixture();
    const substituted = ciphertext();
    expect(substituted.length).toBe(upload.contentLength);
    expect(() => verifyNativeCaptureCiphertext(admission, upload, { ...verified, bytes: substituted }, binding, observedAt))
      .toThrow(PrivateControlError);
    expect(() => verifyNativeCaptureCiphertext(admission, { ...upload, contentLength: upload.contentLength - 1 },
      verified, binding, observedAt)).toThrow(PrivateControlError);
    expect(() => verifyNativeCaptureCiphertext(admission, upload,
      { ...verified, inspection: { ...verified.inspection, sha256: "b".repeat(64) } }, binding, observedAt)).toThrow(PrivateControlError);
  });

  it.each([
    { bucket: "other-fabricated-payloads" },
    { key: "payloads/captures/44444444-4444-4444-8444-444444444444.json" },
    { versionId: "other-fabricated-version" }
  ])("rejects different observed storage %j even when the object bytes match", (change) => {
    const { upload, verified } = fixture();
    expect(() => verifyNativeCaptureCiphertext(admission, upload,
      { ...verified, storage: { ...storage, ...change } }, binding, observedAt)).toThrow(PrivateControlError);
  });

  it("requires the admitted subject, run, public envelope, and client key even for a matching object checksum", () => {
    for (const bytes of [ciphertext({ subject: { ...base.subject, commitSha: "b".repeat(40) } }),
      ciphertext({ runId: "gh-100-3" }), ciphertext({ publicEnvelopeSha256: "b".repeat(64) }),
      ciphertext({}, "arn:aws:kms:us-east-2:123456789012:key/44444444-4444-4444-8444-444444444444")]) {
      const { upload, verified } = fixture(bytes);
      expect(() => verifyNativeCaptureCiphertext(admission, upload, verified, binding, observedAt)).toThrow(PrivateControlError);
    }
  });

  it("rejects noncanonical framing even when the independently reported digest matches", () => {
    const { upload, verified } = fixture(Buffer.concat([Buffer.from("\n"), ciphertext()]));
    expect(() => verifyNativeCaptureCiphertext(admission, upload, verified, binding, observedAt)).toThrow(PrivateControlError);
  });

  it("requires the bound storage key and the exact Governance retention term", () => {
    const { upload, verified } = fixture();
    for (const inspection of [{ ...verified.inspection, sseKeyArn: clientKeyArn },
      { ...verified.inspection, retainUntil: "2027-02-08T12:00:09.999Z" },
      { ...verified.inspection, retainUntil: "2027-02-08T12:00:10.001Z" }]) {
      expect(() => verifyNativeCaptureCiphertext(admission, upload, { ...verified, inspection }, binding, observedAt))
        .toThrow(PrivateControlError);
    }
  });

  it("requires capture and observation to occur in order within the admission lifetime", () => {
    const { upload, verified } = fixture();
    for (const date of [new Date("2026-11-10T12:00:09.999Z"), new Date(admission.expiresAt), new Date(NaN)]) {
      expect(() => verifyNativeCaptureCiphertext(admission, upload, verified, binding, date)).toThrow(PrivateControlError);
    }
    expect(() => verifyNativeCaptureCiphertext({ ...admission, issuedAt: observedAt.toISOString() },
      upload, verified, binding, observedAt)).toThrow(PrivateControlError);
  });

  it("bounds and snapshots the closed upload record before an exact-version read", () => {
    const { upload } = fixture();
    const input = { ...upload, storage: { ...upload.storage, versionId: String(upload.storage.versionId) } };
    const parsed = nativeCaptureReceiptUploadSchema.parse(input);
    input.storage.versionId = "later-version";
    expect(parsed).toEqual(upload);
    for (const invalid of [{ ...upload, captureId: "extra" },
      { ...upload, storage: { ...storage, latest: true } },
      { ...upload, storage: { ...storage, versionId: "null" } },
      { ...upload, storage: { ...storage, versionId: "${aws:username}" } },
      { ...upload, storage: { ...storage, versionId: "bad\nversion" } },
      { ...upload, ciphertextEnvelopeSha256: "bad-digest" },
      { ...upload, contentLength: 0 },
      { ...upload, contentLength: PRIVATE_PROVENANCE_LIMITS.envelope + 1 },
      { ...upload, capturedAt: "2026-02-31T12:00:10.000Z" }]) {
      expect(nativeCaptureReceiptUploadSchema.safeParse(invalid).success).toBe(false);
    }
  });
});

const receiptTime = (seconds: number) => new Date(deploymentTime.getTime() + seconds * 1_000).toISOString();

function receiptFixture() {
  const deployment = privateRoleFixture("ciphertext-verifier");
  const verifierFingerprint = deployment.binding.workloads.find((worker: { purpose: string }) =>
    worker.purpose === "ciphertext-verifier").signingKeyFingerprint as string;
  const verifierKey = deployment.binding.keys.find((key: { fingerprint: string }) => key.fingerprint === verifierFingerprint);
  const expected = { ...admission, issuedAt: receiptTime(-3), expiresAt: receiptTime(120) };
  const uploaded = { ...fixture().upload, capturedAt: receiptTime(-2), storage: { ...storage, bucket: "fabricated-payload" } };
  const payload: PrivateProvenanceReceipt["payload"] = {
    domain: RECEIPT_DOMAIN, canonicalization: CANON, receiptVersion: 1, algorithm: "ed25519",
    subject: expected.subject, runId: expected.runId, publicEnvelopeSha256: expected.publicEnvelopeSha256,
    ciphertextEnvelopeSha256: uploaded.ciphertextEnvelopeSha256, storage: uploaded.storage,
    capturedAt: uploaded.capturedAt, signedAt: receiptTime(-1),
    retention: { policyId: "governance90-v1", mode: "GOVERNANCE",
      retainUntil: new Date(Date.parse(uploaded.capturedAt) + RETENTION_MS).toISOString() }
  };
  const current = () => deployment.current({ ...deployment.pointer(), validUntil: receiptTime(60) });
  const receipt = (edits: Partial<typeof payload> = {}, fingerprint = verifierFingerprint) =>
    signPrivateReceipt({ ...payload, ...edits }, privateReceiptSigningKey(deployment.privateKey(fingerprint)));
  return { deployment, verifierKey, expected, uploaded, payload, current, receipt };
}

describe("native signed receipt content", () => {
  it("verifies the exact bytes and returns only immutable comparison facts within the local window", () => {
    const f = receiptFixture();
    const receipt = f.receipt();
    const original = Buffer.from(receipt);
    const facts = verifyNativeCaptureReceiptContent(f.current(), f.expected, f.uploaded, receipt, deploymentTime);
    expect(facts).toEqual({ receiptSha256: hash(original), expires: Date.parse(receiptTime(60)) });
    expect(Object.isFrozen(facts)).toBe(true);
    expect(receipt).toEqual(original);
  });

  it("rejects reframed bytes, an invalid Ed25519 signature and oversized input", () => {
    const f = receiptFixture();
    const current = f.current();
    const receipt = f.receipt();
    const parsed = JSON.parse(receipt.toString("utf8")) as PrivateProvenanceReceipt;
    const badSignature = controlWire({ ...parsed, signature: { ...parsed.signature, value: Buffer.alloc(64, 1).toString("base64") } });
    for (const bytes of [Buffer.concat([receipt, Buffer.from("\n")]), badSignature,
      Buffer.alloc(PRIVATE_PROVENANCE_LIMITS.receipt + 1)]) {
      expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, bytes, deploymentTime)).toThrow(PrivateControlError);
    }
  });

  it("requires the original verifier enrollment and its owned receipt key", () => {
    const f = receiptFixture();
    const otherReceiptKey = f.deployment.key("capture-receipt");
    const controller = f.deployment.installFor("controller");
    const wrongRole = f.deployment.current(f.deployment.pointer(), controller);
    expect(() => verifyNativeCaptureReceiptContent(wrongRole, f.expected, f.uploaded, f.receipt(), deploymentTime))
      .toThrow(PrivateControlError);
    const current = f.current();
    for (const fingerprint of [otherReceiptKey, controller.binding.workloads.find((worker) =>
      worker.purpose === "controller")!.signingKeyFingerprint!]) {
      expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, f.receipt({}, fingerprint), deploymentTime))
        .toThrow(PrivateControlError);
    }
    f.verifierKey.revoked = true;
    expect(() => f.current()).toThrow(PrivateControlError);
  });

  it("requires an original locally valid pointer and canonical admission times", () => {
    const f = receiptFixture();
    const current = f.current();
    const receipt = f.receipt();
    expect(() => verifyNativeCaptureReceiptContent({ ...current }, f.expected, f.uploaded, receipt, deploymentTime))
      .toThrow(PrivateControlError);
    for (const time of [receiptTime(-1), current.pointer.validUntil]) {
      expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, receipt, new Date(time)))
        .toThrow(PrivateControlError);
    }
    for (const expected of [{ ...f.expected, configEpoch: f.expected.configEpoch + 1 },
      { ...f.expected, expiresAt: f.expected.expiresAt.replace(".000", "") },
      { ...f.expected, expiresAt: receiptTime(0) }]) {
      expect(() => verifyNativeCaptureReceiptContent(current, expected, f.uploaded, receipt, deploymentTime)).toThrow(PrivateControlError);
    }
  });

  it("requires an in-window signature and caps the facts at receipt key expiry", () => {
    const f = receiptFixture();
    f.verifierKey.notBefore = receiptTime(-0.5);
    f.verifierKey.notAfter = receiptTime(1);
    const current = f.current();
    for (const receipt of [f.receipt(), f.receipt({ signedAt: receiptTime(0.5) })]) {
      expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, receipt, deploymentTime)).toThrow(PrivateControlError);
    }
    const receipt = f.receipt({ signedAt: receiptTime(0) });
    expect(verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, receipt, deploymentTime).expires)
      .toBe(Date.parse(receiptTime(1)));
    expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, receipt, new Date(receiptTime(1))))
      .toThrow(PrivateControlError);
  });

  it("requires the receipt's exact subject, run, envelope, ciphertext, storage and retention policy", () => {
    const f = receiptFixture();
    const current = f.current();
    for (const edits of [{ subject: { ...f.payload.subject, commitSha: "1".repeat(40) } }, { runId: "gh-100-3" },
      { publicEnvelopeSha256: "1".repeat(64) }, { ciphertextEnvelopeSha256: "1".repeat(64) },
      { storage: { ...f.uploaded.storage, key: "payloads/captures/different.json" } },
      { storage: { ...f.uploaded.storage, versionId: "different" } }, { capturedAt: receiptTime(-3) },
      { retention: { ...f.payload.retention, policyId: "other-90d" } },
      { retention: { ...f.payload.retention, retainUntil: new Date(Date.parse(f.payload.retention.retainUntil) + 1).toISOString() } }]) {
      expect(() => verifyNativeCaptureReceiptContent(current, f.expected, f.uploaded, f.receipt(edits), deploymentTime))
        .toThrow(PrivateControlError);
    }
    const foreign = { ...f.uploaded.storage, bucket: "fabricated-other-bucket" };
    expect(() => verifyNativeCaptureReceiptContent(current, f.expected, { ...f.uploaded, storage: foreign },
      f.receipt({ storage: foreign }), deploymentTime)).toThrow(PrivateControlError);
  });
});
