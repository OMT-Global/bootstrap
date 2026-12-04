import { z } from "zod";
import {
  bounded, BUNDLE_DOMAIN, CANON, digestSchema, parsePrivateEnvelope, PRIVATE_PROVENANCE_LIMITS,
  retentionSchema, RETENTION_MS, storageSchema, timestamp, verifyPrivateReceipt, type PrivateProvenanceBinding
} from "./private-provenance-codec.js";
import { controlHash, controlWire, PrivateControlError, requireControl } from "./private-provenance-control.js";
import { inspectCurrentDeployment, type CurrentDeployment } from "./private-provenance-deployment.js";
import type { nativeCaptureAdmissionSchema } from "./private-provenance-native-contract.js";
import type { PrivateCiphertextInspection, PrivateCiphertextStorage } from "./private-provenance-storage.js";

const controlCharacter = /[\u0000-\u001f\u007f]/;
export const nativeCaptureReceiptUploadSchema = z.object({
  storage: storageSchema.refine(({ key, versionId }) => !controlCharacter.test(key) && !controlCharacter.test(versionId)
    && versionId !== "null" && !versionId.includes("${")),
  capturedAt: timestamp,
  ciphertextEnvelopeSha256: digestSchema,
  contentLength: z.number().int().min(1).max(PRIVATE_PROVENANCE_LIMITS.envelope)
}).strict();
export type NativeCaptureReceiptUpload = Readonly<z.output<typeof nativeCaptureReceiptUploadSchema>>;
type NativeAdmission = z.output<typeof nativeCaptureAdmissionSchema>;

export function nativeCaptureEnvelopeBinding({ subject, runId, publicEnvelopeSha256 }: NativeAdmission): PrivateProvenanceBinding {
  return { domain: BUNDLE_DOMAIN, envelopeVersion: 1, canonicalization: CANON, algorithm: "aes-256-gcm",
    subject, runId, publicEnvelopeSha256 };
}

/**
 * Verify signed receipt content against locally checked enrollment and the supplied comparison facts.
 * The caller still needs fresh deployment evidence, authenticated admission and upload evidence.
 * The returned expiry is an upper bound for these receipt facts.
 */
export function verifyNativeCaptureReceiptContent(current: CurrentDeployment, admission: NativeAdmission,
  expectedUpload: NativeCaptureReceiptUpload, bytes: Uint8Array, observedAt: Date) {
  let owned: Buffer | undefined;
  try {
    const { installed, pointer } = inspectCurrentDeployment(current, observedAt);
    const { binding, keys, localWorkloadId } = installed;
    const verifier = binding.workloads.find((worker) => worker.purpose === "ciphertext-verifier" && worker.id === localWorkloadId);
    const key = keys.find((entry) => entry.purpose === "capture-receipt" && entry.ownerId === verifier?.id
      && entry.fingerprint === verifier?.signingKeyFingerprint);
    requireControl(verifier && key && !key.revoked && admission.configEpoch === binding.epoch);
    const upload = nativeCaptureReceiptUploadSchema.parse(expectedUpload);
    owned = bounded(bytes, PRIVATE_PROVENANCE_LIMITS.receipt);
    const { payload: receipt } = verifyPrivateReceipt(owned, [key.publicJwk], nativeCaptureEnvelopeBinding(admission));
    const captured = Date.parse(receipt.capturedAt);
    const signed = Date.parse(receipt.signedAt);
    const admissionIssued = Date.parse(timestamp.parse(admission.issuedAt));
    const admissionExpires = Date.parse(timestamp.parse(admission.expiresAt));
    const retainedUntil = captured + RETENTION_MS;
    const expires = Math.min(Date.parse(key.notAfter), admissionExpires,
      Date.parse(pointer.validUntil), retainedUntil);
    requireControl(receipt.capturedAt === upload.capturedAt && receipt.ciphertextEnvelopeSha256 === upload.ciphertextEnvelopeSha256
      && receipt.storage.bucket === binding.aws.buckets.payload && receipt.storage.region === binding.aws.region
      && controlWire(receipt.storage).equals(controlWire(upload.storage))
      && receipt.retention.policyId === binding.policy.retentionPolicyId && receipt.retention.mode === binding.policy.mode
      && Date.parse(receipt.retention.retainUntil) === retainedUntil
      && admissionIssued <= captured && captured <= signed && signed <= observedAt.getTime()
      && Date.parse(key.notBefore) <= signed && observedAt.getTime() < expires);
    return Object.freeze({ receiptSha256: controlHash(owned), expires });
  } catch { throw new PrivateControlError(); }
  finally { owned?.fill(0); }
}

/** Validate an observed object against the signed admission and the supplied upload facts. */
export function verifyNativeCaptureCiphertext(admission: NativeAdmission,
  upload: NativeCaptureReceiptUpload,
  verified: { bytes: Uint8Array; inspection: PrivateCiphertextInspection; storage: Readonly<PrivateCiphertextStorage> },
  binding: { clientKeyArn: string; serviceKeyArn: string; retentionPolicyId: string }, observedAt: Date) {
  try {
    const { storage, capturedAt, ciphertextEnvelopeSha256, contentLength } = nativeCaptureReceiptUploadSchema.parse(upload);
    const captured = Date.parse(capturedAt);
    const observed = observedAt.getTime();
    requireControl(Date.parse(timestamp.parse(admission.issuedAt)) <= captured && captured <= observed
      && observed < Date.parse(timestamp.parse(admission.expiresAt)));
    const retainUntil = new Date(captured + RETENTION_MS).toISOString();
    const { bytes, inspection, storage: observedStorage } = verified;
    requireControl(observedStorage.region === storage.region && observedStorage.bucket === storage.bucket
      && observedStorage.key === storage.key && observedStorage.versionId === storage.versionId
      && contentLength === bytes.byteLength
      && inspection.sha256 === ciphertextEnvelopeSha256 && inspection.mode === "GOVERNANCE"
      && inspection.retainUntil === retainUntil && inspection.sseKeyArn === binding.serviceKeyArn
      && binding.clientKeyArn !== binding.serviceKeyArn);
    parsePrivateEnvelope(bytes, {
      base: nativeCaptureEnvelopeBinding(admission),
      kmsKeyArn: binding.clientKeyArn, ciphertextEnvelopeSha256
    });
    const retention = retentionSchema.parse({ policyId: binding.retentionPolicyId, mode: inspection.mode, retainUntil });
    return Object.freeze({ storage: Object.freeze(storage), capturedAt, ciphertextEnvelopeSha256, contentLength,
      retention: Object.freeze(retention), observedAt: observedAt.toISOString() });
  } catch { throw new PrivateControlError(); }
}
