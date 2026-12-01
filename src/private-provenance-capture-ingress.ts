import { z } from "zod";
import {
  controlBase, controlCounter, controlDigest, controlHash, controlId, controlSubject, controlText, controlTime, controlWire,
  parsePrivateControl, requireControl, verifyPrivateControl, type PrivateControlKey
} from "./private-provenance-control.js";
import type { CurrentDeployment, InstalledDeployment } from "./private-provenance-deployment.js";
import { PRIVATE_PROVENANCE_LIMITS } from "./private-provenance-codec.js";
import { requireNativePublicLineage, verifyNativeCaptureAdmission } from "./private-provenance-native-control.js";
import { verifyPrivateSummaryShape } from "./private-provenance-summaries.js";
import { signedPublicProvenanceSchema, verifySignedPublicProvenance } from "./provenance.js";

export const captureChallengeRequest = z.object({ producerId: controlId, requestId: controlId }).strict();
type Challenge = z.infer<typeof captureChallengeRequest> & { challengeId: string; nonce: string; origin: string };
const producerProof = z.object({
  domain: z.literal("bootstrap-request-proof"), version: z.literal(1), challengeId: controlId,
  nonce: z.string().regex(/^[A-Za-z0-9+/]{43}=$/), requestSha256: controlDigest, origin: controlText(512)
}).strict();
const submissionSchema = z.object({
  ...controlBase("bootstrap-private-submission"), admissionId: controlId, configEpoch: controlCounter,
  subject: controlSubject, runId: controlId, evidenceSha256: controlDigest, requestId: controlId,
  issuedAt: controlTime, expiresAt: controlTime
}).strict();
export interface NativeCaptureSubmission {
  readonly proof: Uint8Array;
  readonly submission: Uint8Array;
  readonly evidence: Uint8Array;
}
export interface NativeCaptureSource {
  readonly admission: Uint8Array;
  readonly signedPublicEnvelope: Uint8Array;
}

/** Check both producer key purposes before triggering a current-config read. */
export function verifyCaptureProducer(installed: InstalledDeployment, challenge: Challenge, body: NativeCaptureSubmission, now: Date) {
  const actor = installed.binding.principals.find((entry) => entry.kind === "producer" && entry.id === challenge.producerId);
  requireControl(actor);
  const producerKeys = installed.keys.filter((key) => key.ownerId === actor.id);
  const keys = producerKeys.flatMap((key): PrivateControlKey[] => key.purpose === "producer-submission" || key.purpose === "producer-transport"
    ? [{ ownerId: key.ownerId, purpose: key.purpose, publicKey: key.publicJwk, notBefore: key.notBefore, notAfter: key.notAfter, revoked: key.revoked }]
    : []);
  const transport = verifyPrivateControl(body.proof, producerProof, "producer-transport", keys, now);
  const signed = verifyPrivateControl(body.submission, submissionSchema, "producer-submission", keys, now);
  const proof = transport.payload;
  const submission = signed.payload;
  const issued = Date.parse(submission.issuedAt);
  const expires = Date.parse(submission.expiresAt);
  const semanticKey = producerKeys.find((key) => key.fingerprint === signed.fingerprint);
  const proofKey = producerKeys.find((key) => key.fingerprint === transport.fingerprint);
  requireControl(semanticKey && proofKey && issued >= Date.parse(semanticKey.notBefore) && issued <= now.getTime() && now.getTime() < expires
    && transport.ownerId === actor.id && transport.fingerprint === actor.transportKeyFingerprint
    && signed.ownerId === actor.id && signed.fingerprint === actor.signingKeyFingerprint
    && proof.challengeId === challenge.challengeId && proof.nonce === challenge.nonce && proof.origin === challenge.origin
    && proof.requestSha256 === signed.sha256 && submission.requestId === challenge.requestId
    && submission.configEpoch === installed.binding.epoch && submission.evidenceSha256 === controlHash(body.evidence));
  return { actor, submission, submissionSha256: signed.sha256,
    expires: Math.min(expires, Date.parse(proofKey.notAfter), Date.parse(semanticKey.notAfter)) };
}

export const MAX_NATIVE_CAPTURE_DELIVERY = 4 * (Math.ceil(16_384 / 3) + Math.ceil(PRIVATE_PROVENANCE_LIMITS.publicEnvelope / 3)) + 64;
const captureDeliverySource = z.object({ admission: z.string(), signedPublicEnvelope: z.string() }).strict();
export const nativeCaptureDeliveryAck = z.object({
  admissionSha256: controlDigest, publicEnvelopeSha256: controlDigest, bodySha256: controlDigest
}).strict();

export function parseNativeCaptureDelivery(bytes: Uint8Array) {
  const source = captureDeliverySource.parse(parsePrivateControl(bytes, MAX_NATIVE_CAPTURE_DELIVERY));
  const exactBytes = (encoded: string, limit: number) => {
    requireControl(encoded.length <= 4 * Math.ceil(limit / 3));
    const decoded = Buffer.from(encoded, "base64");
    requireControl(decoded.length > 0 && decoded.length <= limit && decoded.toString("base64") === encoded);
    return decoded;
  };
  return { admission: exactBytes(source.admission, 16_384),
    signedPublicEnvelope: exactBytes(source.signedPublicEnvelope, PRIVATE_PROVENANCE_LIMITS.publicEnvelope) };
}

/** Verify the controller's admission and the exact signed native envelope before producer data can enter. */
export function verifyNativeCaptureSource(current: CurrentDeployment, source: NativeCaptureSource, now: Date) {
  const signed = verifyNativeCaptureAdmission(source.admission, current, now);
  const admission = signed.payload;
  requireControl(controlHash(source.signedPublicEnvelope) === admission.publicEnvelopeSha256);
  const binding = current.installed.binding;
  const stage = binding.nativeStage;
  const signer = current.installed.keys.find((key) => key.ownerId === stage?.signerId && key.purpose === "public-manifest");
  requireControl(stage && signer && !signer.revoked);
  const envelope = signedPublicProvenanceSchema.parse(parsePrivateControl(source.signedPublicEnvelope, PRIVATE_PROVENANCE_LIMITS.publicEnvelope, 8));
  const manifest = verifySignedPublicProvenance(envelope, { trustedPublicKeys: [signer.publicJwk], expectedSubject: admission.subject });
  requireNativePublicLineage(manifest, admission.targetPolicy.sha256, stage.reviewer.login);
  const signature = envelope.signature;
  const signatureBytes = Buffer.from(signature.value, "base64");
  const created = Date.parse(manifest.execution.createdAt);
  const signedAt = Date.parse(controlTime.parse(signature.signedAt));
  requireControl(manifest.subject.ref === admission.branch && manifest.runId === admission.runId
    && created >= Date.parse(binding.issuedAt) && signedAt >= Math.max(created, Date.parse(signer.notBefore))
    && signatureBytes.byteLength === 64 && signatureBytes.toString("base64") === signature.value
    && signedAt <= Date.parse(admission.issuedAt) && now.getTime() < Date.parse(signer.notAfter));
  return { admission, admissionSha256: signed.sha256,
    expires: Math.min(Date.parse(admission.expiresAt), Date.parse(current.pointer.validUntil), Date.parse(signer.notAfter)) };
}

export function verifyNativeCaptureScope(current: CurrentDeployment, source: NativeCaptureSource, challenge: Challenge,
  body: NativeCaptureSubmission, now: Date) {
  const { admission, admissionSha256, expires: sourceExpires } = verifyNativeCaptureSource(current, source, now);
  const { actor, submission, submissionSha256, expires } = verifyCaptureProducer(current.installed, challenge, body, now);
  requireControl(actor.id === admission.producerId && actor.repositoryIds.includes(admission.repositoryId)
    && submission.admissionId === admission.admissionId && submission.runId === admission.runId
    && controlWire(submission.subject).equals(controlWire(admission.subject))
    && Date.parse(submission.issuedAt) >= Date.parse(admission.issuedAt) && Date.parse(submission.expiresAt) <= Date.parse(admission.expiresAt));
  const categories = verifyPrivateSummaryShape(body.evidence, { admittedRevision: admission.subject.commitSha, producer: actor });
  requireControl(categories.every((category) => actor.categoryIds.includes(category)));
  const { domain, admissionId, operationId, operationContextSha256, configEpoch, categoryPolicyId, publicEnvelopeSha256 } = admission;
  const { producerId } = admission;
  const { requestId } = submission;
  const replay = Object.freeze({ domain, operationId, operationContextSha256, configEpoch, categoryPolicyId, publicEnvelopeSha256,
    admission: Object.freeze({ id: admissionId, digest: admissionSha256, expiresAt: admission.expiresAt,
      replaySha256: controlHash(controlWire({ domain, admissionId })) }),
    submission: Object.freeze({ producerId, requestId, digest: submissionSha256, expiresAt: submission.expiresAt,
      replaySha256: controlHash(controlWire({ domain, producerId, requestId })) }) });
  return { expires: Math.min(expires, sourceExpires), replay };
}

export type NativeCaptureReplayIntent = ReturnType<typeof verifyNativeCaptureScope>["replay"];
