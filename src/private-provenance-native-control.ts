import { z } from "zod";
import { controlDigest, controlHash, controlTime, controlWire, parsePrivateControl,
  PrivateControlError, requireControl, verifyPrivateControl } from "./private-provenance-control.js";
import { inspectCurrentDeployment, type CurrentDeployment } from "./private-provenance-deployment.js";
import { NATIVE_REVIEW_MARKER, nativeCaptureAdmissionSchema, nativeExportAuthorizationSchema,
  nativeSigningIntentSchema, publicReadyVersion } from "./private-provenance-native-contract.js";
import { signedPublicProvenanceSchema, verifySignedPublicProvenance, type PublicProvenance } from "./provenance.js";

type NativeRecord = z.output<typeof nativeSigningIntentSchema> | z.output<typeof nativeCaptureAdmissionSchema>
  | z.output<typeof nativeExportAuthorizationSchema>;
type WorkloadPurpose = CurrentDeployment["installed"]["binding"]["workloads"][number]["purpose"];
const MAX_LIFETIME_MS = 300_000;

// The endpoint must first authenticate transport and freshly read the current pointer.
// These synchronous checks validate signed control content. Replay reservations and
// external effects belong to the separate endpoint/worker that owns those resources.
function verifyRecord<T extends NativeRecord>(bytes: Uint8Array, schema: z.ZodType<T>,
  current: CurrentDeployment, purpose: WorkloadPurpose, now: Date) {
  const snapshot = inspectCurrentDeployment(current, now);
  const { binding, keys, localWorkloadId } = snapshot.installed;
  const local = binding.workloads.find((worker) => worker.id === localWorkloadId);
  const stage = binding.nativeStage;
  requireControl(stage && local?.purpose === purpose);
  const controller = binding.workloads.find((worker) => worker.id === stage.controllerId);
  const signer = binding.workloads.find((worker) => worker.id === stage.signerId);
  const controllerKey = keys.find((item) => item.ownerId === controller?.id && item.purpose === "controller-admission");
  const signerKey = keys.find((item) => item.ownerId === signer?.id && item.purpose === "public-manifest");
  requireControl(controller && signer && controllerKey && signerKey);
  const verified = verifyPrivateControl(bytes, schema, "controller-admission", [{
    ownerId: controllerKey.ownerId, purpose: "controller-admission", publicKey: controllerKey.publicJwk,
    notBefore: controllerKey.notBefore, notAfter: controllerKey.notAfter, revoked: controllerKey.revoked
  }], now);
  const message = verified.payload;
  const target = stage.targets.find((candidate) => candidate.repositoryId === message.repositoryId);
  const repo = binding.repositories.find((candidate) => candidate.id === message.repositoryId);
  requireControl(target && repo && message.subject.repository === repo.nameWithOwner && message.branch !== repo.baseRef
    && message.subject.commitSha !== message.baseSha && message.configEpoch === binding.epoch
    && message.controllerId === controller.id && verified.ownerId === controller.id
    && verified.fingerprint === controller.signingKeyFingerprint && stage.controllerDomains.some((domain) => domain === message.domain)
    && message.nativeStageContractId === stage.contract && message.controllerRun.workflowSha === controller.workflowSha
    && message.runId === `gh-${message.controllerRun.id}-${message.controllerRun.attempt}`
    && controlWire(target.targetPolicy).equals(controlWire(message.targetPolicy)));
  const start = Date.parse(message.issuedAt);
  const expires = Date.parse(message.expiresAt);
  requireControl(start >= Math.max(Date.parse(controllerKey.notBefore), Date.parse(snapshot.pointer.issuedAt))
    && start <= now.getTime() && now.getTime() < expires && expires - start <= MAX_LIFETIME_MS
    && expires <= Math.min(Date.parse(controllerKey.notAfter), Date.parse(snapshot.pointer.validUntil)));
  return { verified, local, stage, target, signerKey, binding };
}

export function requireNativePublicLineage(manifest: PublicProvenance, policySha: string, reviewerLogin: string): void {
  const [reviewer] = manifest.reviewers;
  requireControl(manifest.execution.workflow === NATIVE_REVIEW_MARKER
    && manifest.execution.runUrl === undefined && controlTime.safeParse(manifest.execution.createdAt).success
    && manifest.reviewers.length === 1 && reviewer?.login === reviewerLogin && reviewer.state === "approved"
    && manifest.metadata.policy === policySha && manifest.redaction.replacements === 0
    && Object.keys(manifest.metadata).every((key) => key === "policy" || key === "generator")
    && (manifest.metadata.generator === undefined || controlDigest.safeParse(manifest.metadata.generator).success));
}

function verifyIntent(bytes: Uint8Array, current: CurrentDeployment, purpose: "native-public-signer" | "controller", now: Date) {
  const evidence = verifyRecord(bytes, nativeSigningIntentSchema, current, purpose, now);
  const { verified, stage } = evidence;
  const intent = verified.payload;
  const { manifest } = intent;
  requireNativePublicLineage(manifest, intent.targetPolicy.sha256, stage.reviewer.login);
  requireControl(intent.recipientNativeSignerId === stage.signerId
    && Date.parse(manifest.execution.createdAt) >= Date.parse(evidence.binding.issuedAt)
    && Date.parse(manifest.execution.createdAt) <= Date.parse(intent.issuedAt)
    && manifest.subject.repository === intent.subject.repository && manifest.subject.commitSha === intent.subject.commitSha
    && manifest.subject.ref === intent.branch && manifest.runId === intent.runId
    && controlHash(controlWire(manifest)) === intent.manifestSha256);
  return evidence;
}

export function verifyNativeSigningIntent(bytes: Uint8Array, current: CurrentDeployment, now: Date) {
  return verifyIntent(bytes, current, "native-public-signer", now).verified;
}

const responseSchema = z.object({ intentSha256: controlDigest, envelope: signedPublicProvenanceSchema,
  publicEnvelopeSha256: controlDigest, publicReadyVersionId: publicReadyVersion }).strict();

/** Checks the response of the authenticated native-signing endpoint. The queue write
 * readback is the signer worker's responsibility and the exporter independently verifies it. */
export function verifyNativeSigningResponse(responseBytes: Uint8Array, intentBytes: Uint8Array,
  current: CurrentDeployment, now: Date) {
  try {
    const { verified, signerKey } = verifyIntent(intentBytes, current, "controller", now);
    const output = responseSchema.parse(parsePrivateControl(responseBytes));
    const manifest = verifySignedPublicProvenance(output.envelope, {
      expectedSubject: verified.payload.subject, trustedPublicKeys: [signerKey.publicJwk]
    });
    const signature = output.envelope.signature;
    const signedAt = Date.parse(signature.signedAt);
    const signatureBytes = Buffer.from(signature.value, "base64");
    requireControl(output.intentSha256 === verified.sha256
      && controlTime.safeParse(signature.signedAt).success && signatureBytes.length === 64
      && signatureBytes.toString("base64") === signature.value
      && signedAt >= Math.max(Date.parse(verified.payload.issuedAt), Date.parse(signerKey.notBefore))
      && signedAt <= now.getTime() && signedAt < Date.parse(signerKey.notAfter)
      && controlWire(manifest).equals(controlWire(verified.payload.manifest))
      && controlHash(controlWire(output.envelope)) === output.publicEnvelopeSha256);
    return output;
  } catch { throw new PrivateControlError(); }
}

export function verifyNativeCaptureAdmission(bytes: Uint8Array, current: CurrentDeployment, now: Date) {
  const { verified, local, stage, binding, target } = verifyRecord(bytes, nativeCaptureAdmissionSchema, current, "capture", now);
  const admission = verified.payload;
  const producer = binding.principals.find((actor) => actor.kind === "producer" && actor.id === admission.producerId);
  requireControl(admission.recipientCaptureId === local.id && admission.categoryPolicyId === binding.policy.categoryPolicyId
    && (target.captureProducerId === undefined || target.captureProducerId === admission.producerId)
    && producer?.repositoryIds.includes(admission.repositoryId) && admission.nativeReview.principal === stage.reviewer.principal
    && admission.nativeReview.login === stage.reviewer.login);
  return verified;
}

export function verifyNativeExportAuthorization(bytes: Uint8Array, current: CurrentDeployment, now: Date) {
  const { verified, local, target, signerKey } = verifyRecord(bytes, nativeExportAuthorizationSchema, current, "check-publisher", now);
  requireControl(verified.payload.publisher.workloadId === local.id
    && controlWire(verified.payload.publisher).equals(controlWire(target.publisher))
    && verified.payload.publicKeyFingerprint === signerKey.fingerprint);
  return verified;
}
