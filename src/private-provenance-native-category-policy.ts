import { z } from "zod";
import { verifyNativeCaptureSource, type NativeCaptureSource } from "./private-provenance-capture-ingress.js";
import { PRIVATE_PROVENANCE_LIMITS } from "./private-provenance-codec.js";
import {
  PrivateControlError, controlBase, controlCategory, controlHash, controlId, controlSet, controlText,
  parsePrivateControl, requireControl
} from "./private-provenance-control.js";
import type { CurrentDeployment } from "./private-provenance-deployment.js";
import { verifyPrivateSummaryShape } from "./private-provenance-summaries.js";

const policyLimit = 16_384;
const registry = (entry: z.ZodString) => z.array(entry).max(64).refine((list) => new Set(list).size === list.length);
const grant = z.object({
  repositoryId: controlId,
  producerId: controlId,
  categoryIds: controlSet(controlCategory, 3),
  issueRefs: registry(controlText(2048)),
  reviewerIds: registry(controlId),
  checkIds: registry(controlId)
}).strict();
const policySchema = z.object({
  ...controlBase("bootstrap-private-capture-category-policy"),
  grants: z.array(grant).min(1).max(64).refine((entries) =>
    new Set(entries.map(({ repositoryId, producerId }) => `${repositoryId}/${producerId}`)).size === entries.length)
}).strict();

/** Match submitted fields against the policy named by the signed deployment and admission.
 * Membership does not authenticate a reviewer or authorize capture. */
export function verifyNativeCaptureCategoryPolicy(current: CurrentDeployment, source: NativeCaptureSource,
  policyBytes: Uint8Array, evidence: Uint8Array, now: Date) {
  return matchCategoryPolicy(current, source, policyBytes, evidence, now);
}

/** Apply the signed registry to a submission whose semantic signature has already been verified.
 * The hosted ingress supplies the original signed evidence and its authenticated producer ID. */
export function verifyNativeCaptureProducerCategoryPolicy(current: CurrentDeployment, source: NativeCaptureSource,
  policyBytes: Uint8Array, evidence: Uint8Array, authenticatedProducerId: string, now: Date) {
  return matchCategoryPolicy(current, source, policyBytes, evidence, now, { id: authenticatedProducerId });
}

function matchCategoryPolicy(current: CurrentDeployment, source: NativeCaptureSource, policyBytes: Uint8Array,
  evidence: Uint8Array, now: Date, producer?: { id: string }) {
  let submitted: Buffer | undefined;
  try {
    requireControl(policyBytes instanceof Uint8Array && policyBytes.byteLength > 0 && policyBytes.byteLength <= policyLimit
      && evidence instanceof Uint8Array && evidence.byteLength > 0 && evidence.byteLength <= PRIVATE_PROVENANCE_LIMITS.input);
    const { admission } = verifyNativeCaptureSource(current, source, now);
    const policy = Buffer.from(policyBytes);
    const categoryPolicySha256 = controlHash(policy);
    requireControl(admission.categoryPolicyId === `sha256-${categoryPolicySha256}`);
    const allowed = policySchema.parse(parsePrivateControl(policy, policyLimit)).grants.find((item) =>
      item.repositoryId === admission.repositoryId && item.producerId === admission.producerId);
    const actor = current.installed.binding.principals.find((item) => item.kind === "producer" && item.id === admission.producerId);
    requireControl(allowed && actor && (!producer || producer.id === actor.id));
    submitted = Buffer.from(evidence);
    const categories = verifyPrivateSummaryShape(submitted, { admittedRevision: admission.subject.commitSha,
      registry: allowed, ...(producer ? { producer: actor } : {}) });
    requireControl(categories.every((category) => allowed.categoryIds.includes(category) && actor.categoryIds.includes(category)));
    return Object.freeze({ categoryPolicySha256, evidenceSha256: controlHash(submitted), categories: Object.freeze(categories) });
  } catch { throw new PrivateControlError(); }
  finally { submitted?.fill(0); }
}
