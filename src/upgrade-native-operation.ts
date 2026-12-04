import { createHash } from "node:crypto";
import { z } from "zod";
import type { FlowPolicyBundle } from "./policy.js";
import { canonicalizeProvenanceJson } from "./provenance.js";
import { readOwnedGovernance, recheckUpgradeGovernance, type GovernanceObservation } from "./upgrade-governance.js";
import { readOwnedPolicyObservation } from "./upgrade-policy.js";
import type { PreparedUpgrade } from "./upgrade-preparation.js";
import { readReviewedCandidate, type ReviewedCandidate } from "./upgrade-review.js";
import { NATIVE_HELPER_SHA256 } from "./upgrade-review-native.js";
import { freezeRuntimeValue, NATIVE_PREPUBLICATION_CONTRACT, readRuntimePolicy, runtimeDemand as demand } from "./upgrade-runtime-policy.js";
import { describeCheckedPreparation } from "./upgrade-validation.js";

export const NATIVE_REVIEW_WORKFLOW = "bootstrap-fleet-native-review-v1";

// The exact policy mapping and stage contract also have to match. Extra provenance
// requirements, including an unsupported signature or reviewer contract, block.
const supportedProvenance = z.object({
  publicManifestRequired: z.literal(true), publicManifestPath: z.literal("provenance/runs"),
  failClosedForRequiredMaterialChanges: z.literal(true), privateSinkReference: z.literal("logical-name"),
  literalSecretsProhibited: z.literal(true), secretReplacement: z.literal("typed-placeholder")
}).strict();
const days = z.number().int().nonnegative();
const supportedSecurity = z.object({
  requiredControls: z.array(z.enum(["secret-scanning", "dependency-scanning", "code-scanning", "sbom-generation", "provenance-attestation",
    "immutable-action-references", "private-vulnerability-reporting", "security-contact", "security-response-policy", "fork-safe-workflows"])).min(1).max(10),
  responseTargets: z.object({ acknowledgePrivateReportBusinessDays: days, triageCalendarDays: days,
    criticalRemediateOrContainCalendarDays: days, highRemediateCalendarDays: days }).strict()
}).strict();
const standardFields = new Set(["$schema", "standard", "version", "publisher", "repositoryClasses", "maturityLevels", "materialActions",
  "notifications", "humanHardStops", "adrTriggers", "quality", "security", "provenance", "release", "compatibility", "exceptions", "conformance", "rules"]);
const rule = z.object({ id: z.string().max(80), area: z.string().max(80), severity: z.string().max(32), summary: z.string().max(1024) }).strict();
const rules = z.array(rule).min(1).max(256);
function supportsNativeProvenance(policy: FlowPolicyBundle): boolean {
  if (!Object.keys(policy).every((key) => standardFields.has(key)) || !supportedProvenance.safeParse(policy.provenance).success ||
    !supportedSecurity.safeParse(policy.security).success) return false;
  const parsed = rules.safeParse(policy.rules);
  if (!parsed.success) return false;
  const provenanceRules = parsed.data.filter((entry) => entry.area.toLowerCase() === "provenance" || /^prs-prov/i.test(entry.id));
  const selected = provenanceRules[0];
  return provenanceRules.length === 1 && selected?.id === "PRS-PROV-001" && selected.area === "provenance" &&
    selected.severity === "blocking" && selected.summary === "Required provenance is signed, redacted, and captured without literal secrets.";
}

declare const operationBrand: unique symbol;
export type NativePrepublicationOperation = { readonly [operationBrand]: true };
type OwnedInputs = Readonly<{
  reviewed: ReviewedCandidate;
  preparation: PreparedUpgrade;
  governance: GovernanceObservation;
}>;
const operations = new WeakMap<NativePrepublicationOperation, OwnedInputs>();

function digest(value: unknown): string {
  return createHash("sha256").update(canonicalizeProvenanceJson(value)).digest("hex");
}

function project({ reviewed, preparation, governance }: OwnedInputs) {
  const reviewedCandidate = readReviewedCandidate(reviewed);
  const governed = readOwnedGovernance(governance);
  demand(reviewedCandidate.policy === governed.runtimePolicy, "native-operation-policy-owner");
  const { projection, generator } = readRuntimePolicy(reviewedCandidate.policy);
  const selected = projection.provenance;
  if (!selected) throw new Error("Native prepublication provenance is not configured.");

  const { facts: prepared, separateProvenancePolicy } = describeCheckedPreparation(reviewedCandidate.checked, preparation, governed.policy);
  const { candidate, review, signerPrincipal, independentExecution } = reviewedCandidate.facts;
  const { repository, target, targetBinding, source, generator: observedGenerator } = readOwnedPolicyObservation(governed.policy);
  const targetEnrollment = selected.targets.find((item) => item.id === repository.id && item.repository === repository.repository);
  if (!targetEnrollment) throw new Error("Native prepublication target is not enrolled.");
  const targetPolicy = targetEnrollment.policy;
  demand(targetBinding.ref === targetPolicy.ref && targetBinding.commit === targetPolicy.commit &&
    targetBinding.canonicalSha256 === targetPolicy.sha256 && (targetBinding.canonicalization ?? "legacy") === targetPolicy.canonicalization &&
    !separateProvenancePolicy && supportsNativeProvenance(source.policy) && supportsNativeProvenance(target.policy),
  "native-operation-target-policy");
  demand(repository.id === candidate.repositoryId && repository.id === prepared.repositoryId && repository.id === governance.repositoryId &&
    repository.repository === candidate.repository && repository.repository === prepared.repository && repository.repository === governance.repository &&
    repository.head === candidate.baseCommit && repository.head === prepared.baseCommit && repository.head === governance.baseCommit &&
    repository.tree === prepared.baseTree && candidate.preparedTree === prepared.tree && candidate.sourceSha256 === prepared.sourceSha256,
  "native-operation-candidate");
  demand(generator.sourceCommit === prepared.generatorCommit && generator.sourceCommit === observedGenerator.sourceCommit &&
    generator.sourceCommit === governed.request.generatorCommit && generator.sourceCommit === reviewedCandidate.policy.controllerCommit &&
    generator.sourceSha256 === prepared.generatorSourceSha256 && generator.sourceSha256 === observedGenerator.sourceSha256,
  "native-operation-generator");
  demand(targetPolicy.ref === prepared.targetRef && targetPolicy.ref === governed.request.target.ref &&
    targetPolicy.sha256 === prepared.targetSha256 && targetPolicy.sha256 === governance.targetDigest && targetPolicy.sha256 === governed.request.target.sha256 &&
    target.policy.version === prepared.targetVersion && source.policy.version === prepared.sourceVersion && governance.plan.risk === prepared.risk &&
    governance.role === governance.plan.role && governance.plan.status !== "blocked", "native-operation-governance");
  demand(independentExecution === "verified" && signerPrincipal === projection.signing?.principal &&
    projection.review?.profile === "fleet-native-sol-high-v1" && review.helperSha256 === NATIVE_HELPER_SHA256 && review.model === "gpt-6.1-sol" &&
    review.thinking === "high" && review.priority === "P3" && review.terminal === "complete" && review.outcome === "clean" &&
    !review.findings.length && review.githubApproval === "not-issued" && review.configuredPrincipal === selected.reviewer.principal &&
    review.configuredPrincipal === projection.review.reviewerPrincipal && review.authorSession === projection.review.authorSession &&
    review.authorSession !== review.executionSession && review.baseCommit === candidate.baseCommit && review.candidateCommit === candidate.candidateCommit,
  "native-operation-review");

  const branch = `refs/heads/${candidate.branch}`;
  const baseRef = `refs/heads/${repository.defaultBranch}`;
  const supportedRef = /^refs\/heads\/[A-Za-z0-9_./-]{1,244}$/;
  demand(supportedRef.test(branch) && supportedRef.test(baseRef) && branch !== baseRef &&
    [branch, baseRef].every((ref) => !ref.includes("..") && ref.split("/").every((part) =>
      part.length > 0 && !part.startsWith(".") && !part.endsWith(".") && !part.endsWith(".lock"))), "native-operation-branch");
  const context = {
    contractId: NATIVE_PREPUBLICATION_CONTRACT,
    repositoryId: String(candidate.repositoryId),
    subject: { repository: candidate.repository, commitSha: candidate.candidateCommit },
    baseSha: candidate.baseCommit,
    baseRef,
    branch,
    preparedTree: candidate.preparedTree,
    sourceSha256: candidate.sourceSha256,
    commitPlanSha256: candidate.commitPlanSha256,
    targetPolicy,
    controllerCommit: reviewedCandidate.policy.controllerCommit,
    controllerProjectionDigest: reviewedCandidate.policy.projectionDigest,
    generator: { commit: generator.sourceCommit, sourceSha256: generator.sourceSha256 },
    governance: {
      repositoryId: String(projection.governance.id), issue: projection.governance.issue, cohortComment: governance.cohortComment,
      role: governance.role, decisionDigest: governance.decisionDigest, evidenceDigest: governance.evidenceDigest
    },
    nativeCompletionSha256: digest(review)
  };
  const operationContextSha256 = digest(context);
  return freezeRuntimeValue({
    operationId: digest({ domain: "bootstrap-fleet-native-operation", version: 1, operationContextSha256 }),
    operationContextSha256,
    context,
    review: {
      workflow: NATIVE_REVIEW_WORKFLOW, principal: selected.reviewer.principal, publicLogin: selected.reviewer.login,
      profile: projection.review!.profile, model: review.model, helperSha256: review.helperSha256,
      reportSha256: review.reportSha256, statusSha256: review.statusSha256,
      independentExecution, githubApproval: review.githubApproval
    },
    enrollment: {
      nativeSigner: selected.nativeSigner, privateCapture: selected.privateCapture,
      artifact: selected.artifact, publisher: targetEnrollment.publisher
    }
  });
}

/** Owns only the exact input lineage. Current policy and governance are required before reading its projection. */
export function prepareNativePrepublicationOperation(reviewed: ReviewedCandidate, preparation: PreparedUpgrade,
  governance: GovernanceObservation): NativePrepublicationOperation {
  const owned = Object.freeze({ reviewed, preparation, governance });
  project(owned);
  const handle = Object.freeze({}) as NativePrepublicationOperation;
  operations.set(handle, owned);
  return handle;
}

/** The controller still needs its enrolled live run, protected custody and the durable repository barrier. */
export async function readNativePrepublicationOperation(operation: NativePrepublicationOperation): Promise<ReturnType<typeof project>> {
  const owned = operations.get(operation);
  if (!owned) throw new Error("Native prepublication operation is unavailable.");
  const before = project(owned);
  await recheckUpgradeGovernance(owned.governance);
  const after = project(owned);
  demand(before.operationContextSha256 === after.operationContextSha256, "native-operation-changed");
  return after;
}
