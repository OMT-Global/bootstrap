import { readOwnedGovernance, type GovernanceObservation } from "./upgrade-governance.js";
import { POLICY_PUBLISHER, readOwnedPolicyObservation } from "./upgrade-policy.js";
import { ObservationFailure } from "./upgrade-public-read.js";

/**
 * Read-only source/target policy evidence projection for a governed upgrade dry run.
 * Internal pure view for later upgrade PR evidence assembly: it exposes only the exact
 * observed publisher commit, canonical digest and RESOLVED policy content version,
 * separately for source and target. Versions come from the resolved policy contents and
 * are never inferred from tag refs. The output carries no raw manifest, local paths,
 * private observation fields or refs. Ownership is enforced through the existing
 * WeakMap readers; identity and target-digest mismatches fail closed. This module
 * performs no network access, confers no authority, mutates nothing and publishes
 * nothing; it is wired into the opt-in --policy-evidence dry-run comparison view below.
 * Fail-closed boundary guard: both resolved versions must be nonblank strings
 * (bound-view-version-missing). This adds NO version policy — compatibility and
 * exact-version enforcement remain upstream in resolveFlowPolicy, which already
 * rejects missing/blank/nonstring versions for real owned observations.
 */
export interface BoundPolicyEvidence {
  readonly repository: string;
  readonly repositoryId: number;
  readonly source: Readonly<{ commit: string; sha256: string; version: string }>;
  readonly target: Readonly<{ commit: string; sha256: string; version: string }>;
}

export function projectBoundPolicyEvidence(observation: GovernanceObservation): BoundPolicyEvidence {
  const owned = readOwnedGovernance(observation);
  const policy = readOwnedPolicyObservation(owned.policy);
  if (policy.repository.id !== observation.repositoryId || policy.repository.repository !== observation.repository) {
    throw new ObservationFailure("bound-view-identity-mismatch");
  }
  if (policy.targetBinding.canonicalSha256 !== observation.targetDigest) {
    throw new ObservationFailure("bound-view-digest-mismatch");
  }
  const sourceVersion = policy.source.policy.version;
  const targetVersion = policy.target.policy.version;
  if (typeof sourceVersion !== "string" || sourceVersion.trim().length === 0 ||
      typeof targetVersion !== "string" || targetVersion.trim().length === 0) {
    throw new ObservationFailure("bound-view-version-missing");
  }
  return Object.freeze({
    repository: policy.repository.repository,
    repositoryId: policy.repository.id,
    source: Object.freeze({
      commit: policy.sourceBinding.commit,
      sha256: policy.sourceBinding.canonicalSha256,
      version: sourceVersion
    }),
    target: Object.freeze({
      commit: policy.targetBinding.commit,
      sha256: policy.targetBinding.canonicalSha256,
      version: targetVersion
    })
  });
}


/**
 * Labeled repository-comparison view for the opt-in --policy-evidence dry run. Built ONLY from the
 * verified owned observation (via projectBoundPolicyEvidence) and immutable 40-hex publisher commit
 * SHAs. It is a REPOSITORY COMPARISON, not proof of tests and not a policy-only diff; no authority is
 * conferred, nothing is read anew, mutated or published. The Flow publisher compare link uses the
 * frozen POLICY_PUBLISHER repository and the exact observed source/target commits with a TWO-dot
 * range (source..target): a three-dot merge-base range can hide a changed file when the histories
 * diverge. Non-40-hex commits fail closed (bound-view-commit-invalid).
 */
export interface BoundComparisonView {
  readonly kind: "repository-comparison";
  readonly disclaimer: string;
  readonly repository: string;
  readonly repositoryId: number;
  readonly source: Readonly<{ commit: string; sha256: string; version: string }>;
  readonly target: Readonly<{ commit: string; sha256: string; version: string }>;
  readonly publisherCompareUrl: string;
}

const COMMIT_SHA = /^[a-f0-9]{40}$/;
const COMPARISON_DISCLAIMER =
  "Repository comparison only — not proof of tests and not a policy-only diff.";

export function buildBoundComparisonView(observation: GovernanceObservation): BoundComparisonView {
  const evidence = projectBoundPolicyEvidence(observation);
  if (!COMMIT_SHA.test(evidence.source.commit) || !COMMIT_SHA.test(evidence.target.commit)) {
    throw new ObservationFailure("bound-view-commit-invalid");
  }
  const publisherCompareUrl =
    `https://github.com/${POLICY_PUBLISHER.repository}/compare/${evidence.source.commit}..${evidence.target.commit}`;
  return Object.freeze({
    kind: "repository-comparison",
    disclaimer: COMPARISON_DISCLAIMER,
    repository: evidence.repository,
    repositoryId: evidence.repositoryId,
    source: evidence.source,
    target: evidence.target,
    publisherCompareUrl
  });
}
