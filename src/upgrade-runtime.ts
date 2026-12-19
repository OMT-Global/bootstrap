import { buildPrPreview, type PrPreview } from "./upgrade-pr-preview.js";
import path from "node:path";

import { discoverPublicManifests } from "./upgrade-discovery.js";
import { capturePublicGenerator } from "./upgrade-generator.js";
import { observeUpgradeGovernance, readOwnedGovernance } from "./upgrade-governance.js";
import { decode, readRegular } from "./upgrade-host.js";
import { observeManagedCi, readOwnedCiObservation } from "./upgrade-pilot-ci.js";
import { observePublicPolicies, POLICY_PUBLISHER, readOwnedPolicyObservation, type OwnedPolicyObservation } from "./upgrade-policy.js";
import { publicationRepositoryBlocked } from "./upgrade-publication-state.js";
import { ObservationFailure, PublicObservationRead, publicHead, publicRepository, resolvePublicCommit } from "./upgrade-public-read.js";
import { captureRuntimePolicy, missingRuntimeConfiguration, parseUpgradeRuntimeRequest, readRuntimePolicy } from "./upgrade-runtime-policy.js";
import type { FleetUpgradePlanEntry } from "./upgrades.js";
import { buildBoundComparisonView, type BoundComparisonView } from "./upgrade-bound-view.js";

const REQUEST_BYTES = 64 * 1024;
const PLAN_DEADLINE_MS = 300_000;
const reportScope = { schemaVersion: 1, authority: "none", publication: "unavailable" } as const;

type BlockedReport = typeof reportScope & { status: "blocked"; reason: string };
type GovernedUpgradeReport = BlockedReport | (typeof reportScope & {
  status: "planned";
  repositoryId: number;
  baseCommit: string;
  cohortComment: number;
  targetDigest: string;
  plan: FleetUpgradePlanEntry;
  independentReview: "pending";
  publicationBlockers: string[];
  policyEvidence?: BoundComparisonView;
  prPreview?: PrPreview;
  declaredExceptionCount?: number;
});
type PilotCiReport = {
  repository: string;
  repositoryId: number;
  head: string;
  target: { ref: string; commit: string; sha256: string; version: string };
  ci: { runId: number; attempt: number; evidenceSha256: string; workflowSha256: string };
};

function blocked(reason: string): BlockedReport {
  return { ...reportScope, status: "blocked", reason };
}

/** Read the enrolled public fleet and plan one selected repository without preparing or publishing a candidate. */
export async function runGovernedUpgrade(input: unknown, options: { signal?: AbortSignal; policyEvidence?: boolean; prPreview?: boolean } = {}): Promise<GovernedUpgradeReport> {
  const deadline = AbortSignal.timeout(PLAN_DEADLINE_MS);
  const signal = options.signal ? AbortSignal.any([options.signal, deadline]) : deadline;
  let unavailable = "request-invalid";
  try {
    signal.throwIfAborted();
    const request = parseUpgradeRuntimeRequest(input);
    unavailable = "generator-unavailable";
    const generator = await capturePublicGenerator(request.generatorRoot, request.generatorCommit, { signal });
    unavailable = "runtime-policy-unavailable";
    const policy = await captureRuntimePolicy(generator, { signal });
    unavailable = "governance-unavailable";
    const observation = await observeUpgradeGovernance(policy, request, { signal });
    if (readOwnedGovernance(observation).runtimePolicy !== policy) return blocked(unavailable);
    const publicationBlockers = missingRuntimeConfiguration(policy, observation);
    if (readRuntimePolicy(policy).projection.attemptDirectory && await publicationRepositoryBlocked(policy, observation.repositoryId)) {
      publicationBlockers.push("publication-attempt-blocked");
    }
    signal.throwIfAborted();
    const { repositoryId, baseCommit, cohortComment, targetDigest, plan: observedPlan, independentReview } = observation;
    const exceptions = readOwnedPolicyObservation(readOwnedGovernance(observation).policy).manifest?.exceptions;
    const exceptionReview = "Applicable exceptions require human review before a fleet upgrade PR.";
    const plan: FleetUpgradePlanEntry = Array.isArray(exceptions) && exceptions.length > 0 ? {
      ...observedPlan,
      status: observedPlan.status === "eligible" ? "review-required" : observedPlan.status,
      reason: observedPlan.status === "eligible" ? exceptionReview
        : observedPlan.reason.includes(exceptionReview) ? observedPlan.reason : `${observedPlan.reason} ${exceptionReview}`
    } : observedPlan;
    const base = { ...reportScope, status: "planned" as const, repositoryId, baseCommit, cohortComment, targetDigest, plan,
      independentReview, publicationBlockers };
    if (!options.policyEvidence && !options.prPreview) return base;
    const policyEvidence = buildBoundComparisonView(observation);
    const count = Array.isArray(exceptions) ? exceptions.length : undefined;
    const governance = options.prPreview ? readRuntimePolicy(policy).projection.governance : undefined;
    return { ...base,
      ...(options.policyEvidence ? { policyEvidence, ...(count !== undefined ? { declaredExceptionCount: count } : {}) } : {}),
      ...(options.prPreview ? { prPreview: buildPrPreview({ evidence: policyEvidence, baseCommit,
        risk: plan.risk, role: plan.role, declaredExceptionCount: count,
        ...(governance ? { cohortDecision: { repository: governance.repository, issue: governance.issue, comment: cohortComment } } : {}) }) } : {}) };
  } catch (error) {
    // Observation failure codes are fixed producer diagnostics. Other errors may carry paths or raw input.
    return blocked(signal.aborted ? "aborted-or-deadline" : error instanceof ObservationFailure ? error.code : unavailable);
  }
}

async function useRequestFile<T>(requestPath: string, run: (input: unknown) => Promise<T>): Promise<T | BlockedReport> {
  let bytes: Buffer;
  try { bytes = await readRegular(path.resolve(requestPath), REQUEST_BYTES); }
  catch { return blocked("request-unavailable"); }
  let request: unknown;
  try { request = JSON.parse(decode(bytes)); }
  catch { return blocked("request-invalid"); }
  return run(request);
}

function formatGovernedUpgrade(report: GovernedUpgradeReport): string {
  if (report.status === "blocked") return `Fleet upgrade blocked (${report.reason}). Publication is unavailable.`;
  const { plan, repositoryId, baseCommit, cohortComment, targetDigest, publicationBlockers } = report;
  const lines = [
    `Fleet upgrade dry run for ${plan.repo} (repository ${repositoryId}).`,
    `${plan.repoClass} · ${plan.currentPolicy} → ${plan.targetPolicy} · ${plan.risk} · ${plan.role} · ${plan.status}`,
    plan.reason,
    `Base ${baseCommit}, cohort comment ${cohortComment}, target policy digest ${targetDigest}.`,
    "Independent review is pending. Publication is unavailable.",
    ...publicationBlockers.map((reason) => `- ${reason}`)
  ];
  if (report.declaredExceptionCount !== undefined) {
    lines.push(`Declared exceptions: ${report.declaredExceptionCount} (declarations only; not approval).`);
  }
  if (report.policyEvidence) {
    const ev = report.policyEvidence;
    lines.push(
      `Policy evidence — ${ev.disclaimer}`,
      `Source ${ev.source.version} (${ev.source.commit}, SHA-256 ${ev.source.sha256}).`,
      `Target ${ev.target.version} (${ev.target.commit}, SHA-256 ${ev.target.sha256}).`,
      `Publisher compare: ${ev.publisherCompareUrl}`
    );
  }
  if (report.prPreview) lines.push("PR preview (DRAFT; INCOMPLETE)", report.prPreview.title, report.prPreview.body);
  return lines.join("\n");
}

export async function runGovernedUpgradeCommand(
  requestPath: string, options: { json?: boolean; publish?: boolean; policyEvidence?: boolean; prPreview?: boolean }
): Promise<{ output: string; exitCode: number }> {
  const report = options.publish ? blocked("publication-unavailable") : await useRequestFile(requestPath, (input) => runGovernedUpgrade(input, { ...(options.policyEvidence ? { policyEvidence: true } : {}), ...(options.prPreview ? { prPreview: true } : {}) }));
  return {
    output: options.json ? JSON.stringify(report, null, 2) : formatGovernedUpgrade(report),
    exitCode: report.status === "planned" ? 0 : 1
  };
}

async function verifyCurrentPilotInputs(owned: OwnedPolicyObservation, signal: AbortSignal): Promise<void> {
  const read = new PublicObservationRead(signal, owned.repository.repository);
  try {
    await publicRepository(read, POLICY_PUBLISHER);
    const checks = new Map<string, string>();
    for (const binding of [owned.sourceBinding, owned.targetBinding]) {
      const prior = checks.get(binding.ref);
      if (prior !== undefined && prior !== binding.commit) throw new ObservationFailure("pilot-changed-policy");
      checks.set(binding.ref, binding.commit);
    }
    for (const [ref, commit] of checks) {
      if (await resolvePublicCommit(read, POLICY_PUBLISHER.repository, ref) !== commit) throw new ObservationFailure("pilot-changed-policy");
    }
    await publicRepository(read, POLICY_PUBLISHER);
    const { repository, defaultBranch } = await publicRepository(read, { ...owned.repository, requireActive: true });
    if (repository !== owned.repository.repository) throw new ObservationFailure("changed-repository");
    if (await publicHead(read, repository, defaultBranch) !== owned.repository.head) throw new ObservationFailure("pilot-merged-head-mismatch");
    read.check();
  } finally { await read.close(); }
}

/** Read the evidence for an operator's passing pilot record without creating or authorizing that record. */
async function observePilotCi(input: unknown, mergedCommit: string): Promise<PilotCiReport | BlockedReport> {
  const signal = AbortSignal.timeout(PLAN_DEADLINE_MS);
  let unavailable = "request-invalid";
  try {
    const request = parseUpgradeRuntimeRequest(input);
    unavailable = "generator-unavailable";
    const generator = await capturePublicGenerator(request.generatorRoot, request.generatorCommit, { signal });
    unavailable = "runtime-policy-unavailable";
    const runtimePolicy = await captureRuntimePolicy(generator, { signal });
    const { projection } = readRuntimePolicy(runtimePolicy);
    if (!projection.repositories.some(({ id, repository }) => id === request.repositoryId && repository === request.repository)) {
      return blocked("repository-not-authorized");
    }

    unavailable = "fleet-incomplete";
    const discovery = await discoverPublicManifests(projection.organization, { signal });
    if (discovery.status !== "complete") return blocked(unavailable);
    const repository = discovery.repositories.find(({ repositoryId, repository }) =>
      repositoryId === request.repositoryId && repository === request.repository);
    if (!repository || repository.outcome !== "managed" || repository.fork || repository.disabled || repository.archived) {
      return blocked("pilot-repository-unavailable");
    }
    if (repository.head !== mergedCommit) return blocked("pilot-merged-head-mismatch");

    unavailable = "pilot-policy-unavailable";
    const policy = await observePublicPolicies(discovery, repository, generator, request.target, { signal });
    if (policy.status !== "observed") return blocked(policy.reason ?? unavailable);
    const owned = readOwnedPolicyObservation(policy);
    const target = {
      ref: owned.targetBinding.ref, commit: owned.targetBinding.commit,
      sha256: owned.targetBinding.canonicalSha256, version: owned.target.policy.version
    };
    if (owned.repository.head !== mergedCommit || owned.repository.id !== request.repositoryId ||
        owned.repository.repository !== request.repository) return blocked("pilot-merged-head-mismatch");
    if (target.ref !== request.target.ref || target.sha256 !== request.target.sha256 ||
        owned.sourceBinding.ref !== target.ref || owned.sourceBinding.commit !== target.commit ||
        owned.sourceBinding.canonicalSha256 !== target.sha256 || owned.source.policy.version !== target.version) {
      return blocked("pilot-policy-not-target");
    }

    unavailable = "runtime-policy-unavailable";
    const finalPolicy = await captureRuntimePolicy(generator, { signal });
    if (finalPolicy.projectionDigest !== runtimePolicy.projectionDigest) return blocked("runtime-policy-changed");
    unavailable = "pilot-ci-unavailable";
    const result = await observeManagedCi(policy, { signal });
    if (result.status !== "observed") return blocked(result.reason ?? unavailable);
    const ci = readOwnedCiObservation(result);
    if (ci.policy !== policy || ci.repositoryId !== request.repositoryId || ci.head !== mergedCommit ||
        ci.policyRef !== target.ref || ci.policyCommit !== target.commit ||
        ci.policyDigest !== target.sha256 || ci.policyVersion !== target.version) return blocked("pilot-ci-binding");
    unavailable = "pilot-changed-evidence";
    await verifyCurrentPilotInputs(owned, signal);
    signal.throwIfAborted();
    return {
      repository: request.repository, repositoryId: request.repositoryId, head: mergedCommit, target,
      ci: { runId: ci.run.id, attempt: ci.run.attempt, evidenceSha256: ci.evidenceSha256, workflowSha256: ci.workflowSha256 }
    };
  } catch (error) {
    return blocked(signal.aborted ? "aborted-or-deadline" : error instanceof ObservationFailure ? error.code : unavailable);
  }
}

export async function runPilotCiCommand(
  requestPath: string, mergedCommit: string, options: { json?: boolean }
): Promise<{ output: string; exitCode: number }> {
  const report = mergedCommit.length === 40 && /^[a-f0-9]{40}$/.test(mergedCommit)
    ? await useRequestFile(requestPath, (input) => observePilotCi(input, mergedCommit))
    : blocked("merged-commit-invalid");
  const success = "ci" in report;
  const output = success
    ? [
      `Pilot CI evidence for ${report.repository} at ${report.head}.`,
      `Target ${report.target.version} (${report.target.ref} at ${report.target.commit}, SHA-256 ${report.target.sha256}).`,
      JSON.stringify(report.ci)
    ].join("\n")
    : `Pilot CI evidence unavailable (${report.reason}).`;
  return { output: options.json ? JSON.stringify(report, null, 2) : output, exitCode: success ? 0 : 1 };
}
