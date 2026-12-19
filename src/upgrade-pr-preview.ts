import type { BoundComparisonView } from "./upgrade-bound-view.js";
import { ObservationFailure } from "./upgrade-public-read.js";
import type { FleetUpgradePlanEntry } from "./upgrades.js";

export interface PrPreview { title: string; body: string }
interface PreviewInput {
  evidence: BoundComparisonView;
  baseCommit: string;
  risk: FleetUpgradePlanEntry["risk"];
  role: FleetUpgradePlanEntry["role"];
  declaredExceptionCount: number | undefined;
  cohortDecision?: { repository: string; issue: number; comment: number };
}
const commit = /^[a-f0-9]{40}$/;
const digest = /^[a-f0-9]{64}$/;
const version = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const matches = (value: unknown, pattern: RegExp): value is string => typeof value === "string" && pattern.exec(value)?.[0] === value;

/** Pure incomplete draft text: no freeform plan prose, raw identifiers or arbitrary URLs. */
export function buildPrPreview(input: PreviewInput): PrPreview {
  const { evidence, baseCommit, risk, role, declaredExceptionCount: count } = input;
  const source = evidence.source, target = evidence.target;
  if (!matches(baseCommit, commit) || !matches(source.commit, commit) || !matches(target.commit, commit) ||
      !matches(source.sha256, digest) || !matches(target.sha256, digest) ||
      !matches(source.version, version) || !matches(target.version, version) ||
      !["patch", "minor", "major"].includes(risk) || !["pilot", "batch"].includes(role) ||
      (count !== undefined && (!Number.isSafeInteger(count) || count < 0))) {
    throw new ObservationFailure("pr-preview-input-invalid");
  }
  const compare = `https://github.com/OMT-Global/flow/compare/${source.commit}..${target.commit}`;
  if (evidence.publisherCompareUrl !== compare) throw new ObservationFailure("pr-preview-input-invalid");
  // Display bounds are not version-validity limits: never truncate a version.
  const bodyVersion = (value: string) => value.length <= 1024
    ? value : "[version omitted: exceeds 1024 characters]";
  const titlePrefix = "DRAFT — INCOMPLETE policy upgrade ";
  const title = titlePrefix.length + source.version.length + 4 + target.version.length <= 256
    ? `${titlePrefix}${source.version} to ${target.version}`
    : "DRAFT — INCOMPLETE policy upgrade (versions omitted; see body)";
  let cohortRecord = "Cohort record: unavailable.";
  const decision = input.cohortDecision;
  if (decision !== undefined) {
    const slug = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/[A-Za-z0-9_.-]{1,100}$/;
    if (!decision || !matches(decision.repository, slug) ||
        [".", ".."].includes(decision.repository.split("/")[1]!) ||
        !Number.isSafeInteger(decision.issue) || decision.issue <= 0 ||
        !Number.isSafeInteger(decision.comment) || decision.comment <= 0) {
      throw new ObservationFailure("pr-preview-input-invalid");
    }
    cohortRecord = `Cohort record (context only): <https://github.com/${decision.repository}/issues/${decision.issue}#issuecomment-${decision.comment}>`;
  }
  const lines = [
    "DRAFT — INCOMPLETE template outline, not a filled PR.",
    "## Summary",
    `Source policy: ${bodyVersion(source.version)}; publisher commit ${source.commit}; SHA-256 ${source.sha256}.`,
    `Target policy: ${bodyVersion(target.version)}; publisher commit ${target.commit}; SHA-256 ${target.sha256}.`,
    `Risk: ${risk}. Cohort role: ${role}. No pilot pass is asserted by this preview.`,
    "## Governing Issue",
    cohortRecord,
    "Governing issue sufficiency is unverified.",
    "## Validation",
    `Publisher comparison: ${compare}`,
    "Repository comparison only — not proof of tests and not a policy-only diff.",
    "Missing evidence: candidate commit and diff; executed tests; candidate provenance; independent review.",
    "## Bootstrap Governance",
    `Repository base commit: ${baseCommit}.`,
    `Declared exceptions: ${count === undefined ? "unavailable" : count} (declarations only; not approval).`,
    "Separate exception review is required for any applicable exception; this preview supplies no human decision.",
    "Missing: material classification, decision evidence, and review.",
    ...(risk === "major" ? ["Major upgrades require notification and an accepted ADR; this preview does not establish either requirement as satisfied."] : []),
    "## Merge Automation",
    "This preview confers no authority. No PR is created or published; no approval or auto-merge is granted.",
    "Merge readiness is not established.",
    "## Notes",
    "Incomplete outline only; not a prepared candidate."
  ];
  return { title, body: lines.join("\n") };
}
