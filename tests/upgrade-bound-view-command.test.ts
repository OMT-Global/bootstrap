import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const A = "a".repeat(40);
const B = "b".repeat(64);
const SRC_COMMIT = "c".repeat(40);
const TGT_COMMIT = "f".repeat(40);
const SRC_SHA = "e".repeat(64);

const fixtures = vi.hoisted(() => ({
  generator: Object.freeze({ sourceCommit: "f".repeat(40), sourceSha256: "1".repeat(64) }),
  policy: Object.freeze({ projectionDigest: "p".repeat(64) }),
  observation: Object.freeze({
    repository: "OMT-Global/a", repositoryId: 1, baseCommit: "a".repeat(40), cohortComment: 100,
    targetDigest: "b".repeat(64), role: "pilot",
    plan: { repo: "OMT-Global/a", repoClass: "service", currentPolicy: "1.0.0", targetPolicy: "1.0.1", risk: "low", role: "pilot", status: "eligible", reason: "Upgrade eligible." },
    decisionDigest: "c".repeat(64), evidenceDigest: "d".repeat(64), independentReview: "pending", authority: "none", publication: "pending"
  }) as Record<string, unknown>,
  owned: {} as Record<string, unknown>
}));

vi.mock("../src/upgrade-generator.js", () => ({ capturePublicGenerator: vi.fn(async () => fixtures.generator) }));
vi.mock("../src/upgrade-runtime-policy.js", () => ({
  parseUpgradeRuntimeRequest: vi.fn((input: unknown) => input),
  captureRuntimePolicy: vi.fn(async () => fixtures.policy),
  readRuntimePolicy: vi.fn(() => ({ projection: { attemptDirectory: false, organization: "OMT-Global", repositories: [{ id: 1, repository: "OMT-Global/a" }], governance: {} } })),
  missingRuntimeConfiguration: vi.fn(() => [])
}));
vi.mock("../src/upgrade-governance.js", () => ({
  observeUpgradeGovernance: vi.fn(async () => fixtures.observation),
  readOwnedGovernance: vi.fn((observation: object) => {
    if (observation !== fixtures.observation) throw new Error("unowned-governance");
    return { runtimePolicy: fixtures.policy, policy: fixtures.policy, cohort: { members: [], target: {} } };
  })
}));
vi.mock("../src/upgrade-policy.js", () => ({
  POLICY_PUBLISHER: Object.freeze({ repository: "OMT-Global/flow", id: 1232476439, bundlePath: "policies/public-repository-standard-v1.json" }),
  readOwnedPolicyObservation: vi.fn((handle: object) => {
    if (handle !== fixtures.policy) throw new Error("unowned-observation");
    return fixtures.owned;
  }),
  observePublicPolicies: vi.fn()
}));
vi.mock("../src/upgrade-publication-state.js", () => ({ publicationRepositoryBlocked: vi.fn(async () => false) }));

import { runGovernedUpgradeCommand } from "../src/upgrade-runtime.js";

function resetOwned(): void {
  fixtures.owned = {
    repository: { repository: "OMT-Global/a", id: 1, defaultBranch: "main", head: A, tree: "2".repeat(40) },
    source: { policy: { version: "1.0.0" } },
    target: { policy: { version: "1.0.1" } },
    sourceBinding: { ref: "refs/tags/v9.9.9", commit: SRC_COMMIT, oid: SRC_COMMIT, rawSha256: "d".repeat(64), canonicalSha256: SRC_SHA },
    localBinding: { commit: A, oid: A, rawSha256: "1".repeat(64), canonicalSha256: "2".repeat(64) },
    targetBinding: { ref: "refs/tags/v8.8.8", commit: TGT_COMMIT, oid: TGT_COMMIT, rawSha256: "0".repeat(64), canonicalSha256: B }
  };
}
beforeEach(() => { vi.clearAllMocks(); resetOwned(); });

function requestFile(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "bootstrap-compare-"));
  tempDirs.push(dir);
  const file = path.join(dir, "request.json");
  writeFileSync(file, JSON.stringify({ repositoryId: 1, repository: "OMT-Global/a" }));
  return file;
}

const DEFAULT_HUMAN = [
  "Fleet upgrade dry run for OMT-Global/a (repository 1).",
  "service · 1.0.0 → 1.0.1 · low · pilot · eligible",
  "Upgrade eligible.",
  `Base ${A}, cohort comment 100, target policy digest ${B}.`,
  "Independent review is pending. Publication is unavailable."
].join("\n");

const COMPARE_URL = `https://github.com/OMT-Global/flow/compare/${SRC_COMMIT}..${TGT_COMMIT}`;

const tempDirs: string[] = [];
afterEach(() => { for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

describe("upgrade-public-repository --policy-evidence (opt-in repository comparison)", () => {
  it("default human output is byte-identical (no evidence, no compare link)", async () => {
    const result = await runGovernedUpgradeCommand(requestFile(), {});
    expect(result.exitCode).toBe(0);
    expect(result.output).toBe(DEFAULT_HUMAN);
    expect(result.output).not.toContain("compare");
    expect(result.output).not.toContain("Policy evidence");
  });

  it("default JSON is byte-exact (no policyEvidence key, exact serialization)", async () => {
    const result = await runGovernedUpgradeCommand(requestFile(), { json: true });
    expect(result.exitCode).toBe(0);
    const expectedDefaultReport = {
      schemaVersion: 1, authority: "none", publication: "unavailable",
      status: "planned", repositoryId: 1, baseCommit: A, cohortComment: 100, targetDigest: B,
      plan: fixtures.observation.plan,
      independentReview: "pending", publicationBlockers: []
    };
    expect(result.output).toBe(JSON.stringify(expectedDefaultReport, null, 2));
    expect("policyEvidence" in JSON.parse(result.output)).toBe(false);
    expect(result.output).not.toContain("publisherCompareUrl");
  });

  it("--policy-evidence human shows source/target commit+digest+resolved version and compare link, labeled", async () => {
    const result = await runGovernedUpgradeCommand(requestFile(), { policyEvidence: true });
    expect(result.exitCode).toBe(0);
    expect(result.output.startsWith(DEFAULT_HUMAN)).toBe(true);
    expect(result.output).toContain("Repository comparison only — not proof of tests and not a policy-only diff.");
    expect(result.output).toContain(`Source 1.0.0 (${SRC_COMMIT}, SHA-256 ${SRC_SHA}).`);
    expect(result.output).toContain(`Target 1.0.1 (${TGT_COMMIT}, SHA-256 ${B}).`);
    expect(result.output).toContain(`Publisher compare: ${COMPARE_URL}`);
    expect(result.output).not.toContain("refs/tags");
    expect(result.output).not.toContain("v9.9.9");
  });

  it("--policy-evidence JSON carries a labeled repository-comparison view built from 40-hex SHAs", async () => {
    const result = await runGovernedUpgradeCommand(requestFile(), { json: true, policyEvidence: true });
    expect(result.exitCode).toBe(0);
    const ev = JSON.parse(result.output).policyEvidence;
    expect(ev.kind).toBe("repository-comparison");
    expect(ev.disclaimer).toContain("not proof of tests");
    expect(ev.repository).toBe("OMT-Global/a");
    expect(ev.repositoryId).toBe(1);
    expect(ev.source).toEqual({ commit: SRC_COMMIT, sha256: SRC_SHA, version: "1.0.0" });
    expect(ev.target).toEqual({ commit: TGT_COMMIT, sha256: B, version: "1.0.1" });
    expect(ev.publisherCompareUrl).toBe(COMPARE_URL);
    expect(JSON.stringify(ev)).not.toContain("refs/tags");
  });

  it("--publish stays unavailable even with --policy-evidence (no new reads/authority)", async () => {
    const result = await runGovernedUpgradeCommand(requestFile(), { publish: true, policyEvidence: true });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain("publication-unavailable");
    expect(result.output).not.toContain("compare");
  });

  it("default stays planned even when the owned evidence would fail (projection is opt-in only)", async () => {
    fixtures.owned.repository = { ...(fixtures.owned.repository as object), id: 2 };
    const result = await runGovernedUpgradeCommand(requestFile(), {});
    expect(result.exitCode).toBe(0);
    expect(result.output).toBe(DEFAULT_HUMAN);
  });

  it("fails closed on identity mismatch with --policy-evidence", async () => {
    fixtures.owned.repository = { ...(fixtures.owned.repository as object), id: 2 };
    const result = await runGovernedUpgradeCommand(requestFile(), { policyEvidence: true });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain("bound-view-identity-mismatch");
  });

  it("fails closed on target digest mismatch with --policy-evidence", async () => {
    fixtures.owned.targetBinding = { ...(fixtures.owned.targetBinding as object), canonicalSha256: "0".repeat(64) };
    const result = await runGovernedUpgradeCommand(requestFile(), { policyEvidence: true });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain("bound-view-digest-mismatch");
  });

  it("fails closed on missing resolved version with --policy-evidence", async () => {
    (fixtures.owned.target as { policy: { version?: string } }).policy = {};
    const result = await runGovernedUpgradeCommand(requestFile(), { policyEvidence: true });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain("bound-view-version-missing");
  });

  it("fails closed on a non-40-hex publisher commit (compare link built only from immutable SHAs)", async () => {
    fixtures.owned.sourceBinding = { ...(fixtures.owned.sourceBinding as object), commit: "not-a-sha" };
    const result = await runGovernedUpgradeCommand(requestFile(), { policyEvidence: true });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain("bound-view-commit-invalid");
  });
});
