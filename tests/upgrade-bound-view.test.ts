import { beforeEach, describe, expect, it, vi } from "vitest";

const fixtures = vi.hoisted(() => ({
  observation: Object.freeze({
    repository: "OMT-Global/a", repositoryId: 1, baseCommit: "a".repeat(40), cohortComment: 100,
    targetDigest: "b".repeat(64), role: "pilot", plan: {}, decisionDigest: "c".repeat(64),
    evidenceDigest: "d".repeat(64), independentReview: "pending", authority: "none", publication: "pending"
  }) as Record<string, unknown>,
  policyHandle: Object.freeze({ status: "observed" }),
  cohort: { members: [] as Array<Record<string, unknown>>, target: {} as Record<string, unknown> },
  owned: {} as Record<string, unknown>
}));

vi.mock("../src/upgrade-governance.js", () => ({
  readOwnedGovernance: vi.fn((observation: object) => {
    if (observation !== fixtures.observation) throw new Error("unowned-governance");
    return { policy: fixtures.policyHandle, cohort: fixtures.cohort };
  })
}));
vi.mock("../src/upgrade-policy.js", () => ({
  readOwnedPolicyObservation: vi.fn((handle: object) => {
    if (handle !== fixtures.policyHandle) throw new Error("unowned-observation");
    return fixtures.owned;
  })
}));

import { projectBoundPolicyEvidence } from "../src/upgrade-bound-view.js";
import { readOwnedGovernance, type GovernanceObservation } from "../src/upgrade-governance.js";

function resetOwned(): void {
  fixtures.owned = {
    observationWindow: { beganMonotonic: 1, endedMonotonic: 2 },
    repository: { repository: "OMT-Global/a", id: 1, defaultBranch: "main", head: "a".repeat(40), tree: "2".repeat(40) },
    manifest: { project: { owner: "OMT-Global", name: "a", visibility: "public" }, repo: { class: "cli" } },
    source: { policy: { version: "1.0.0" } },
    target: { policy: { version: "1.0.1" } },
    // Tag refs deliberately disagree with the resolved content versions: the view must
    // project the resolved versions, never infer them from tags.
    sourceBinding: { ref: "refs/tags/v9.9.9", commit: "c".repeat(40), oid: "c".repeat(40), rawSha256: "d".repeat(64), canonicalSha256: "e".repeat(64) },
    localBinding: { commit: "a".repeat(40), oid: "a".repeat(40), rawSha256: "1".repeat(64), canonicalSha256: "2".repeat(64) },
    targetBinding: { ref: "refs/tags/v8.8.8", commit: "f".repeat(40), oid: "f".repeat(40), rawSha256: "0".repeat(64), canonicalSha256: "b".repeat(64) },
    targetRawByteLength: 100,
    generator: { sourceCommit: "f".repeat(40), sourceSha256: "1".repeat(64) },
    workflow: { path: "/private/fixture/workflow.yml", text: "private", sha256: "3".repeat(64) }
  };
}
function resetObservation(): void {
  fixtures.observation = Object.freeze({
    repository: "OMT-Global/a", repositoryId: 1, baseCommit: "a".repeat(40), cohortComment: 100,
    targetDigest: "b".repeat(64), role: "pilot", plan: {}, decisionDigest: "c".repeat(64),
    evidenceDigest: "d".repeat(64), independentReview: "pending", authority: "none", publication: "pending"
  });
  fixtures.cohort = {
    members: [{ repositoryId: 1, repository: "OMT-Global/a", repoClass: "service",
      sourceVersion: "1.0.0", sourceDigest: "e".repeat(64), sourceHead: "a".repeat(40) }],
    target: { version: "1.0.1", digest: "b".repeat(64) }
  };
}
beforeEach(() => { vi.clearAllMocks(); resetOwned(); resetObservation(); });

const observe = () => projectBoundPolicyEvidence(fixtures.observation as unknown as GovernanceObservation);

describe("bound policy evidence view (read-only, unconnected)", () => {
  it("projects exact observed publisher commit + canonical digest + resolved version separately for source and target", () => {
    expect(observe()).toEqual({
      repository: "OMT-Global/a",
      repositoryId: 1,
      source: { commit: "c".repeat(40), sha256: "e".repeat(64), version: "1.0.0" },
      target: { commit: "f".repeat(40), sha256: "b".repeat(64), version: "1.0.1" }
    });
  });

  it("never infers versions from tag refs", () => {
    const view = observe();
    expect(view.source.version).toBe("1.0.0");
    expect(view.target.version).toBe("1.0.1");
    const serialized = JSON.stringify(view);
    expect(serialized).not.toContain("v9.9.9");
    expect(serialized).not.toContain("v8.8.8");
    expect(serialized).not.toContain("refs/tags");
  });

  it("output carries no raw manifest, paths, private fields or refs; exact key set only", () => {
    const view = observe();
    expect(Object.keys(view).sort()).toEqual(["repository", "repositoryId", "source", "target"]);
    expect(Object.keys(view.source).sort()).toEqual(["commit", "sha256", "version"]);
    expect(Object.keys(view.target).sort()).toEqual(["commit", "sha256", "version"]);
    const serialized = JSON.stringify(view);
    for (const forbidden of ["manifest", "/private", "workflow", "localBinding", "rawSha256", "oid", "defaultBranch", "head", "tree", "observationWindow", "generator", "ref"]) {
      expect(serialized).not.toContain(forbidden);
    }
    expect(Object.isFrozen(view)).toBe(true);
    expect(Object.isFrozen(view.source)).toBe(true);
    expect(Object.isFrozen(view.target)).toBe(true);
  });

  it("fails closed on repository identity mismatch (id or name)", () => {
    fixtures.owned.repository = { ...(fixtures.owned.repository as object), id: 2 };
    expect(() => observe()).toThrow("bound-view-identity-mismatch");
    resetOwned();
    fixtures.owned.repository = { ...(fixtures.owned.repository as object), repository: "OMT-Global/other" };
    expect(() => observe()).toThrow("bound-view-identity-mismatch");
  });

  it("fails closed when the owned target digest disagrees with the observation targetDigest", () => {
    fixtures.owned.targetBinding = { ...(fixtures.owned.targetBinding as object), canonicalSha256: "0".repeat(64) };
    expect(() => observe()).toThrow("bound-view-digest-mismatch");
  });

  it("propagates ownership refusals for copied observations and unowned policy handles", () => {
    expect(() => projectBoundPolicyEvidence({ ...fixtures.observation } as unknown as GovernanceObservation)).toThrow("unowned-governance");
    vi.mocked(readOwnedGovernance).mockReturnValueOnce({ policy: Object.freeze({ status: "observed" }) } as never);
    expect(() => observe()).toThrow("unowned-observation");
  });

  it("is deterministic and mutates nothing", () => {
    const before = JSON.stringify(fixtures.owned);
    const first = observe();
    const second = observe();
    expect(second).toEqual(first);
    expect(JSON.stringify(fixtures.owned)).toBe(before);
  });
});

describe("BOUNDREV advisory: batch role and fail-closed version boundary", () => {
  it("projects identically for a batch-role observation with matching cohort member and per-repo source", () => {
    const pilotView = observe();
    fixtures.observation = Object.freeze({ ...fixtures.observation, role: "batch", plan: { role: "batch", status: "eligible" } });
    const batchView = observe();
    expect(batchView).toEqual(pilotView);
    // Matching cohort member and per-repo source binding stay consistent with the view.
    const member = fixtures.cohort.members.find((entry) => entry.repositoryId === 1)!;
    expect(member.sourceDigest).toBe(batchView.source.sha256);
    expect(member.sourceVersion).toBe(batchView.source.version);
    expect(member.repository).toBe(batchView.repository);
    expect(batchView.source.commit).toBe("c".repeat(40));
    expect(fixtures.cohort.target.digest).toBe(batchView.target.sha256);
  });

  it.each(["source", "target"] as const)("fails closed on %s version missing, blank, whitespace or nonstring", (side) => {
    const shapes: Array<[string, unknown]> = [["missing", undefined], ["blank", ""], ["whitespace", "   "], ["number", 123], ["null", null], ["object", {}]];
    for (const [name, value] of shapes) {
      resetOwned();
      const target = (fixtures.owned[side] as { policy: Record<string, unknown> }).policy;
      if (name === "missing") delete target.version;
      else target.version = value;
      expect(() => observe(), `${side} ${name}`).toThrow("bound-view-version-missing");
    }
  });

  it("guard adds no version policy: any nonblank string version projects; compatibility stays upstream", () => {
    (fixtures.owned.source as { policy: { version: string } }).policy.version = "2.0.0";
    (fixtures.owned.target as { policy: { version: string } }).policy.version = "3.1.4";
    const view = observe();
    expect(view.source.version).toBe("2.0.0");
    expect(view.target.version).toBe("3.1.4");
  });
});
