import { createHash } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import YAML from "yaml";
import { generateProvenanceSigningKeyPair } from "../src/provenance.js";
const state = vi.hoisted(() => ({ capture: {} as object, snapshot: {} as object, bytes: Buffer.alloc(0), changed: false, head: "a".repeat(40) }));
vi.mock("../src/upgrade-generator.js", () => ({ generatorSnapshot(value: object) {
  if (value !== state.capture) throw new Error("unowned generator"); return state.snapshot;
} }));
vi.mock("../src/upgrade-git.js", () => ({ copySnapshotFiles(value: object) {
  if (value !== state.snapshot) throw new Error("unowned snapshot");
  return [{ path: "project.bootstrap.yaml", mode: "100644", bytes: Buffer.from(state.bytes) }];
} }));
vi.mock("../src/upgrade-public-read.js", async (original) => ({
  ...await original<typeof import("../src/upgrade-public-read.js")>(),
  publicRepository: vi.fn(async () => ({ repository: "OMT-Global/bootstrap", id: 1194768990, defaultBranch: "main" })),
  publicHead: vi.fn(async () => state.head),
  readPublicFile: vi.fn(async () => ({ mode: "100644", sha256: state.changed ? "f".repeat(64) : createHash("sha256").update(state.bytes).digest("hex") }))
}));
import { normalizeManifest, stringifyManifest } from "../src/manifest.js";
import { captureRuntimePolicy, missingRuntimeConfiguration, parseRuntimePolicyProjection, parseUpgradeRuntimeRequest, readRuntimePolicy, type RuntimePolicy } from "../src/upgrade-runtime-policy.js";
import type { PublicGeneratorCapture } from "../src/upgrade-generator.js";

function projection() {
  return { schemaVersion: 1, organization: "OMT-Global", repositories: [{ repository: "OMT-Global/a", id: 1 }],
    governance: { repository: "OMT-Global/bootstrap", id: 1194768990, issue: 62 },
    actors: [{ id: 42, login: "operator", roles: ["cohort", "pilot", "exception", "major"] }] };
}
const manifestIdentity = {
  project: { name: "bootstrap", owner: "OMT-Global", visibility: "public" as const },
  archetype: { kind: "generic-empty" as const }
};
beforeEach(() => {
  state.capture = { sourceCommit: "a".repeat(40), tree: "b".repeat(40), sourceSha256: "c".repeat(64) };
  state.snapshot = { baseCommit: "a".repeat(40), tree: "b".repeat(40), sourceSha256: "c".repeat(64) };
  state.bytes = Buffer.from(JSON.stringify({ fleetRuntime: projection() })); state.changed = false; state.head = "a".repeat(40);
});
describe("owned runtime policy", () => {
  it("requires a genuine generator, matching public current source and owned policy handle", async () => {
    const handle = await captureRuntimePolicy(state.capture as PublicGeneratorCapture);
    expect(readRuntimePolicy(handle).projection.organization).toBe("OMT-Global");
    expect(() => readRuntimePolicy({ ...handle })).toThrow("unowned-runtime-policy");
    await expect(captureRuntimePolicy({ ...state.capture } as PublicGeneratorCapture)).rejects.toThrow("unowned generator");
    expect(missingRuntimeConfiguration(handle, { repository: "OMT-Global/a", repositoryId: 1 })).toEqual(["authorized-signer-unconfigured", "native-review-profile-unconfigured", "publication-app-unconfigured", "attempt-directory-unconfigured", "native-provenance-unconfigured"]);
  });
  it.each(["changed source", "stale generator"])("rejects %s", async (kind) => {
    if (kind === "changed source") state.changed = true; else state.head = "d".repeat(40);
    await expect(captureRuntimePolicy(state.capture as PublicGeneratorCapture)).rejects.toThrow();
  });
  it("retains cancellation of its original owner", async () => {
    const controller = new AbortController();
    const handle = await captureRuntimePolicy(state.capture as PublicGeneratorCapture, { signal: controller.signal }); controller.abort();
    expect(() => readRuntimePolicy(handle)).toThrow();
  });
  it.each(["missing", "duplicate YAML", "unknown setting"])("refuses %s configuration", async (kind) => {
    if (kind === "missing") state.bytes = Buffer.from("project: {}\n");
    if (kind === "duplicate YAML") state.bytes = Buffer.from("fleetRuntime: {}\nfleetRuntime: {}\n");
    if (kind === "unknown setting") state.bytes = Buffer.from(JSON.stringify({ fleetRuntime: { ...projection(), token: "forbidden" } }));
    await expect(captureRuntimePolicy(state.capture as PublicGeneratorCapture)).rejects.toThrow();
  });
});
describe("bounded projections and request claims", () => {
  it("round-trips the optional fleet configuration without granting runtime authority", () => {
    const fleetRuntime = {
      ...projection(),
      signing: { principal: "fixture-signer", publicKey: "ssh-ed25519 AA==", keyReference: "fixture-signing-key" },
      review: { profile: "fleet-native-sol-high-v1", authorSession: "fixture-author", reviewerPrincipal: "fixture-reviewer" },
      app: { appId: 61, installationId: 62, keyReference: "fixture-app-key", profile: "fleet-workflow-publication-v1" },
      attemptDirectory: "/fixture/attempts"
    };
    const absent = normalizeManifest(manifestIdentity);
    expect(absent).not.toHaveProperty("fleetRuntime");
    expect(YAML.parse(stringifyManifest(absent))).not.toHaveProperty("fleetRuntime");
    const manifest = normalizeManifest({ ...manifestIdentity, fleetRuntime } as Parameters<typeof normalizeManifest>[0]);
    const roundTrip = normalizeManifest(YAML.parse(stringifyManifest(manifest)));
    expect(roundTrip.unknownSettings).toEqual([]);
    expect(roundTrip.fleetRuntime).toEqual(fleetRuntime);
    expect(() => readRuntimePolicy(roundTrip.fleetRuntime as unknown as RuntimePolicy)).toThrow("unowned-runtime-policy");
  });

  function withNativeProvenance() {
    const publisher = { workloadId: "native-publisher", workflowId: 42, workflowSha: "d".repeat(40), appId: 43, installationId: 44, actorId: 45 };
    return { ...projection(), review: { profile: "fleet-native-sol-high-v1", authorSession: "author", reviewerPrincipal: "reviewer" },
      app: { appId: 80, installationId: 81, keyReference: "fleet-app", profile: "fleet-publication-v1" },
      provenance: { contractId: "fleet-native-prepublication-v1", targets: [{ repository: "OMT-Global/a", id: 1, publisher,
        policy: { ref: "refs/tags/v1.2.3", commit: "a".repeat(40), sha256: "b".repeat(64), canonicalization: "legacy" } }],
        nativeSigner: { principal: "native-signer", keyReference: "native-key", trustedPublicKeys: [generateProvenanceSigningKeyPair().publicKey] },
        privateCapture: { requirement: "required", admissionDomain: "bootstrap-fleet-native-capture-admission",
          configurationId: "configuration", categoryPolicyId: "summary-v1" },
        artifact: { transport: "github-actions-artifact-v1", namespace: "provenance/runs" }, reviewer: { principal: "reviewer", login: "native-reviewer" } } };
  }
  it("retains the native contract only from the owned controller policy", async () => {
    const policy = withNativeProvenance();
    state.bytes = Buffer.from(JSON.stringify({ fleetRuntime: policy }));
    const handle = await captureRuntimePolicy(state.capture as PublicGeneratorCapture);
    policy.provenance.targets[0]!.publisher.appId = 99;
    expect(readRuntimePolicy(handle).projection.provenance?.targets[0]?.publisher.appId).toBe(43);
    expect(Object.isFrozen(readRuntimePolicy(handle).projection.provenance?.targets[0]?.policy)).toBe(true);
    expect(missingRuntimeConfiguration(handle, { repository: "OMT-Global/a", repositoryId: 1 })).not.toContain("native-provenance-unconfigured");
    const manifest = normalizeManifest({ ...manifestIdentity, fleetRuntime: withNativeProvenance() } as Parameters<typeof normalizeManifest>[0]);
    expect(normalizeManifest(YAML.parse(stringifyManifest(manifest))).fleetRuntime).toEqual(manifest.fleetRuntime);
  });
  it("reports missing native provenance for the selected repository in a multi-repository policy", async () => {
    const policy = withNativeProvenance();
    policy.repositories.push({ repository: "OMT-Global/b", id: 2 });
    state.bytes = Buffer.from(JSON.stringify({ fleetRuntime: policy }));
    const handle = await captureRuntimePolicy(state.capture as PublicGeneratorCapture);
    expect(missingRuntimeConfiguration(handle, { repository: "OMT-Global/a", repositoryId: 1 })).not.toContain("native-provenance-unconfigured");
    expect(missingRuntimeConfiguration(handle, { repository: "OMT-Global/b", repositoryId: 2 })).toContain("native-provenance-unconfigured");
  });
  it.each(["off", "unknown target", "duplicate target", "wrong reviewer", "shared App", "shared installation", "duplicate key", "private JWK", "unknown transport"])("refuses native policy %s", (kind) => {
    const value = withNativeProvenance();
    const { privateCapture, targets, reviewer, nativeSigner, artifact } = value.provenance;
    if (kind === "off") privateCapture.requirement = "off";
    if (kind === "unknown target") targets[0]!.id = 999;
    if (kind === "duplicate target") targets.push(targets[0]!);
    if (kind === "wrong reviewer") reviewer.principal = "elsewhere";
    if (kind === "shared App") targets[0]!.publisher.appId = value.app.appId;
    if (kind === "shared installation") targets[0]!.publisher.installationId = value.app.installationId;
    if (kind === "duplicate key") nativeSigner.trustedPublicKeys.push(nativeSigner.trustedPublicKeys[0]!);
    if (kind === "private JWK") nativeSigner.trustedPublicKeys[0] = generateProvenanceSigningKeyPair().privateKey;
    if (kind === "unknown transport") artifact.transport = "arbitrary";
    expect(() => parseRuntimePolicyProjection(value)).toThrow();
    expect(() => normalizeManifest({ ...manifestIdentity, fleetRuntime: value } as Parameters<typeof normalizeManifest>[0])).toThrow();
  });
  it.each(["duplicate id", "duplicate name", "duplicate actor", "duplicate role"])("rejects %s", (kind) => {
    const value = projection();
    if (kind === "duplicate id") value.repositories.push({ id: 1, repository: "OMT-Global/b" });
    if (kind === "duplicate name") value.repositories.push({ id: 2, repository: "omt-global/A" });
    if (kind === "duplicate actor") value.actors.push({ ...value.actors[0]! });
    if (kind === "duplicate role") value.actors[0]!.roles.push("cohort");
    expect(() => parseRuntimePolicyProjection(value)).toThrow();
    expect(() => normalizeManifest({ ...manifestIdentity, fleetRuntime: value } as Parameters<typeof normalizeManifest>[0])).toThrow();
  });

  it("rejects a nested secret field in both manifest and runtime projection parsing", () => {
    const fleetRuntime = { ...projection(), actors: [{ ...projection().actors[0], token: "forbidden" }] };
    expect(() => parseRuntimePolicyProjection(fleetRuntime)).toThrow();
    expect(() => normalizeManifest({ ...manifestIdentity, fleetRuntime } as Parameters<typeof normalizeManifest>[0])).toThrow();
  });
  it("rejects executable/token/URL overrides and keeps caller objects separate", () => {
    const value = { repository: "OMT-Global/a", repositoryId: 1, originalRoot: "/fixture/target", generatorRoot: "/fixture/generator",
      generatorCommit: "a".repeat(40), target: { ref: "b".repeat(40), sha256: "c".repeat(64) } };
    const parsed = parseUpgradeRuntimeRequest(value); value.target.sha256 = "d".repeat(64);
    expect(parsed.target.sha256).toBe("c".repeat(64)); expect(Object.isFrozen(parsed.target)).toBe(true);
    for (const extra of [{ command: "sh" }, { token: "forbidden" }, { origin: "https://elsewhere.invalid" }]) {
      expect(() => parseUpgradeRuntimeRequest({ ...value, ...extra })).toThrow();
    }
  });
});
