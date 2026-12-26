import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it } from "vitest";
import { parse, stringify } from "yaml";

import { renderManagedFiles } from "../src/archetypes.js";
import { githubCapabilitySnapshotSchema, runConformance } from "../src/conformance.js";
import { sha256 } from "../src/lib/hash.js";
import { normalizeManifest, stringifyManifest } from "../src/manifest.js";
import { applyRepo, planRepo } from "../src/render.js";
import type { PolicyException } from "../src/types.js";

const directories: string[] = [];
const controls = [
  "code-scanning", "dependabot-alerts", "dependabot-security-updates", "dependency-graph",
  "private-vulnerability-reporting", "push-protection", "secret-scanning"
];
const validDefaultSetup = { state: "configured", languages: ["actions", "python"], githubHosted: true };
const scanningAvailabilityWaiver: PolicyException = {
  id: "synthetic-scanning-availability", policy: "github-capability", scope: "github.code-scanning",
  rationale: "Synthetic temporary provider-availability fixture.", approvedBy: "synthetic-independent-reviewer",
  issue: "#63", permanent: false, expiresAt: "2099-01-01"
};
// Preserves the read-only SBOM baseline; the paired CodeQL pins are now v4.39.5.
const reviewedSecurityWithReadOnlySbomSha256 = "c2aebf33b699d345d34b0eae4a8ad4e10728ee540fa469a67870bd936ebeff85";

function input(ci: Record<string, unknown> = {}) {
  return {
    project: { name: "codeql-mode", owner: "acme", visibility: "public", maturity: "stable" },
    repo: { class: "service" },
    archetype: { kind: "node-ts-service" },
    release: { enabled: false },
    ci: { codeqlLanguages: ["python"], ...ci }
  };
}

function capabilities(defaultSetup: unknown = validDefaultSetup, status = "supported") {
  return {
    schemaVersion: 1,
    observations: controls.map((control) => ({
      control, status: control === "code-scanning" ? status : "supported",
      evidence: "Synthetic authorized configuration, successful analysis coverage, and hosted execution observation.",
      remediation: "Restore verified configuration, successful coverage, and GitHub-hosted execution.",
      ...(control === "dependency-graph" ? { dependencyReviewEnabled: true } : {}),
      ...(control === "code-scanning" && defaultSetup !== undefined ? { defaultSetup } : {})
    }))
  };
}

async function fixture(ci: Record<string, unknown> = { codeqlSetup: "default", codeqlLanguages: ["actions", "python"] }, exceptions: PolicyException[] = []) {
  const directory = await mkdtemp(path.join(os.tmpdir(), "bootstrap-codeql-mode-"));
  directories.push(directory);
  const manifest = normalizeManifest({ ...input(ci), exceptions });
  await applyRepo(manifest, directory);
  const workflowPath = path.join(directory, ".github/workflows/security.yml");
  return { directory, manifest, workflowPath };
}

function securityFailures(report: Awaited<ReturnType<typeof runConformance>>) {
  return report.results.filter((entry) => entry.severity === "blocking" &&
    (entry.ruleId === "PRS-SECURITY-BASELINE-001" || entry.ruleId === "PRS-FORK-SAFETY-001" ||
      entry.ruleId === "PRS-SECURITY-CAPABILITY-001" || entry.ruleId === "PRS-GITHUB-CAPABILITY-001" ||
      entry.ruleId.includes("CODEQL")));
}

async function modifyWorkflow(fixtureValue: Awaited<ReturnType<typeof fixture>>, change: (workflow: any) => void) {
  const workflow = parse(await readFile(fixtureValue.workflowPath, "utf8"));
  change(workflow);
  await writeFile(fixtureValue.workflowPath, stringify(workflow));
}

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe("explicit CodeQL setup mode", () => {
  it("preserves absent-mode serialization and the advanced workflow with read-only SBOM and paired CodeQL pins", () => {
    const absent = normalizeManifest(input());
    const advanced = normalizeManifest(input({ codeqlSetup: "advanced" }));
    expect(parse(stringifyManifest(absent)).ci).not.toHaveProperty("codeqlSetup");
    expect(parse(stringifyManifest(advanced)).ci.codeqlSetup).toBe("advanced");
    const workflow = (manifest: typeof absent) => renderManagedFiles(manifest)
      .find((file) => file.path === ".github/workflows/security.yml")!.contents;
    expect(workflow(advanced)).toBe(workflow(absent));
    expect(sha256(workflow(absent))).toBe(reviewedSecurityWithReadOnlySbomSha256);
  });

  it("supports Actions coverage in both default and advanced modes while rejecting invalid modes", () => {
    const manifest = normalizeManifest(input({ codeqlSetup: "default", codeqlLanguages: ["actions", "python"] }));
    expect(manifest.ci.codeqlLanguages).toEqual(["actions", "python"]);
    expect(parse(stringifyManifest(manifest)).ci.codeqlSetup).toBe("default");
    expect(normalizeManifest(input({ codeqlLanguages: ["actions"] })).ci.codeqlLanguages).toEqual(["actions"]);
    expect(normalizeManifest(input({ codeqlSetup: "advanced", codeqlLanguages: ["actions"] })).ci.codeqlLanguages).toEqual(["actions"]);
    expect(() => normalizeManifest(input({ codeqlSetup: "disabled" }))).toThrow();
    expect(() => normalizeManifest(input({ codeqlSetup: "default", codeqlLanguages: [] }))).toThrow();
  });

  it("omits only the advanced CodeQL job while retaining activated read-only dependency review and trusted SBOM", async () => {
    const { workflowPath } = await fixture();
    const workflow = parse(await readFile(workflowPath, "utf8"));
    expect(Object.keys(workflow.jobs).sort()).toEqual(["dependency-review", "sbom"]);
    expect(workflow.permissions).toEqual({ contents: "read" });
    expect(workflow.on).toMatchObject({ pull_request: null, push: { branches: ["main"] } });
    expect(workflow.on.schedule).toHaveLength(1);
    expect(workflow.jobs["dependency-review"]).toMatchObject({
      if: "github.event_name == 'pull_request' && vars.DEPENDENCY_REVIEW_ENABLED == 'true'",
      "runs-on": "ubuntu-latest", permissions: { contents: "read", "pull-requests": "read" }
    });
    expect(workflow.jobs.sbom).toMatchObject({
      if: "github.event_name == 'push' || github.event_name == 'schedule'",
      "runs-on": "ubuntu-latest", permissions: { contents: "read" }
    });
    expect(workflow.jobs.sbom.steps.at(-1).with).toMatchObject({
      format: "spdx-json", "upload-release-assets": false
    });
  });

  it("passes default-mode security checks only with complete successful hosted analysis evidence", async () => {
    const f = await fixture();
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: capabilities() });
    expect(securityFailures(report)).toEqual([]);
    expect(report.results).toContainEqual(expect.objectContaining({ ruleId: "PRS-CODEQL-SETUP-001", severity: "pass" }));
    expect(report.results).toContainEqual(expect.objectContaining({ ruleId: "PRS-SECURITY-BASELINE-001", severity: "pass" }));
    expect(report.results).toContainEqual(expect.objectContaining({ ruleId: "PRS-FORK-SAFETY-001", severity: "pass" }));
  });

  it.each([
    ["missing proof", undefined, "supported", "unverified"],
    ["not configured", { ...validDefaultSetup, state: "not-configured" }, "supported", "misconfigured"],
    ["partial analyzed coverage", { ...validDefaultSetup, languages: ["python"] }, "supported", "misconfigured"],
    ["no analyzed coverage", { ...validDefaultSetup, languages: [] }, "supported", "misconfigured"],
    ["self-hosted execution", { ...validDefaultSetup, githubHosted: false }, "supported", "misconfigured"],
    ["failed scanning", validDefaultSetup, "misconfigured", "misconfigured"],
    ["unsupported scanning", validDefaultSetup, "unsupported", "misconfigured"]
  ])("blocks default setup with %s", async (_name, proof, status, classification) => {
    const f = await fixture();
    const snapshot = capabilities(proof, status);
    if (proof === undefined) delete (snapshot.observations.find((entry) => entry.control === "code-scanning") as any).defaultSetup;
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: snapshot });
    expect(securityFailures(report)).toContainEqual(expect.objectContaining({ severity: "blocking", classification }));
  });

  it.each(["unsupported", "misconfigured"])("preserves known scanning %s classification when proof is absent", async (status) => {
    const f = await fixture();
    const snapshot = capabilities();
    const scanning = snapshot.observations.find((entry) => entry.control === "code-scanning")!;
    scanning.status = status;
    delete scanning.defaultSetup;
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: snapshot });
    const modeResult = report.results.find((entry) => entry.evidence.some((line) => line.startsWith("CodeQL default setup:")));
    expect(modeResult).toMatchObject({ severity: "blocking", classification: "misconfigured" });
  });

  it("does not treat absent capability observations as default-setup proof", async () => {
    const f = await fixture();
    const report = await runConformance(f.manifest, f.directory);
    expect(securityFailures(report)).toContainEqual(expect.objectContaining({ severity: "blocking", classification: "unverified" }));
  });

  it("rejects configured default setup when advanced upload mode is selected", async () => {
    const f = await fixture({ codeqlSetup: "advanced" });
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: capabilities() });
    expect(securityFailures(report)).toContainEqual(expect.objectContaining({ severity: "blocking", classification: "misconfigured" }));
  });

  it.each([
    ["missing default replacement proof", { codeqlSetup: "default", codeqlLanguages: ["actions", "python"] }, false, "unverified"],
    ["configured default and advanced conflict", { codeqlSetup: "advanced" }, true, "misconfigured"]
  ] as const)("keeps %s blocking despite a valid capability-availability waiver", async (_name, ci, hasProof, classification) => {
    const f = await fixture(ci, [scanningAvailabilityWaiver]);
    const snapshot = capabilities();
    if (!hasProof) delete snapshot.observations.find((entry) => entry.control === "code-scanning")!.defaultSetup;
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: snapshot });
    const setupResult = report.results.find((entry) => entry.evidence.some((line) => line.startsWith("CodeQL")));
    expect(setupResult).toMatchObject({ ruleId: "PRS-CODEQL-SETUP-001", severity: "blocking", classification });
    expect(report.results.filter((entry) => entry.ruleId === "PRS-EXCEPTION-001")).toEqual([
      expect.objectContaining({ severity: "pass", classification: "conformant" })
    ]);
  });

  it("preserves legacy advanced scanning-availability waivers for unsupported providers", async () => {
    const f = await fixture({}, [scanningAvailabilityWaiver]);
    const snapshot = capabilities(validDefaultSetup, "unsupported");
    delete snapshot.observations.find((entry) => entry.control === "code-scanning")!.defaultSetup;
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: snapshot });
    expect(report.results).toContainEqual(expect.objectContaining({
      ruleId: "PRS-GITHUB-CAPABILITY-001", severity: "pass", classification: "waived",
      evidence: expect.arrayContaining(["approved exception synthetic-scanning-availability"])
    }));
    expect(securityFailures(report)).toEqual([]);
    expect(report.results.filter((entry) => entry.evidence.some((line) => line.startsWith("CodeQL")))).toEqual([]);
  });

  it("keeps legacy advanced conformance compatible with snapshots predating the new proof object", async () => {
    const f = await fixture({});
    const observations = capabilities();
    delete (observations.observations.find((entry) => entry.control === "code-scanning") as any).defaultSetup;
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: observations });
    expect(securityFailures(report)).toEqual([]);
  });

  it.each([
    ["unexpected CodeQL job", (workflow: any) => { workflow.jobs.codeql = structuredClone(workflow.jobs.sbom); }],
    ["writable fork token", (workflow: any) => { workflow.jobs["dependency-review"].permissions.contents = "write"; }],
    ["privileged fork SBOM", (workflow: any) => { workflow.jobs.sbom.if = "github.event_name == 'pull_request'"; }],
    ["self-hosted SBOM", (workflow: any) => { workflow.jobs.sbom["runs-on"] = ["self-hosted", "linux"]; }],
    ["disabled SBOM upload", (workflow: any) => { workflow.jobs.sbom.steps.at(-1).with["upload-artifact"] = false; }],
    ["unreadable SBOM contents", (workflow: any) => { workflow.jobs.sbom.permissions = { contents: "none" }; }],
    ["unnecessary SBOM write permission", (workflow: any) => { workflow.jobs.sbom.permissions = { contents: "write" }; }]
  ])("continues blocking %s in default mode", async (_name, change) => {
    const f = await fixture();
    await modifyWorkflow(f, change as (workflow: any) => void);
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: capabilities() });
    expect(securityFailures(report).length).toBeGreaterThan(0);
  });

  it("keeps private reporting and dependency configuration required in default mode", async () => {
    const f = await fixture();
    await writeFile(path.join(f.directory, "SECURITY.md"), "# No private reporting route\n");
    await rm(path.join(f.directory, ".github/dependabot.yml"));
    const report = await runConformance(f.manifest, f.directory, { githubCapabilities: capabilities() });
    const evidence = securityFailures(report).flatMap((entry) => entry.evidence).join("\n");
    expect(evidence).toContain("private vulnerability reporting route");
    expect(evidence).toContain("Dependabot");
  });

  it("limits the strict default-setup observation to the code-scanning control", () => {
    expect(() => githubCapabilitySnapshotSchema.parse({ schemaVersion: 1, observations: [{
      control: "push-protection", status: "supported", evidence: "enabled", remediation: "Keep enabled.", defaultSetup: validDefaultSetup
    }] })).toThrow();
    expect(() => githubCapabilitySnapshotSchema.parse(capabilities({ ...validDefaultSetup, extra: "ignored" }))).toThrow();
    expect(() => githubCapabilitySnapshotSchema.parse(capabilities({ ...validDefaultSetup, languages: ["unrecognized-language"] }))).toThrow();
  });
});


describe("advanced Actions projection", () => {
  const languages = ["python", "rust", "actions"];
  it("projects omitted and explicit advanced identically, once per language on the explicit hosted image", () => {
    const omitted = normalizeManifest(input({ codeqlLanguages: languages, githubHostedImage: "ubuntu-24.04" }));
    const explicit = normalizeManifest(input({ codeqlSetup: "advanced", codeqlLanguages: languages, githubHostedImage: "ubuntu-24.04" }));
    const workflow = (m: typeof omitted) => renderManagedFiles(m).find(f => f.path === ".github/workflows/security.yml")!.contents;
    expect(workflow(omitted)).toBe(workflow(explicit));
    expect(parse(stringifyManifest(omitted)).ci).not.toHaveProperty("codeqlSetup");
    expect(parse(stringifyManifest(explicit)).ci.codeqlSetup).toBe("advanced");
    const jobs = parse(workflow(omitted)).jobs;
    expect(jobs.codeql.strategy.matrix.include).toEqual(languages.map(language => ({ language, "build-mode": "none", runner: "ubuntu-24.04" })));
    expect(new Set(jobs.codeql.strategy.matrix.include.map((r: any) => r.language)).size).toBe(3);
    expect(jobs.codeql.steps.find((s: any) => s.uses.startsWith("github/codeql-action/analyze@")).with.category).toBe("/language:${{ matrix.language }}");
    expect(jobs.codeql.steps.filter((s: any) => s.uses.startsWith("github/codeql-action/")).map((s: any) => s.uses.split("@")[1])).toEqual(["915412ff23e8b7659517e607487dbeae018f2934", "915412ff23e8b7659517e607487dbeae018f2934"]);
    expect(jobs.codeql.if).toBe("github.event_name == 'push' || github.event_name == 'schedule'");
    expect(jobs.sbom["runs-on"]).toBe("ubuntu-24.04");
  });
  it.each([undefined, "advanced"])("round trips mixed generation and second-pass planning with mode %s", async mode => {
    const ci = { codeqlLanguages: languages, githubHostedImage: "ubuntu-24.04", ...(mode ? { codeqlSetup: mode } : {}) };
    const f = await fixture(ci);
    const roundtrip = normalizeManifest(parse(stringifyManifest(f.manifest)));
    expect(roundtrip).toEqual(f.manifest);
    const first = await planRepo(roundtrip, f.directory);
    expect(first.changes.every(c => c.type === "unchanged")).toBe(true);
    await applyRepo(roundtrip, f.directory);
    expect(await planRepo(roundtrip, f.directory)).toEqual(first);
    const snapshot = capabilities(); delete snapshot.observations.find(o => o.control === "code-scanning")!.defaultSetup;
    expect(securityFailures(await runConformance(roundtrip, f.directory, { githubCapabilities: snapshot }))).toEqual([]);
    expect(securityFailures(await runConformance(roundtrip, f.directory, { githubCapabilities: capabilities() }))).toContainEqual(expect.objectContaining({ severity: "blocking", classification: "misconfigured" }));
  });
  it.each([undefined, "advanced", "default"])("rejects duplicate Actions and other languages in mode %s", mode => {
    for (const duplicate of [["actions", "actions"], ["python", "rust", "python"]]) {
      expect(() => normalizeManifest(input({ codeqlLanguages: duplicate, ...(mode ? { codeqlSetup: mode } : {}) }))).toThrow(/duplicate/i);
    }
  });
  it.each([
    ["duplicate row", (w: any) => w.jobs.codeql.strategy.matrix.include.push(w.jobs.codeql.strategy.matrix.include[2])],
    ["wrong Actions build mode", (w: any) => { w.jobs.codeql.strategy.matrix.include[2]["build-mode"] = "autobuild"; }],
    ["shared category", (w: any) => { w.jobs.codeql.steps.at(-1).with.category = "/language:python"; }],
    ["untrusted CodeQL event", (w: any) => { w.jobs.codeql.if = "github.event_name == 'pull_request'"; }],
    ["fork write", (w: any) => { w.jobs["dependency-review"].permissions.contents = "write"; }],
    ["disabled SBOM", (w: any) => { w.jobs.sbom.steps.at(-1).with["upload-artifact"] = false; }]
  ])("blocks %s in mixed advanced mode", async (_name, mutate) => {
    const f = await fixture({ codeqlSetup: "advanced", codeqlLanguages: languages, githubHostedImage: "ubuntu-24.04" });
    await modifyWorkflow(f, mutate as (w: any) => void);
    const snapshot = capabilities(); delete snapshot.observations.find(o => o.control === "code-scanning")!.defaultSetup;
    expect(securityFailures(await runConformance(f.manifest, f.directory, { githubCapabilities: snapshot })).length).toBeGreaterThan(0);
  });
});
