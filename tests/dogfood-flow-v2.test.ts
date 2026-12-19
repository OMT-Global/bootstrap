import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";
import YAML from "yaml";

import { renderManagedFiles } from "../src/archetypes.js";
import { sha256 } from "../src/lib/hash.js";
import { projectLicensePolicy } from "../src/licensing.js";
import { normalizeManifest } from "../src/manifest.js";
import { flowPolicyDigest, loadResolvedFlowPolicy } from "../src/policy.js";
import { selectManagedFiles } from "../src/render.js";

// Synthetic version 2 Flow migration (#63). This suite reuses the EXISTING
// historical fixture tests/fixtures/dogfood/flow.bootstrap.yaml (version 1,
// OMT-Global/flow commit 669d095891a2fa2c9772735edf3e9cdf44c1214f) as the migration
// base and modifies only the necessary fields IN MEMORY (version 2, specification
// class, stable maturity, pinned Flow policy). No new manifest or fixture file is
// added. The local historical fixture prepends source attribution; this is
// not a claim of fixture licensing approval.
//
// Provenance / actual-data differences: the upstream version 2 manifest lives at
// OMT-Global/flow 8dd6cac1c33918ad5a538367cc4445d493e40087. The synthetic migration
// reproduces the upstream GOVERNANCE fields verified below (version, class,
// maturity, policy pin, managed paths, security opt-out, license template) but
// deliberately OMITS upstream-only operational fields (github.issueLabels,
// environments, ci.codeqlSetup/dependabot, merge-method flags, etc.). This is a
// focused normalization/binding/projection regression, NOT a claim of full
// upstream snapshot equality.
const historicalFixture = "tests/fixtures/dogfood/flow.bootstrap.yaml";

// Released Flow policy pin declared by the upstream version 2 manifest.
const releasedRef = "refs/tags/v1.0.1";
const releasedDigest = "52877f4225a192c6ac2250a7f289f479be83a923ce15152c517db77ab0d5249d";
const releasedBundlePath = "policies/public-repository-standard-v1.json";
// Verified local Bootstrap copy of the same released policy bundle (identical digest).
const localBundlePath = "policy/flow-public-standard.json";

const twoIssueForms = [
  ".github/ISSUE_TEMPLATE/implementation.yml",
  ".github/ISSUE_TEMPLATE/flow_blocker.yml"
];
const templateSha = "0a6aa4a08352ee287faa69276561dc15e1c8a0929c2b2db34a56c7663250271a";
const licenseApproval = "flow-issue-26:maintainer-approval-2026-07-15";
// Actual pinned Flow sidecar license record (flow 8dd6cac .bootstrap/managed-files.json
// "license") and the projected legal output digests, used for this test only.
const flowSidecarLicense = {
  mode: "spdx" as const,
  identifier: "MIT",
  contentSha256: "e512083a9d1748e3956b62c6d15e9e3e0f882b86c2f92c1e892ea3182287f052"
};
const expectedLicenseSha = "e512083a9d1748e3956b62c6d15e9e3e0f882b86c2f92c1e892ea3182287f052";
const expectedNoticesSha = "157fc9de03ffa00612aa8eca2d3ba2ba87cf6f2cbe8ba02a60eb5340ed210dba";

async function readHistorical(): Promise<any> {
  return YAML.parse(await readFile(historicalFixture, "utf8"));
}
// Modify only the necessary fields in memory to synthesize the version 2 migration.
function synthesizeV2(raw: any): any {
  return {
    ...raw,
    version: 2,
    project: { ...raw.project, maturity: "stable" },
    repo: { ...raw.repo, class: "specification" },
    policy: { flow: { ref: releasedRef, sha256: releasedDigest, bundlePath: releasedBundlePath } }
  };
}
function withoutPolicy(raw: any) {
  const { policy: _policy, ...unconfigured } = raw;
  return unconfigured;
}
function bindLocalPolicy(unconfigured: any) {
  return normalizeManifest({
    ...unconfigured,
    policy: { flow: { ref: releasedRef, sha256: releasedDigest, bundlePath: localBundlePath } }
  });
}
async function makeLegalRoot(): Promise<string> {
  const directory = await mkdtemp(path.join(os.tmpdir(), "bootstrap63-synth-"));
  await mkdir(path.join(directory, "legal"), { recursive: true });
  // Reuse existing Bootstrap template bytes as the Flow template (same SHA) and
  // the existing LICENSE; no new fixture files are copied into the repository.
  const templateBytes = await readFile("legal/mit-license.txt");
  await writeFile(path.join(directory, "legal/mit-license-template.txt"), templateBytes);
  await writeFile(path.join(directory, "LICENSE"), await readFile("LICENSE"));
  return directory;
}

describe("dogfood Flow version 2 synthetic migration (#63)", () => {
  it("synthesizes a version 2 specification/stable migration in memory and normalizes it", async () => {
    const historical = await readHistorical();
    // Actual historical (version 1) data: no class, maturity, or policy pin.
    expect(historical.version).toBe(1);
    expect(historical.repo.class).toBeUndefined();
    expect(historical.project.maturity).toBeUndefined();
    expect(historical.policy).toBeUndefined();

    const synthetic = synthesizeV2(historical);
    expect(synthetic.version).toBe(2);
    expect(synthetic.repo.class).toBe("specification");
    expect(synthetic.project.maturity).toBe("stable");
    expect(synthetic.policy.flow).toEqual({ ref: releasedRef, sha256: releasedDigest, bundlePath: releasedBundlePath });

    const manifest = normalizeManifest(withoutPolicy(synthetic));
    expect(manifest.repo.class).toBe("specification");
    expect(manifest.project.maturity).toBe("stable");
    expect(manifest.repo.managedPaths).toEqual(twoIssueForms);
    // Optional access (no cast): security docs are explicitly opted out.
    expect(manifest.repo.docs?.security).toBe(false);
    expect(manifest.license?.template.path).toBe("legal/mit-license-template.txt");
    expect(manifest.license?.template.sha256).toBe(templateSha);
    expect(manifest.license?.template.approval).toBe(licenseApproval);
    expect(manifest.license?.thirdPartyNotices).toEqual([]);
  });

  it("binds the pinned Flow policy offline without expanding artifact or legal ownership", async () => {
    const unconfigured = withoutPolicy(synthesizeV2(await readHistorical()));
    const before = normalizeManifest(unconfigured);
    const after = bindLocalPolicy(unconfigured);
    const { policy: _bp, ...beforeContract } = before;
    const { policy: _ap, ...afterContract } = after;
    expect(afterContract).toEqual(beforeContract);

    const beforeFiles = selectManagedFiles(before, renderManagedFiles(before));
    const afterFiles = selectManagedFiles(after, renderManagedFiles(after, await loadResolvedFlowPolicy(after, process.cwd())));
    expect(afterFiles.map((file) => file.path)).toEqual(beforeFiles.map((file) => file.path));
    const bindingChanges = ["project.bootstrap.yaml"];
    expect(afterFiles.filter((file) => !bindingChanges.includes(file.path)))
      .toEqual(beforeFiles.filter((file) => !bindingChanges.includes(file.path)));
    expect(after.license).toEqual(before.license);
    expect(after.repo.managedPaths).toEqual(twoIssueForms);
    expect(after.repo.docs?.security).toBe(false);

    const resolved = await loadResolvedFlowPolicy(after, process.cwd());
    expect(resolved.source).toMatchObject({ ref: releasedRef, sha256: releasedDigest });
    expect(resolved.policy).toMatchObject({ standard: "public-repository-standard", version: "1.0.0" });
    expect(flowPolicyDigest(resolved.policy)).toBe(releasedDigest);
    expect(resolved.policy.repositoryClasses).toHaveProperty("specification");
    expect(resolved.policy.maturityLevels).toHaveProperty("stable");
    // The declared upstream bundle path is the Flow path; the released digest
    // matches the verified local Bootstrap bundle offline.
    expect(synthesizeV2(await readHistorical()).policy.flow.bundlePath).toBe(releasedBundlePath);
    expect(flowPolicyDigest(JSON.parse(await readFile(localBundlePath, "utf8")))).toBe(releasedDigest);
  });

  it("projects the governed license and notices via projectLicensePolicy without writes", async () => {
    const manifest = normalizeManifest(withoutPolicy(synthesizeV2(await readHistorical())));
    const directory = await makeLegalRoot();
    try {
      const templateBytes = await readFile(path.join(directory, "legal/mit-license-template.txt"));
      expect(sha256(templateBytes)).toBe(templateSha);
      const expectedLicense = templateBytes.toString("utf8")
        .replaceAll("{{copyright_years}}", "2026")
        .replaceAll("{{copyright_holder}}", "OMT Global");
      expect(sha256(expectedLicense)).toBe(expectedLicenseSha);
      const licenseBytes = await readFile(path.join(directory, "LICENSE"));
      expect(licenseBytes).toEqual(Buffer.from(expectedLicense, "utf8"));
      expect(sha256(licenseBytes)).toBe(expectedLicenseSha);
      const beforeEntries = (await readdir(directory)).sort();

      const projection = await projectLicensePolicy(manifest, directory, undefined, [], flowSidecarLicense);
      expect(projection).toBeDefined();
      if (!projection) throw new Error("expected a license projection");
      const license = projection.files.find((file) => file.path === "LICENSE");
      const notices = projection.files.find((file) => file.path === "THIRD_PARTY_NOTICES.md");
      if (!license || !notices) throw new Error("expected LICENSE and THIRD_PARTY_NOTICES.md outputs");
      expect(license.contents).toBe(expectedLicense);
      expect(sha256(license.contents)).toBe(expectedLicenseSha);
      expect(sha256(notices.contents)).toBe(expectedNoticesSha);
      expect(projection.summary).toMatchObject({
        transitionRequired: false,
        classificationSource: "ownership-sidecar",
        afterMode: "spdx:MIT"
      });

      // Dry-run: the temporary root is untouched; cleanup happens in finally.
      expect((await readdir(directory)).sort()).toEqual(beforeEntries);
      expect(await readFile(path.join(directory, "LICENSE"))).toEqual(licenseBytes);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("rejects missing or mismatched ownership records with the legal hard stop", async () => {
    const manifest = normalizeManifest(withoutPolicy(synthesizeV2(await readHistorical())));
    const directory = await makeLegalRoot();
    try {
      // Missing ownership record: ungoverned transition -> legal hard stop.
      await expect(projectLicensePolicy(manifest, directory, undefined, [], undefined))
        .rejects.toThrow("PRS-LICENSE-TRANSITION-001");
      // Mismatched ownership record (wrong contentSha256): fail-closed hard stop.
      await expect(projectLicensePolicy(manifest, directory, undefined, [], {
        ...flowSidecarLicense,
        contentSha256: "0".repeat(64)
      })).rejects.toThrow("PRS-LICENSE-TRANSITION-001");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
