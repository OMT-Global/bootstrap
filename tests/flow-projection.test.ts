import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import YAML from "yaml";
import { sha256 } from "../src/lib/hash.js";
import { normalizeManifest } from "../src/manifest.js";
import { planRepo } from "../src/render.js";

// Output oracle: OMT-Global/flow@8dd6cac1c33918ad5a538367cc4445d493e40087.
// A synthetic migration of the existing v1 fixture, NOT a full snapshot of Flow v2.
const hashes = {
  ".bootstrap/managed-files.json": "ecb171469e8d1b08879c29435379f47b9e9598f572d5eb5cd693ea95496e47bf",
  ".github/ISSUE_TEMPLATE/flow_blocker.yml": "bda981825dd7dd683f239a8d6507bab5c722274c0089f00f2ad1cedafa957d3a",
  ".github/ISSUE_TEMPLATE/implementation.yml": "539e9d31f2c6b50dab9c25e8d8964d60ae2d750bf957fbca76cb5f3f96d572be",
  LICENSE: "e512083a9d1748e3956b62c6d15e9e3e0f882b86c2f92c1e892ea3182287f052",
  "THIRD_PARTY_NOTICES.md": "157fc9de03ffa00612aa8eca2d3ba2ba87cf6f2cbe8ba02a60eb5340ed210dba"
};

// planRepo raises plain Error, so distinguish the two paths by file and reason.
const changedForm = "Managed file .github/ISSUE_TEMPLATE/implementation.yml cannot be updated from mutable sidecar ownership alone";
const deletedForm = "Managed file .github/ISSUE_TEMPLATE/implementation.yml was deleted";

it("keeps Flow's four owned outputs and ownership record stable across v2 projection", async () => {
  const prior = YAML.parse(await readFile("tests/fixtures/dogfood/flow.bootstrap.yaml", "utf8"));
  const bundlePath = "policies/public-repository-standard-v1.json";
  const manifest = normalizeManifest({
    ...prior, version: 2,
    project: { ...prior.project, maturity: "stable" },
    repo: { ...prior.repo, class: "specification" },
    policy: { flow: {
      ref: "refs/tags/v1.0.1",
      sha256: "52877f4225a192c6ac2250a7f289f479be83a923ce15152c517db77ab0d5249d",
      bundlePath
    } }
  });
  const dir = await mkdtemp(path.join(os.tmpdir(), "flow-projection-"));
  try {
    await mkdir(path.join(dir, "legal"));
    await mkdir(path.join(dir, "policies"));
    await copyFile("legal/mit-license.txt", path.join(dir, "legal/mit-license-template.txt"));
    await copyFile("policy/flow-public-standard.json", path.join(dir, bundlePath));
    const first = await planRepo(manifest, dir);
    expect(first.files).toHaveLength(Object.keys(hashes).length);
    expect(Object.fromEntries(first.files.map(f => [f.path, sha256(f.contents)]))).toEqual(hashes);
    expect(first.changes.every(change => change.type === "create")).toBe(true);
    for (const file of first.files) {
      const dest = path.join(dir, file.path);
      await mkdir(path.dirname(dest), { recursive: true });
      await writeFile(dest, file.contents, { flag: "wx" });
    }
    const second = await planRepo(manifest, dir);
    expect(second.files).toEqual(first.files);
    expect(second.changes).toHaveLength(first.files.length);
    expect(second.changes.every(change => change.type === "unchanged")).toBe(true);

    const issueForm = path.join(dir, ".github/ISSUE_TEMPLATE/implementation.yml");
    await writeFile(issueForm, "changed locally\n");
    await expect(planRepo(manifest, dir)).rejects.toThrow(changedForm);
    expect(await readFile(issueForm, "utf8")).toBe("changed locally\n");
    await rm(issueForm);
    await expect(planRepo(manifest, dir)).rejects.toThrow(deletedForm);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
