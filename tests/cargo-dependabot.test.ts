import { expect, it } from "vitest";
import { parse } from "yaml";

import { renderManagedFiles } from "../src/archetypes.js";
import { normalizeManifest } from "../src/manifest.js";

it("groups Cargo minor and patch updates without grouping GitHub Actions", () => {
  const manifest = normalizeManifest({
    project: { name: "cargo-policy", owner: "acme" },
    archetype: { kind: "generic-empty" },
    ci: {
      dependabot: {
        enabled: true,
        versionUpdates: true,
        ecosystems: [
          { packageEcosystem: "cargo", directory: "/stage1", groupMinorAndPatch: true, ignoreMajorUpdates: true },
          { packageEcosystem: "github-actions", directory: "/", groupMinorAndPatch: false, ignoreMajorUpdates: true }
        ]
      }
    }
  });
  const file = renderManagedFiles(manifest).find((entry) => entry.path === ".github/dependabot.yml");
  const shared = {
    schedule: { interval: "weekly" },
    ignore: [{ "dependency-name": "*", "update-types": ["version-update:semver-major"] }]
  };
  expect(parse(file?.contents ?? "")).toEqual({
    version: 2,
    updates: [
      {
        ...shared,
        "package-ecosystem": "cargo",
        directory: "/stage1",
        groups: { "cargo-minor-patch": { "update-types": ["minor", "patch"] } }
      },
      { ...shared, "package-ecosystem": "github-actions", directory: "/" }
    ]
  });
});
