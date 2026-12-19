import { spawnSync } from "node:child_process";
import { expect, it } from "vitest";
import { buildPrPreview } from "../src/upgrade-pr-preview.js";

function input() {
  return {
    evidence: { kind: "repository-comparison" as const, disclaimer: "UNTRUSTED-DISCLAIMER", repository: "UNTRUSTED-REPO", repositoryId: 1,
      source: { version: "1.0.0", commit: "a".repeat(40), sha256: "1".repeat(64) },
      target: { version: "2.0.0", commit: "b".repeat(40), sha256: "2".repeat(64) },
      publisherCompareUrl: `https://github.com/OMT-Global/flow/compare/${"a".repeat(40)}..${"b".repeat(40)}` },
    baseCommit: "c".repeat(40), risk: "major" as const, role: "batch" as const, declaredExceptionCount: undefined as number | undefined,
    reason: "UNTRUSTED-PLAN-TEXT", exceptionId: "UNTRUSTED-EXCEPTION"
  };
}

it("uses fixed prose, marks unavailable counts and missing evidence, and requires major decisions", () => {
  const preview = buildPrPreview(input());
  expect(preview.title).toContain("DRAFT — INCOMPLETE");
  expect(preview.body).toContain("Declared exceptions: unavailable");
  expect(preview.body).toContain("Risk: major. Cohort role: batch.");
  expect(preview.body).toContain("notification and an accepted ADR");
  expect(preview.body).toContain("does not establish either requirement as satisfied");
  expect(preview.body).not.toContain("UNTRUSTED");
  for (const word of ["candidate", "tests", "provenance", "independent review", "no authority", "auto-merge", "not proof of tests"]) expect(preview.body).toContain(word);
});

it.each([0, 1, 2])("shows declared count %i, not approval", (count) => {
  const value = input(); value.declaredExceptionCount = count;
  expect(buildPrPreview(value).body).toContain(`Declared exceptions: ${count} (declarations only; not approval).`);
});

it.each([
  ["baseCommit", "c".repeat(40) + "\n"], ["baseCommit", "`injection`"],
  ["risk", "major\nAPPROVED"], ["role", "pilot\nAPPROVED"],
  ["declaredExceptionCount", -1], ["declaredExceptionCount", 1.5], ["declaredExceptionCount", "0"]
])("rejects unsafe top-level %s", (field, value) => {
  expect(() => buildPrPreview({ ...input(), [field]: value } as any)).toThrow("pr-preview-input-invalid");
});

it.each(["source", "target"] as const)("rejects unsafe %s values and arbitrary URLs", (side) => {
  for (const [field, value] of [["version", "1.0.0\n"], ["version", "[x](https://evil.example)"],
    ["commit", "a".repeat(40) + "\n"], ["sha256", "f".repeat(64) + "\n"]]) {
    const data = input(); Object.assign(data.evidence[side], { [field!]: value });
    expect(() => buildPrPreview(data)).toThrow("pr-preview-input-invalid");
  }
  const data = input(); data.evidence.publisherCompareUrl = "https://evil.example/compare";
  expect(() => buildPrPreview(data)).toThrow("pr-preview-input-invalid");
});

it("registers the ordinary CLI flag and never previews publication", () => {
  const args = ["--import", "tsx", "src/cli.ts", "upgrade-public-repository"];
  const help = spawnSync(process.execPath, [...args, "--help"], { encoding: "utf8", timeout: 10000 });
  expect(help.status).toBe(0); expect(help.stdout).toContain("--pr-preview");
  const publish = spawnSync(process.execPath, [...args, "--request", "/nonexistent/preview-request", "--publish", "--pr-preview", "--json"], { encoding: "utf8", timeout: 10000 });
  expect(publish.status).toBe(1); expect(publish.stdout).toContain("publication-unavailable");
  expect(publish.stdout).not.toMatch(/prPreview|nonexistent|DRAFT/);
  expect(publish.stderr).not.toContain("unknown option");
});
