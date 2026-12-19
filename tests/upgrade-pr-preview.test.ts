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

it.each(["source", "target"] as const)("accepts exact long canonical %s versions without unbounded titles", (side) => {
  for (const digits of [100, 101, 120, 255]) {
    const data = input();
    const value = `1.0.${"9".repeat(digits)}`;
    data.evidence[side].version = value;
    const preview = buildPrPreview(data);
    expect(preview.body).toContain(`${side === "source" ? "Source" : "Target"} policy: ${value};`);
    expect(preview.title.length).toBeLessThanOrEqual(256);
    if (digits === 255) expect(preview.title).toBe("DRAFT — INCOMPLETE policy upgrade (versions omitted; see body)");
    expect(preview.body).toContain(data.evidence[side].sha256);
    expect(preview.body).toContain(data.evidence.publisherCompareUrl);
  }
});

it("retains complete body versions through 1024 characters and explicitly omits larger tokens", () => {
  for (const length of [1024, 1025, 10000]) {
    const data = input();
    const value = `1.0.${"9".repeat(length - 4)}`;
    data.evidence.source.version = value;
    data.evidence.target.version = value;
    const preview = buildPrPreview(data);
    expect(preview.title).toBe("DRAFT — INCOMPLETE policy upgrade (versions omitted; see body)");
    expect(preview.body.length).toBeLessThan(4096);
    for (const label of ["Source", "Target"]) {
      expect(preview.body).toContain(`${label} policy: ${length <= 1024 ? value : "[version omitted: exceeds 1024 characters]"};`);
    }
    if (length > 1024) expect(preview.body).not.toContain(value);
    expect(preview.body).toContain(data.evidence.source.sha256);
    expect(preview.body).toContain(data.evidence.target.sha256);
    expect(preview.body).toContain(data.evidence.publisherCompareUrl);
  }
});

it.each(["source", "target"] as const)("rejects noncanonical or malicious long %s versions before omission", (side) => {
  const valid = `1.0.${"9".repeat(2000)}`;
  for (const value of [`1.0.0${"9".repeat(2000)}`, `${valid}\n`, `${valid}\r\n`, `${valid}\u2028`,
    ` ${valid}`, `${valid} `, `${valid}-rc.1`, `${valid}+build.1`, `${valid}[x](https://evil.example)`]) {
    const data = input(); data.evidence[side].version = value;
    expect(() => buildPrPreview(data)).toThrow("pr-preview-input-invalid");
  }
});

it("outlines the six template sections without asserting a completed template", () => {
  const preview = buildPrPreview(input());
  expect(preview.body.match(/^## .+$/gm)).toEqual([
    "## Summary", "## Governing Issue", "## Validation", "## Bootstrap Governance", "## Merge Automation", "## Notes"
  ]);
  expect(preview.body).toContain("Cohort record: unavailable.");
  expect(preview.body).toContain("Governing issue sufficiency is unverified.");
  expect(preview.body).toContain("material classification");
  expect(preview.body).toContain("decision evidence");
  expect(preview.body).not.toMatch(/\[[xX]\]|\b(?:closes|fixes|resolves)\b/i);
});

it("binds a safe supplied cohort record and stays bounded at maximum display sizes", () => {
  const data = input();
  data.evidence.source.version = `1.0.${"9".repeat(1020)}`;
  data.evidence.target.version = `2.0.${"9".repeat(1020)}`;
  data.declaredExceptionCount = Number.MAX_SAFE_INTEGER;
  const cohortDecision = { repository: `${"a".repeat(39)}/${"r".repeat(100)}`, issue: Number.MAX_SAFE_INTEGER, comment: Number.MAX_SAFE_INTEGER };
  const preview = buildPrPreview({ ...data, cohortDecision });
  expect(preview.body).toContain(`<https://github.com/${cohortDecision.repository}/issues/${cohortDecision.issue}#issuecomment-${cohortDecision.comment}>`);
  expect(preview.title.length).toBeLessThanOrEqual(256);
  expect(preview.body.length).toBeLessThan(4096);
  expect(preview.body).toContain(data.evidence.source.version);
  expect(preview.body).toContain(data.evidence.target.version);
  expect(preview.body).toContain("notification and an accepted ADR");
});

it.each(["a/.", "a/..", "../b", "a/b\n", "a//b", "a/b%0a", "a/b c", "a/b#x", "a/b>\n## Injected", `${"a".repeat(40)}/b`, `a/${"b".repeat(101)}`])(
  "rejects unsafe cohort repository %j", (repository) => {
    expect(() => buildPrPreview({ ...input(), cohortDecision: { repository, issue: 62, comment: 100 } })).toThrow("pr-preview-input-invalid");
  }
);
it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "62", null])("rejects unsafe cohort ID %j", (id) => {
  for (const field of ["issue", "comment"]) {
    const cohortDecision = { repository: "OMT-Global/bootstrap", issue: 62, comment: 100, [field]: id };
    expect(() => buildPrPreview({ ...input(), cohortDecision } as any)).toThrow("pr-preview-input-invalid");
  }
});
