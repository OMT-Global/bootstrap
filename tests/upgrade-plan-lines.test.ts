import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { planFleetPolicyUpgrades, type FleetUpgradeCandidate } from "../src/upgrades.js";

it("keeps each manual upgrade decision on one line without changing the inventory or JSON plan", () => {
  const dir = mkdtempSync(join(tmpdir(), "upgrade-plan-lines-"));
  try {
    const input = join(dir, "inventory.json");
    const version = { currentPolicy: "1.0.0", targetPolicy: "1.0.1" };
    const repoClass = "service\r\nregional\u2028group";
    const candidates: FleetUpgradeCandidate[] = [
      { ...version, repo: "example/a\nteam", repoClass, pilotOutcome: "failed" },
      { ...version, repo: "example/b\tunit\u0085east\u2029test", repoClass, exceptionId: "EX-DO-NOT-PRINT" },
      { ...version, repo: "example/café", repoClass: "tool", pilotOutcome: "passed" }
    ];
    const raw = JSON.stringify(candidates);
    writeFileSync(input, raw);
    const args = ["--import", "tsx", "src/cli.ts", "upgrade-plan", "--input", input];
    const run = (...extra: string[]) => execFileSync(process.execPath, [...args, ...extra], { encoding: "utf8", timeout: 10000 });
    const expected = planFleetPolicyUpgrades(candidates);
    const text = run();
    expect(run("--json")).toBe(JSON.stringify(expected, null, 2) + "\n");
    expect(readFileSync(input, "utf8")).toBe(raw);
    expect(text.split("\n")).toHaveLength(4);
    expect(text).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029]/);
    const [pilot, batch, other, end] = text.split("\n");
    expect(pilot).toContain("[blocked] example/a\\u000ateam");
    expect(pilot).toContain("service\\u000d\\u000aregional\\u2028group pilot failed");
    expect(batch).toContain("[blocked] example/b\\u0009unit\\u0085east\\u2029test");
    expect(batch).toContain("requires human review");
    expect(text).not.toContain("EX-DO-NOT-PRINT");
    expect(other).toBe("- [eligible] example/café (tool, patch, pilot): " + expected[2]!.reason);
    expect(end).toBe("");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 30000);
