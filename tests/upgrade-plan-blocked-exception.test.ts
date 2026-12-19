import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import { planFleetPolicyUpgrades, type FleetUpgradeCandidate } from "../src/upgrades.js";

const reminder = "A recorded exception also requires human review before a fleet upgrade PR.";

it.each(["failed", "pending", "different-target", "invalid"] as const)(
  "explains separate exception review for %s blocked rows only, preserving JSON", (cause) => {
    const directory = mkdtempSync(path.join(tmpdir(), "bootstrap-blocked-exception-"));
    try {
      const valid = { currentPolicy: "1.0.0", targetPolicy: "1.0.1" };
      const candidates: FleetUpgradeCandidate[] = [
        { repo: "example/a", repoClass: "service", ...valid,
          pilotOutcome: cause === "failed" ? "failed" : cause === "pending" ? "pending" : "passed" },
        { repo: "example/b", repoClass: "service", ...valid, exceptionId: "EX-B-NOT-FOR-REMINDER",
          ...(cause === "different-target" ? { targetPolicy: "1.0.2" } : {}),
          ...(cause === "invalid" ? { currentPolicy: "1.0.1" } : {}) },
        { repo: "example/c", repoClass: "service", ...valid,
          ...(cause === "different-target" ? { targetPolicy: "1.0.2" } : {}),
          ...(cause === "invalid" ? { currentPolicy: "1.0.1" } : {}) },
        { repo: "example/review", repoClass: "review", ...valid, pilotOutcome: "passed", exceptionId: "EX-REVIEW" }
      ];
      const input = path.join(directory, "inventory.json");
      writeFileSync(input, JSON.stringify(candidates));
      const args = ["--import", "tsx", "src/cli.ts", "upgrade-plan", "--input", input];
      const options = { encoding: "utf8" as const, timeout: 10000 };
      const json = execFileSync(process.execPath, [...args, "--json"], options);
      const expected = planFleetPolicyUpgrades(candidates);
      expect(json).toBe(`${JSON.stringify(expected, null, 2)}\n`);
      const human = execFileSync(process.execPath, args, options);
      expect(expected.find((entry) => entry.repo === "example/b")?.status).toBe("blocked");
      expect(expected.find((entry) => entry.repo === "example/c")?.status).toBe("blocked");
      expect(expected.find((entry) => entry.repo === "example/review")?.status).toBe("review-required");
      const lines = human.trimEnd().split("\n");
      expect(lines).toHaveLength(expected.length);
      for (const [index, entry] of expected.entries()) {
        const original = `- [${entry.status}] ${entry.repo} (${entry.repoClass}, ${entry.risk}, ${entry.role}): ${entry.reason}`;
        expect(lines[index]).toBe(original + (entry.status === "blocked" && entry.exceptionId ? ` ${reminder}` : ""));
      }
      expect(human.split(reminder)).toHaveLength(2);
      expect(human).not.toContain("EX-B-NOT-FOR-REMINDER");
      expect(json).not.toContain(reminder);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }
);
