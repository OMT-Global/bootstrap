import { execFileSync, spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));

it("qualifies the installed fleet read command and process boundaries", () => {
  execFileSync(process.execPath, ["scripts/ci/build-fleet-read-worker.mjs"], { cwd: root });
  const run = spawnSync("python3", ["-I", "-S", "-B", "-m", "unittest", "discover", "-v", "-s", "tests/fleet"], {
    cwd: root, encoding: "utf8", timeout: 90_000,
    env: { ...process.env, BOOTSTRAP_TEST_FLEET_WORKER: join(root, "dist/fleet-read-worker.cjs") }
  });
  expect(run.error).toBeUndefined();
  expect(run.stderr).toContain("test_role_inputs_come_from_their_respective_authorities");
  expect(run.status, run.stderr).toBe(0);
}, 100_000);
