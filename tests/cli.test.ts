import { execFile } from "node:child_process";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const tsx = new URL("../node_modules/.bin/tsx", import.meta.url).pathname;
const cli = new URL("../src/cli.ts", import.meta.url).pathname;

describe("source-release plan", () => {
  const plan = (directory: string) => execFileAsync(process.execPath, [
    "--import", "tsx", cli, "plan", "--manifest", "./project.bootstrap.yaml", "--target", "."
  ], { env: { PATH: directory, HOME: directory } });

  it("prints a static plan with no GitHub CLI on PATH", async () => {
    const directory = await mkdtemp(path.join(tmpdir(), "bootstrap-plan-no-gh-"));
    try {
      const { stdout } = await plan(directory);
      expect(stdout).toContain("GitHub plan is static because gh is unavailable or not authenticated");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it.skipIf(process.platform === "win32").each(["missing interpreter", "dangling symlink"])("reports a broken gh installation (%s)", async problem => {
    const directory = await mkdtemp(path.join(tmpdir(), "bootstrap-plan-broken-gh-"));
    try {
      const executable = path.join(directory, "gh");
      if (problem === "dangling symlink") await symlink("missing-gh", executable);
      else await writeFile(executable, "#!/nonexistent-bootstrap-test-interpreter\n", { mode: 0o755 });
      await expect(plan(directory)).rejects.toMatchObject({ code: 1, stderr: expect.stringContaining("ENOENT") });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

describe("fleet command transport", () => {
  it("reports an anonymous provider rate limit from the discovery CLI", async () => {
    const provider = new URL("./fixtures/fleet-discovery-rate-limit.mjs", import.meta.url).href;
    const attempt = await execFileAsync(process.execPath, [
      "--import", "tsx", "--import", provider, cli, "discover-public-fleet", "--org", "OMT-Global", "--json"
    ]).catch((error: { code: number; stdout: string; stderr: string }) => error);
    expect(attempt).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(attempt.stdout)).toMatchObject({
      status: "incomplete", failure: { code: "rate-limit", httpStatus: 403 }
    });
    expect(attempt.stdout).not.toContain("fabricated provider detail");
  });

  it.each([
    ["upgrade-public-repository", "--request", "/nonexistent/fixture"],
    ["observe-fleet-pilot-ci", "--request", "/nonexistent/fixture", "--merged-commit", "b".repeat(40)]
  ])("rejects caller credentials on the ordinary %s command", async (...command) => {
    const attempt = await execFileAsync(tsx, [cli, ...command, "--read-token-stdin", "--json"])
      .catch((error: { code: number; stdout: string; stderr: string }) => error);
    expect(attempt).toMatchObject({ code: 1, stdout: "" });
    expect(attempt.stderr).toContain("unknown option '--read-token-stdin'");
  });
});

describe("CLI help", () => {
  it("exposes a read-only observed inventory with explicit source selectors", async () => {
    const result = await execFileAsync(tsx, [cli, "inventory-public-fleet", "--help"]);
    expect(result.stdout).toContain("--target-ref");
    expect(result.stdout).toContain("--target-sha256");
    expect(result.stdout).toContain("--generator-root");
    expect(result.stdout).toContain("--generator-commit");
    expect(result.stdout).toContain("--json");
    expect(result.stdout).not.toContain("--apply");
    expect(result.stdout).not.toContain("--create-pr");
  });

  it("registers the governed planner and refuses publication before opening the request", async () => {
    const command = [cli, "upgrade-public-repository"];
    const help = await execFileAsync(tsx, [...command, "--help"]);
    expect(help.stdout).toContain("--request <path>");
    expect(help.stdout).toContain("Request publication (unavailable)");
    const attempt = await execFileAsync(tsx, [...command, "--request", "/nonexistent/fabricated-request", "--publish", "--json"])
      .catch((error: { code: number; stdout: string; stderr: string }) => error);
    expect(attempt).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(attempt.stdout)).toMatchObject({
      status: "blocked", authority: "none", publication: "unavailable", reason: "publication-unavailable"
    });
  });

  it("exposes --policy-evidence on the ordinary dry run and still blocks publication with no evidence", async () => {
    const command = [cli, "upgrade-public-repository"];
    const help = await execFileAsync(tsx, [...command, "--help"]);
    expect(help.stdout).toContain("--policy-evidence");
    const attempt = await execFileAsync(tsx, [...command, "--request", "/nonexistent/fabricated-request", "--policy-evidence", "--publish", "--json"])
      .catch((error: { code: number; stdout: string; stderr: string }) => error);
    expect(attempt).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(attempt.stdout)).toMatchObject({
      status: "blocked", authority: "none", publication: "unavailable", reason: "publication-unavailable"
    });
    expect(attempt.stdout).not.toContain("policyEvidence");
    expect(attempt.stdout).not.toContain("publisherCompareUrl");
    expect(attempt.stdout).not.toContain("compare");
  });

  it("registers the read-only pilot CI command and rejects an invalid SHA before reading the request", async () => {
    const command = [cli, "observe-fleet-pilot-ci"];
    const help = await execFileAsync(tsx, [...command, "--help"]);
    expect(help.stdout).toContain("--merged-commit <sha>");
    const attempt = await execFileAsync(tsx, [...command, "--request", "/nonexistent/fabricated-request", "--merged-commit", "a".repeat(39) + "\n", "--json"])
      .catch((error: { code: number; stdout: string; stderr: string }) => error);
    expect(attempt).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(attempt.stdout)).toMatchObject({ status: "blocked", reason: "merged-commit-invalid" });
  });

  it("describes configured webhook delivery", async () => {
    const [deliver, exceptions, conform] = await Promise.all([
      execFileAsync(tsx, [cli, "notifications", "deliver", "--help"]),
      execFileAsync(tsx, [cli, "notifications", "exceptions", "--help"]),
      execFileAsync(tsx, [cli, "conform", "--help"])
    ]);

    expect(deliver.stdout).toContain("configured webhook");
    expect(deliver.stdout).not.toContain("currently disabled");
    expect(exceptions.stdout).toContain("configured webhook");
    expect(exceptions.stdout).not.toContain("currently disabled");
    expect(conform.stdout).toContain("--github-capabilities");
  });
});
