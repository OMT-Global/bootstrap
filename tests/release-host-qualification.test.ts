import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import YAML from "yaml";

const root = new URL("../", import.meta.url);
const load = async (name: string) => YAML.parse(await readFile(new URL(`.github/workflows/${name}.yml`, root), "utf8"));
const qualification = await load("release-host-qualification");
const job = qualification.jobs.qualify;
const otherRunner = JSON.stringify([job["runs-on"] === "ubuntu-22.04" ? "ubuntu-24.04" : "ubuntu-22.04"]);
const step = (name: string) => job.steps.find((entry: { name?: string }) => entry.name === name);
const commit = "a".repeat(40), tree = "b".repeat(40);
const run = (script: string, env: NodeJS.ProcessEnv, cwd?: string) =>
  spawnSync("bash", ["-c", script], { cwd, env: { PATH: process.env.PATH, ...env }, encoding: "utf8" });

// Use the reviewed publisher verbatim so the successful fixture exercises the real contract.
const publisherSource = await readFile(new URL(".github/workflows/release-publish-reusable.yml", root), "utf8");
const fixturePublisher = () => YAML.parse(publisherSource);

function fixtureGit(cwd: string, ...args: string[]) {
  const result = spawnSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
    "-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null", ...args], { cwd, encoding: "utf8" });
  expect(result.status, result.stderr).toBe(0);
  return result.stdout.trim();
}

async function withPublisherFixture(options: {
  changePinned?: (publisher: ReturnType<typeof fixturePublisher>) => void;
  changeCallerRunner?: string;
  changeWorkspace?: (publisher: ReturnType<typeof fixturePublisher>) => void;
}, test: (fixture: { base: string; pin: string; caller: string; runtime: string }) => void) {
  const base = await mkdtemp(path.join(os.tmpdir(), "bootstrap-publisher-contract-"));
  try {
    const target = path.join(base, "release-target");
    const runtimeDir = path.join(base, ".bootstrap-release-runtime");
    const workflows = path.join(target, ".github", "workflows");
    await mkdir(workflows, { recursive: true });
    await mkdir(runtimeDir);
    fixtureGit(target, "init", "-q");
    fixtureGit(runtimeDir, "init", "-q");
    fixtureGit(runtimeDir, "commit", "-qm", "fixture runtime", "--allow-empty");
    const runtime = fixtureGit(runtimeDir, "rev-parse", "HEAD");
    await symlink(fileURLToPath(new URL("node_modules", root)), path.join(runtimeDir, "node_modules"), "dir");

    const reusable = path.join(workflows, "release-publish-reusable.yml");
    const pinned = fixturePublisher();
    options.changePinned?.(pinned);
    await writeFile(reusable, options.changePinned ? JSON.stringify(pinned) : publisherSource);
    fixtureGit(target, "add", ".");
    fixtureGit(target, "commit", "-qm", "fixture published reusable");
    const pin = fixtureGit(target, "rev-parse", "HEAD");

    const workspace = fixturePublisher();
    options.changeWorkspace?.(workspace);
    await writeFile(reusable, JSON.stringify(workspace));
    await writeFile(path.join(workflows, "release-host-qualification.yml"), JSON.stringify(qualification));
    const callerJob = { uses: "OMT-Global/bootstrap/.github/workflows/release-publish-reusable.yml@" + pin,
      with: { runs_on: options.changeCallerRunner } };
    await writeFile(path.join(workflows, "release-publish.yml"), JSON.stringify({ jobs: { publish: callerJob } }));
    fixtureGit(target, "add", ".");
    fixtureGit(target, "commit", "-qm", "fixture dispatch caller");
    const caller = fixtureGit(target, "rev-parse", "HEAD");
    fixtureGit(target, "checkout", "-q", "--detach", pin);
    test({ base, pin, caller, runtime });
  } finally { await rm(base, { recursive: true, force: true }); }
}

describe("release host qualification", () => {
  it("runs only on the Bootstrap default branch with read-only manual access", () => {
    expect(Object.keys(qualification.on)).toEqual(["workflow_dispatch"]);
    expect(qualification.permissions).toEqual({ contents: "read" });
    expect(job.permissions ?? qualification.permissions).toEqual({ contents: "read" });
    expect(job.if).toBe("github.repository == 'OMT-Global/bootstrap' && github.ref == 'refs/heads/main'");
    expect(job.environment).toBeUndefined();
    expect(step("Verify the configured publisher contract").env.PUBLISHER_RUNTIME).toBe("${{ vars.RELEASE_RUNTIME_COMMIT }}");
    const checkouts = job.steps.filter((entry: { uses?: string }) => entry.uses);
    expect(checkouts).toHaveLength(2);
    expect(checkouts.map((entry: { with: { path: string } }) => entry.with.path)).toEqual(["release-target", ".bootstrap-release-runtime"]);
    expect(checkouts.every((entry: { with: Record<string, unknown> }) => entry.with["persist-credentials"] === false)).toBe(true);
    expect(checkouts[0].with["fetch-depth"]).toBe(0);
    expect(checkouts[1].with.ref).toBe("${{ env.RUNTIME_COMMIT }}");
    expect(job.env.RUNTIME_COMMIT).toMatch(/^[a-f0-9]{40}$/);
    expect(step("Build reviewed verifier")["working-directory"]).toBe(".bootstrap-release-runtime");
  });

  it("checks immutable workflow blobs and reports the exact runtime even when the caller tree has a different reusable", async () => {
    await withPublisherFixture({ changeWorkspace: publisher => {
      publisher.on.workflow_call.inputs.runs_on.default = otherRunner;
    } }, ({ base, pin, caller, runtime }) => {
      const script = step("Verify the configured publisher contract").run;
      const result = run(script, { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toMatchObject({
        observation: "release-publisher-contract", caller, reusable: pin, runner: "ubuntu-latest", runtime,
        publish_environment_verified: false,
        caller_sha256: expect.stringMatching(/^[a-f0-9]{64}$/),
        reusable_sha256: expect.stringMatching(/^[a-f0-9]{64}$/),
      });
      expect(run(script, { GITHUB_SHA: caller, RUNTIME_COMMIT: commit }, base).stderr).toContain("contract mismatch: runtime");
    });
  });

  it("requires the visible publisher runtime to match the checked-out verifier", async () => {
    await withPublisherFixture({}, ({ base, caller, runtime }) => {
      for (const configured of ["", commit]) {
        const result = run(step("Verify the configured publisher contract").run,
          { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: configured }, base);
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain("contract mismatch: publisher runtime");
      }
    });
  });

  it.each(["command", "shell", "environment"])("refuses publisher selector drift: %s", async change => {
    await withPublisherFixture({ changePinned: publisher => {
      const selector = publisher.jobs.publish.steps[0];
      if (change === "command") selector.run += 'echo /different/tools >> "$GITHUB_PATH"\n';
      if (change === "shell") selector.shell = "sh";
      if (change === "environment") selector.env.EXTRA = "changed";
    } }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run,
        { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: reviewed publisher");
    });
  });

  it.each(["command", "shell", "environment"])("refuses publisher build drift: %s", async change => {
    await withPublisherFixture({ changePinned: publisher => {
      const build = publisher.jobs.publish.steps[3]!;
      if (change === "command") build.run = build.run!.replace("npm ci --ignore-scripts", "npm ci");
      if (change === "shell") Object.assign(build, { shell: "sh" });
      if (change === "environment") Object.assign(build.env!, { NODE_ENV: "production" });
    } }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run,
        { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: approved runtime build");
    });
  });

  it("refuses a different effective caller runner", async () => {
    await withPublisherFixture({ changeCallerRunner: otherRunner }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run, { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: effective runner");
    });
  });

  it("refuses a different pinned reusable runner even with a matching caller tree copy", async () => {
    await withPublisherFixture({ changePinned: publisher => {
      publisher.on.workflow_call.inputs.runs_on.default = otherRunner;
    } }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run, { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: effective runner");
    });
  });

  it("refuses a different pinned checkout action", async () => {
    await withPublisherFixture({ changePinned: publisher => {
      publisher.jobs.publish.steps[1]!.uses = "actions/checkout@" + commit;
    } }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run, { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: approved target checkout");
    });
  });

  it("refuses a pinned checkout of the same ref in a different repository", async () => {
    await withPublisherFixture({ changePinned: publisher => {
      Object.assign(publisher.jobs.publish.steps[1]!.with!, { repository: "example/unexpected" });
    } }, ({ base, caller, runtime }) => {
      const result = run(step("Verify the configured publisher contract").run, { GITHUB_SHA: caller, RUNTIME_COMMIT: runtime, PUBLISHER_RUNTIME: runtime }, base);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("contract mismatch: approved target checkout");
    });
  });

  it("requires two full Git object identities before checkout", () => {
    const script = step("Validate object identities").run;
    expect(run(script, { TARGET_COMMIT: commit, TARGET_TREE: tree }).status).toBe(0);
    for (const value of ["main", "", "f".repeat(41)]) {
      expect(run(script, { TARGET_COMMIT: value, TARGET_TREE: tree }).status).toBe(1);
      expect(run(script, { TARGET_COMMIT: commit, TARGET_TREE: value }).status).toBe(1);
    }
  });

  it("reports canonical tool paths and hashes, or refuses an incompatible interpreter", async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), "bootstrap-host-tools-"));
    try {
      const gh = path.join(await realpath(tmp), "gh");
      const bytes = Buffer.from("#!/bin/sh\nexit 1\n");
      await writeFile(gh, bytes, { mode: 0o755 });
      const result = run(step("Observe release host tools").run, {
        PATH: `${tmp}:${process.env.PATH}`, ImageOS: "fixture", ImageVersion: "1",
      });
      const version = run('python3 -I -S -c "import sys; print(sys.version_info >= (3, 12) and sys.implementation.name == \'cpython\')"', {});
      if (version.stdout.trim() !== "True") {
        expect(result.status).not.toBe(0);
        return;
      }
      expect(result.status, result.stderr).toBe(0);
      const { image, image_version, tools } = JSON.parse(result.stdout);
      expect([image, image_version]).toEqual(["fixture", "1"]);
      expect(tools.gh).toEqual({ path: gh, sha256: createHash("sha256").update(bytes).digest("hex") });
      expect(tools.python.path).toBe(await realpath(tools.python.path));
      expect(tools.python.sha256).toBe(createHash("sha256").update(await readFile(tools.python.path)).digest("hex"));
    } finally { await rm(tmp, { recursive: true, force: true }); }
  });

  it("reads the target as data, checks both identities, and rejects a redirected checkout", async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), "bootstrap-host-probe-"));
    try {
      const base = await realpath(tmp);
      const runtime = path.join(base, ".bootstrap-release-runtime", "dist");
      const target = path.join(base, "release-target");
      await mkdir(runtime, { recursive: true }); await mkdir(target);
      const bytes = Buffer.from("synthetic target source\n");
      const digest = createHash("sha256").update(bytes).digest("hex");
      await writeFile(path.join(target, "source.txt"), bytes);
      await writeFile(path.join(runtime, "package.json"), '{"type":"module"}');
      await writeFile(path.join(runtime, "upgrade-generator.js"), `
        import { readFile } from "node:fs/promises";
        import { createHash } from "node:crypto";
        export async function capturePublicGenerator(root, expected) {
          const source = await readFile(root + "/source.txt");
          return {sourceCommit: expected, tree: "${tree}", sourceSha256: createHash("sha256").update(source).digest("hex")};
        }`);
      const env = { GITHUB_WORKSPACE: base, TARGET_COMMIT: commit, TARGET_TREE: tree, RUNTIME_COMMIT: job.env.RUNTIME_COMMIT };
      const script = step("Capture public source with reviewed verifier").run;
      const result = run(script, env, base);
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({observation:"release-source-capture", runtime:job.env.RUNTIME_COMMIT, target:commit, tree, source_sha256:digest});
      expect(run(script, { ...env, TARGET_TREE: commit }, base).status).toBe(1);
      await rm(target, { recursive: true }); await symlink(runtime, target);
      expect(run(script, env, base).stderr).toContain("Unexpected target path");
    } finally { await rm(tmp, { recursive: true, force: true }); }
  });
});
