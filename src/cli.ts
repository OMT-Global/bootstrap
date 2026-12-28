#!/usr/bin/env node
import path from "node:path";

import { Command } from "commander";

import { runDoctor } from "./doctor.js";
import { formatConformanceReport, githubCapabilitySnapshotSchema, runConformance } from "./conformance.js";
import { reconcileFleet } from "./fleet.js";
import { planGitHub, applyGitHub } from "./github/provision.js";
import { planHome, applyHome } from "./home/sync.js";
import {
  createSampleManifest,
  loadManifest,
  resolveManifestPath
} from "./manifest.js";
import { planRepo, applyRepo } from "./render.js";
import { createPublicProvenance, validatePublicProvenance } from "./provenance.js";
import { registerSignedProvenanceCommands } from "./provenance-cli.js";
import { planFleetPolicyUpgrades } from "./upgrades.js";
import { parseFleetUpgradeInventory } from "./upgrade-inventory.js";
import { runPublicDiscovery } from "./upgrade-discovery-command.js";
import { runPublicInventory } from "./upgrade-public-inventory.js";
import { runGovernedUpgradeCommand, runPilotCiCommand } from "./upgrade-runtime.js";
import {
  deliverExceptionNotifications,
  deliverMaterialAction,
  formatExceptionNotificationReport,
  formatMaterialActionReport,
  planExceptionNotifications,
  planMaterialAction
} from "./notifications.js";

function defaultTargetDir(manifest: Awaited<ReturnType<typeof loadManifest>>, cwd = process.cwd()): string {
  const currentBasename = path.basename(cwd);
  return currentBasename === manifest.project.name ? cwd : path.resolve(cwd, manifest.project.name);
}

function formatRepoChanges(changes: Awaited<ReturnType<typeof planRepo>>["changes"]): string {
  if (changes.length === 0) {
    return "Repo: no managed file changes.";
  }

  return [
    "**Repo**",
    ...changes.map((change) => `- [${change.type}] ${change.path}: ${change.reason}`)
  ].join("\n");
}

function formatLanguageProfiles(profiles: Awaited<ReturnType<typeof planRepo>>["languageProfiles"]): string {
  const selected = profiles.selected.length === 0 ? "none" : profiles.selected.join(", ");
  const conflicts = profiles.conflicts.map((conflict) => `- [warn] ${conflict.reason}`);
  return ["**Language profiles**", `- Selected: ${selected}`, ...conflicts].join("\n");
}

function formatLicensePlan(license: Awaited<ReturnType<typeof planRepo>>["license"]): string {
  if (!license) return "**License**\n- No explicit license policy declared.";
  return [
    "**License**",
    `- Mode: ${license.beforeMode} -> ${license.afterMode}`,
    `- Template approval: ${license.templateApproval}`,
    `- Legal transition evidence: ${license.transitionRequired ? "required and supplied" : "not required"}`,
    ...(license.classificationSource === "ownership-sidecar"
      ? ["- Prior-license classification: committed ownership sidecar byte-match fallback (git-local state absent)"]
      : [])
  ].join("\n");
}

function formatGitHubActions(actions: Awaited<ReturnType<typeof planGitHub>>): string {
  return [
    "**GitHub**",
    ...actions.map((action) => `- ${action.description}`)
  ].join("\n");
}

function formatHomeActions(actions: Awaited<ReturnType<typeof planHome>>["actions"]): string {
  return [
    "**Home**",
    ...actions.map((action) => `- [${action.type}] ${action.path}: ${action.reason}`)
  ].join("\n");
}

function formatFleetReport(report: Awaited<ReturnType<typeof reconcileFleet>>): string {
  if (report.results.length === 0) {
    return "Fleet: no bootstrapped repositories found.";
  }

  return [
    `**Fleet ${report.mode}**`,
    ...report.results.map((result) => {
      const changed = result.repoChanges.filter((change) => change.type !== "unchanged").length;
      const githubActions = result.githubActions.length;
      const details = [
        `${result.repo}: ${result.status}`,
        changed > 0 ? `${changed} repo change(s)` : "no repo drift",
        githubActions > 0 ? `${githubActions} GitHub action(s)` : undefined,
        result.pullRequestUrl ? `PR ${result.pullRequestUrl}` : undefined,
        result.reason
      ].filter(Boolean);
      return `- ${details.join(" - ")}`;
    })
  ].join("\n");
}

async function readJsonInput(inputPath: string): Promise<unknown> {
  const raw = await import("node:fs/promises").then(({ readFile }) => readFile(path.resolve(inputPath), "utf8"));
  return JSON.parse(raw) as unknown;
}

async function main(): Promise<void> {
  const program = new Command();
  program
    .name("bootstrap")
    .description("Manifest-first control plane for repo scaffolding, GitHub governance, and portable agent profiles.");

  program
    .command("init-manifest")
    .description("Create a starter project.bootstrap.yaml manifest.")
    .option("--output <path>", "Output path", "project.bootstrap.yaml")
    .option("--name <name>", "Project name", "example-project")
    .option("--owner <owner>", "GitHub owner", "your-org")
    .option(
      "--archetype <kind>",
      "Archetype kind",
      "node-ts-service"
    )
    .action(async (options) => {
      const manifestContents = createSampleManifest({
        project: {
          name: options.name,
          owner: options.owner,
          description:
            "Manifest-first control plane for repo scaffolding, GitHub governance, and portable agent profiles.",
          visibility: "private",
          defaultBranch: "main"
        },
        archetype: {
          kind: options.archetype,
          packageManager: "npm",
          moduleName: options.name.replace(/[^a-z0-9]+/gi, "_").toLowerCase()
        }
      } as never);
      const outputPath = path.resolve(options.output);
      await import("node:fs/promises").then(({ mkdir, writeFile }) =>
        mkdir(path.dirname(outputPath), { recursive: true }).then(() =>
          writeFile(outputPath, manifestContents, "utf8")
        )
      );
      process.stdout.write(`Wrote ${outputPath}\n`);
    });

  program
    .command("plan")
    .description("Print the non-mutating repo, GitHub, and home plan.")
    .option("--manifest <path>", "Path to manifest")
    .option("--target <path>", "Target repository directory")
    .option("--home-dir <path>", "Override home directory")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const targetDir = options.target ? path.resolve(options.target) : defaultTargetDir(manifest);
      const repoPlan = await planRepo(manifest, targetDir);
      const githubPlan = await planGitHub(manifest);
      const homePlan = await planHome(manifest, options.homeDir ? path.resolve(options.homeDir) : undefined);

      if (options.json) {
        process.stdout.write(
          `${JSON.stringify(
            {
              targetDir,
              repo: repoPlan.changes,
              license: repoPlan.license,
              languageProfiles: repoPlan.languageProfiles,
              github: githubPlan,
              home: homePlan.actions
            },
            null,
            2
          )}\n`
        );
        return;
      }

      process.stdout.write(
        `${formatRepoChanges(repoPlan.changes)}\n\n${formatLicensePlan(repoPlan.license)}\n\n${formatLanguageProfiles(repoPlan.languageProfiles)}\n\n${formatGitHubActions(githubPlan)}\n\n${formatHomeActions(
          homePlan.actions
        )}\n`
      );
    });

  program
    .command("reconcile")
    .description("Plan or apply bootstrap alignment across local bootstrapped repositories.")
    .requiredOption("--workspace-root <path>", "Directory containing local repository checkouts")
    .option("--org <owner>", "Discover repositories from a GitHub org or user, then map them to local checkouts")
    .option("--repo <name...>", "Restrict to one or more repo names or owner/name values")
    .option("--apply-repo", "Write repo-local bootstrap drift")
    .option("--apply-github", "Apply GitHub settings and label drift")
    .option("--create-pr", "Commit repo drift on a branch, push, and open a draft PR")
    .option("--branch-prefix <prefix>", "Branch prefix for PR mode", "codex/bootstrap-reconcile")
    .option("--report <path>", "Write JSON report")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const report = await reconcileFleet({
        workspaceRoot: path.resolve(options.workspaceRoot),
        org: options.org,
        repos: options.repo,
        applyRepo: options.applyRepo ?? false,
        applyGitHub: options.applyGithub ?? false,
        createPr: options.createPr ?? false,
        branchPrefix: options.branchPrefix,
        reportPath: options.report
      });

      if (options.json) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        return;
      }

      process.stdout.write(`${formatFleetReport(report)}\n`);
    });

  program
    .command("discover-public-fleet")
    .description("Read-only public manifest discovery; does not assess policy versions, drift or upgrade eligibility.")
    .requiredOption("--org <name>", "Public GitHub organization")
    .option("--json", "Emit JSON")
    .option("--read-token-stdin", "Read a trusted broker-supplied public-read capability from a nonterminal stdin")
    .action(async (options) => {
      const result = await runPublicDiscovery(options.org, options, process.stdin);
      process.stdout.write(`${result.output}\n`);
      process.exitCode = result.exitCode;
    });

  program
    .command("inventory-public-fleet")
    .description("Read-only public policy, managed-file drift and exception inventory; never publishes upgrades.")
    .requiredOption("--org <name>", "Public GitHub organization")
    .requiredOption("--target-ref <ref>", "Exact Flow tag ref or commit")
    .requiredOption("--target-sha256 <digest>", "Independently selected target policy digest")
    .requiredOption("--generator-root <path>", "Trusted clean generator source checkout (Linux)")
    .requiredOption("--generator-commit <sha>", "Exact trusted generator commit")
    .option("--json", "Emit JSON")
    .option("--read-token-stdin", "Read a trusted broker-supplied public-read capability from nonterminal stdin")
    .action(async (options) => {
      const result = await runPublicInventory({ ...options, generatorRoot: path.resolve(options.generatorRoot) }, process.stdin);
      process.stdout.write(`${result.output}\n`);
      process.exitCode = result.exitCode;
    });

  program
    .command("upgrade-public-repository")
    .description("Plan a governed upgrade for one managed public repository.")
    .requiredOption("--request <path>", "Path to a fleet upgrade request JSON file")
    .option("--publish", "Request publication (unavailable)")
    .option("--policy-evidence", "Show source/target policy evidence as a repository comparison (dry run only)")
    .option("--pr-preview", "Show incomplete DRAFT PR text only (no candidate or publication)")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const result = await runGovernedUpgradeCommand(options.request, options);
      process.stdout.write(`${result.output}\n`);
      process.exitCode = result.exitCode;
    });

  program
    .command("observe-fleet-pilot-ci")
    .description("Read current CI evidence for an exact merged fleet pilot.")
    .requiredOption("--request <path>", "Path to a fleet upgrade request JSON file")
    .requiredOption("--merged-commit <sha>", "Exact merge commit at the pilot's current default head")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const result = await runPilotCiCommand(options.request, options.mergedCommit, options);
      process.stdout.write(result.output + "\n");
      process.exitCode = result.exitCode;
    });

  program
    .command("upgrade-plan")
    .description("Dry-run version-aware fleet policy upgrade inventory; never opens pull requests or mutates repositories.")
    .requiredOption("--input <path>", "JSON array of fleet upgrade candidates")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const raw = await import("node:fs/promises").then(({ readFile }) => readFile(path.resolve(options.input), "utf8"));
      const plan = planFleetPolicyUpgrades(parseFleetUpgradeInventory(JSON.parse(raw)));
      for (const entry of plan) {
        if (entry.role === "batch" && entry.pilotOutcome === "failed") {
          entry.reason += " Warning: this non-representative failed outcome does not determine class eligibility. Reconcile it before rollout.";
        }
      }
      if (options.json) {
        process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
        return;
      }
      const lines = plan.map((entry) => {
        const reminder = entry.status === "blocked" && entry.exceptionId
          ? " A recorded exception also requires human review before a fleet upgrade PR." : "";
        const line = `- [${entry.status}] ${entry.repo} (${entry.repoClass}, ${entry.risk}, ${entry.role}): ${entry.reason}${reminder}`;
        // Class names can also appear in the reason. Keep the entire decision on one line.
        return line.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (char) =>
          `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
      });
      process.stdout.write(`${lines.join("\n")}\n`);
    });

  const apply = program.command("apply").description("Apply one bootstrap target.");

  apply
    .command("repo")
    .description("Render repo-local files into the target directory.")
    .option("--manifest <path>", "Path to manifest")
    .option("--target <path>", "Target repository directory")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const targetDir = options.target ? path.resolve(options.target) : defaultTargetDir(manifest);
      const repoPlan = await applyRepo(manifest, targetDir);
      process.stdout.write(`${formatRepoChanges(repoPlan.changes)}\n\n${formatLicensePlan(repoPlan.license)}\n`);
    });

  apply
    .command("github")
    .description("Create or update GitHub org defaults, repo settings, branch protection, and environments.")
    .option("--manifest <path>", "Path to manifest")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const actions = await applyGitHub(manifest);
      process.stdout.write(`${formatGitHubActions(actions)}\n`);
    });

  apply
    .command("home")
    .description("Sync portable Codex home assets.")
    .option("--manifest <path>", "Path to manifest")
    .option("--home-dir <path>", "Override home directory")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const actions = await applyHome(manifest, options.homeDir ? path.resolve(options.homeDir) : undefined);
      process.stdout.write(`${formatHomeActions(actions)}\n`);
    });

  program
    .command("doctor")
    .description("Validate local prerequisites and policy compatibility.")
    .option("--manifest <path>", "Path to manifest")
    .option("--home-dir <path>", "Override home directory")
    .option("--json", "Emit JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const checks = await runDoctor(manifest, {
        ...(options.homeDir ? { homeDir: path.resolve(options.homeDir) } : {})
      });

      if (options.json) {
        process.stdout.write(`${JSON.stringify(checks, null, 2)}\n`);
        return;
      }

      process.stdout.write(
        `${checks.map((check) => `- [${check.status}] ${check.name}: ${check.detail}`).join("\n")}\n`
      );
    });

  program
    .command("conform")
    .description("Validate the deterministic Public Repository Standard conformance core.")
    .option("--manifest <path>", "Path to manifest")
    .option("--target <path>", "Target repository directory")
    .option("--github-capabilities <path>", "Deterministic JSON snapshot of GitHub capability observations")
    .option("--json", "Emit versioned JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const targetDir = options.target ? path.resolve(options.target) : defaultTargetDir(manifest);
      const githubCapabilities = options.githubCapabilities
        ? githubCapabilitySnapshotSchema.parse(await readJsonInput(options.githubCapabilities))
        : { schemaVersion: 1 as const, observations: [] };
      const report = await runConformance(manifest, targetDir, { githubCapabilities });
      process.stdout.write(`${options.json ? JSON.stringify(report, null, 2) : formatConformanceReport(report)}\n`);
      process.exitCode = report.exitCode;
    });

  const notifications = program
    .command("notifications")
    .description("Plan or deliver material-action notifications and enforce defined human hard stops.");

  notifications
    .command("plan")
    .description("Validate a material action and print its non-mutating notification plan.")
    .requiredOption("--input <path>", "Path to a material-action JSON document")
    .option("--manifest <path>", "Path to manifest")
    .option("--json", "Emit versioned JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const report = planMaterialAction(manifest, await readJsonInput(options.input));
      process.stdout.write(`${options.json ? JSON.stringify(report, null, 2) : formatMaterialActionReport(report)}\n`);
      process.exitCode = report.exitCode;
    });

  notifications
    .command("deliver")
    .description("Write a material-action notification to its governing GitHub target and configured webhook.")
    .requiredOption("--input <path>", "Path to a material-action JSON document")
    .option("--manifest <path>", "Path to manifest")
    .option("--json", "Emit versioned JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const report = await deliverMaterialAction(manifest, await readJsonInput(options.input));
      process.stdout.write(`${options.json ? JSON.stringify(report, null, 2) : formatMaterialActionReport(report)}\n`);
      process.exitCode = report.exitCode;
    });

  notifications
    .command("exceptions")
    .description("Plan expiring-exception notifications, or deliver them with --deliver.")
    .option("--manifest <path>", "Path to manifest")
    .option("--deliver", "Write notifications to governing GitHub targets and the configured webhook")
    .option("--json", "Emit versioned JSON")
    .action(async (options) => {
      const manifest = await loadManifest(resolveManifestPath(options.manifest));
      const report = options.deliver
        ? await deliverExceptionNotifications(manifest)
        : planExceptionNotifications(manifest);
      process.stdout.write(
        `${options.json ? JSON.stringify(report, null, 2) : formatExceptionNotificationReport(report)}\n`
      );
      process.exitCode = report.exitCode;
    });

  const provenance = program.command("provenance").description("Validate public provenance manifests before publication.");
  provenance
    .command("validate")
    .description("Fail when a public provenance manifest is malformed or contains credential-like literals.")
    .requiredOption("--input <path>", "Path to a public provenance JSON manifest")
    .action(async (options) => {
      const raw = await import("node:fs/promises").then(({ readFile }) => readFile(path.resolve(options.input), "utf8"));
      const manifest = validatePublicProvenance(JSON.parse(raw));
      process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
    });
  provenance
    .command("create")
    .description("Redact metadata and write a public provenance manifest.")
    .requiredOption("--input <path>", "Path to a provenance input JSON document")
    .requiredOption("--output <path>", "Output path, normally provenance/runs/<run>.json")
    .action(async (options) => {
      const raw = await import("node:fs/promises").then(({ readFile }) => readFile(path.resolve(options.input), "utf8"));
      const manifest = createPublicProvenance(JSON.parse(raw));
      const outputPath = path.resolve(options.output);
      await import("node:fs/promises").then(({ mkdir, writeFile }) =>
        mkdir(path.dirname(outputPath), { recursive: true }).then(() => writeFile(outputPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8"))
      );
      process.stdout.write(`Wrote ${outputPath}\n`);
    });

  registerSignedProvenanceCommands(provenance);

  await program.parseAsync(process.argv);
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${message}\n`);
  process.exit(1);
});
