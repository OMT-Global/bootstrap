import { describe, expect, it } from "vitest";

import { applyGitHub, planGitHub } from "../src/github/provision.js";
import { GitHubClient } from "../src/github/client.js";
import { DEFAULT_ISSUE_LABELS, normalizeManifest } from "../src/manifest.js";
import type { CommandResult, CommandRunner } from "../src/lib/process.js";

const PUBLIC_REPO_ENDPOINT = "/repos/acme/example";
const CODE_SCANNING_ENDPOINT = `${PUBLIC_REPO_ENDPOINT}/code-scanning/analyses?ref=refs%2Fheads%2Fmain&tool_name=CodeQL&per_page=100`;
const planHead = "a".repeat(40);
const advancedKey = ".github/workflows/security.yml:codeql";
const defaultWorkflow = "dynamic/github-code-scanning/codeql";

function analysis(language: string, key = advancedKey) {
  return {
    ref: "refs/heads/main", commit_sha: planHead, error: "", analysis_key: key,
    category: `/language:${language}`, created_at: "2026-11-28T20:21:52Z",
    tool: { name: "CodeQL", guid: null, version: "2.25.0" }
  };
}

function publicManifest(createRepo?: boolean) {
  return normalizeManifest({
    project: { name: "example", owner: "acme", visibility: "public" },
    archetype: { kind: "node-ts-service" },
    ...(createRepo === undefined ? {} : { github: { createRepo } })
  });
}

function publicRepo(scanning?: "enabled" | "disabled") {
  return {
    name: "example",
    full_name: "acme/example",
    default_branch: "main",
    private: false,
    visibility: "public",
    ...(scanning
      ? {
          security_and_analysis: {
            secret_scanning: { status: scanning },
            secret_scanning_push_protection: { status: scanning }
          }
        }
      : {})
  };
}

function publicPlanClient(
  resolve: (endpoint: string) => unknown | Promise<unknown>,
  repo: unknown = publicRepo()
) {
  return {
    isAvailable: async () => true,
    isAuthenticated: async () => true,
    tryApi: async (_method: string, endpoint: string) => {
      if (endpoint === PUBLIC_REPO_ENDPOINT) return repo;
      const value = await resolve(endpoint);
      if (value === undefined && endpoint === `${PUBLIC_REPO_ENDPOINT}/branches/main`) {
        return { name: "main", commit: { sha: planHead } };
      }
      return value;
    },
    api: async (_method: string, endpoint: string) => endpoint === "/users/acme" ? { login: "acme", type: "Organization" } : {}
  };
}

const defaultRunsEndpoint = `${PUBLIC_REPO_ENDPOINT}/actions/runs?event=dynamic&branch=main&head_sha=${planHead}&per_page=100`;
const allJobsEndpoint = (id: number) => `${PUBLIC_REPO_ENDPOINT}/actions/runs/${id}/jobs?filter=all&per_page=100`;

function defaultScanningFixture() {
  const languages = ["actions", "python"];
  const manifest = normalizeManifest({
    project: { name: "example", owner: "acme", visibility: "public" },
    archetype: { kind: "generic-empty" }, ci: { codeqlSetup: "default", codeqlLanguages: ["actions", "python"] }
  });
  const rows = languages.map(language => analysis(language, `${defaultWorkflow}:analyze`));
  const setup = { state: "configured", languages, runner_type: "standard", runner_label: null as string | null };
  const run = { id: 42, run_attempt: 2, path: defaultWorkflow, event: "dynamic", head_branch: "main",
    head_sha: planHead, status: "completed", conclusion: "success", created_at: "2026-11-28T20:18:00Z",
    run_started_at: "2026-11-28T20:21:20Z", updated_at: "2026-11-28T20:22:18Z" };
  const jobs = languages.map((language, i) => ({
    id: 601 + i, name: `Analyze (${language})`, head_sha: planHead, run_id: run.id, run_attempt: 2,
    status: "completed", conclusion: "success", runner_group_id: 0, runner_group_name: "GitHub Actions",
    runner_id: 27 + i, runner_name: `GitHub Actions ${27 + i}`, labels: ["ubuntu-latest"],
    started_at: "2026-11-28T20:21:24Z", completed_at: "2026-11-28T20:22:16Z"
  }));
  const runPage = { total_count: 1, workflow_runs: [run] };
  const jobPage = { total_count: jobs.length, jobs };
  const responses = new Map<string, unknown>([
    [CODE_SCANNING_ENDPOINT, rows], [`${PUBLIC_REPO_ENDPOINT}/code-scanning/default-setup`, setup],
    [defaultRunsEndpoint, runPage], [allJobsEndpoint(run.id), jobPage],
    [`${PUBLIC_REPO_ENDPOINT}/vulnerability-alerts`, {}],
    [`${PUBLIC_REPO_ENDPOINT}/automated-security-fixes`, { enabled: true, paused: false }],
    [`${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`, { enabled: true }],
    [`${PUBLIC_REPO_ENDPOINT}/actions/variables/DEPENDENCY_REVIEW_ENABLED`, { value: "true" }]
  ]);
  const seen: string[] = [];
  const client = publicPlanClient(endpoint => {
    seen.push(endpoint);
    if (endpoint === `${PUBLIC_REPO_ENDPOINT}/actions/runs/42/attempts/2/jobs?per_page=100`) {
      const current = jobs.filter(job => job.run_attempt === 2);
      return { total_count: current.length, jobs: current };
    }
    return responses.get(endpoint);
  }, publicRepo("enabled"));
  const verdict = async () => (await planGitHub(manifest, client as never))
    .find(action => action.id.startsWith("security-baseline"))?.id;
  return { rows, setup, run, jobs, runPage, jobPage, responses, seen, verdict };
}

describe("GitHub provisioning", () => {
  it("includes optional release-publish in the static plan without claiming live protection", async () => {
    const manifest = normalizeManifest({
      project: { name: "example", owner: "acme" },
      archetype: { kind: "generic-empty" },
      environments: {
        "release-publish": {
          reviewers: ["alice"], requireApproval: true, preventSelfReview: true, branches: ["main"]
        }
      }
    } as never);
    const actions = await planGitHub(manifest, {
      isAvailable: async () => false,
      isAuthenticated: async () => false
    } as never);
    const release = actions.find((action) => action.id === "environment-release-publish");
    expect(release).toBeDefined();
    expect(release?.description).toContain("create or verify");
    expect(release?.description).toContain("protected branches");
    expect(release?.description).toContain("unverified");
  });

  it("produces a static plan when gh is unavailable", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme"
      },
      archetype: {
        kind: "node-ts-service"
      },
      github: {
        requiredStatusChecks: ["test"]
      }
    });

    const actions = await planGitHub(manifest, {
      isAvailable: async () => false,
      isAuthenticated: async () => false
    } as never);

    expect(actions.map((action) => action.id)).toContain("github-auth");
    expect(actions.map((action) => action.id)).toContain("branch-protection");
    expect(actions.map((action) => action.id)).toContain("issue-labels");
  });

  it("applies repo settings, branch protection, and environments through gh api", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme"
      },
      archetype: {
        kind: "node-ts-service"
      },
      github: {
        reviewers: ["alice"],
        requiredStatusChecks: ["test", "lint"],
        organization: {
          defaultRepositoryPermission: "read",
          membersCanCreateRepositories: false,
          membersCanCreatePublicRepositories: false,
          membersCanCreatePrivateRepositories: false,
          newRepositorySecurity: {
            dependencyGraph: true,
            dependabotAlerts: true,
            dependabotSecurityUpdates: true,
            secretScanning: true,
            secretScanningPushProtection: true
          }
        }
      }
    });

    const calls: Array<{ method: string; endpoint: string; payload?: unknown }> = [];
    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async (method: string, endpoint: string) => {
        calls.push({ method, endpoint });
        if (endpoint === "/repos/acme/example") {
          return undefined;
        }
        if (endpoint.startsWith("/repos/acme/example/labels/")) {
          return undefined;
        }
        return undefined;
      },
      api: async (method: string, endpoint: string, payload?: unknown) => {
        calls.push({ method, endpoint, payload });
        if (endpoint === "/users/acme") {
          return { login: "acme", type: "Organization" };
        }
        if (endpoint === "/users/alice") {
          return { id: 7 };
        }
        return {};
      }
    };

    const actions = await applyGitHub(manifest, client as never);
    expect(actions.map((action) => action.id)).toContain("organization-update");
    expect(actions.map((action) => action.id)).toContain("repo-create");
    expect(actions.map((action) => action.id)).toContain("issue-labels");
    expect(calls.some((call) => call.endpoint === "/orgs/acme" && call.method === "PATCH")).toBe(true);
    expect(calls.some((call) => call.endpoint === "/orgs/acme/repos" && call.method === "POST")).toBe(true);
    expect(
      calls.some(
        (call) =>
          call.endpoint === "/repos/acme/example/branches/main/protection" && call.method === "PUT"
      )
    ).toBe(true);
    const protectionCall = calls.find(
      (call) => call.endpoint === "/repos/acme/example/branches/main/protection" && call.method === "PUT"
    );
    expect(protectionCall?.payload).toMatchObject({
      required_status_checks: {
        strict: true,
        contexts: ["test", "lint"]
      },
      required_pull_request_reviews: {
        require_last_push_approval: true
      }
    });
    expect(
      calls.some(
        (call) => call.endpoint === "/repos/acme/example/environments/prod" && call.method === "PUT"
      )
    ).toBe(true);
    expect(
      calls.filter((call) => call.endpoint === "/repos/acme/example/labels" && call.method === "POST")
    ).toHaveLength(DEFAULT_ISSUE_LABELS.length);
  });

  it("reports org-policy drift in the GitHub plan when organization defaults differ", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        organization: {
          defaultRepositoryPermission: "read",
          membersCanCreateRepositories: false,
          membersCanCreatePublicRepositories: false,
          membersCanCreatePrivateRepositories: false,
          newRepositorySecurity: {
            dependencyGraph: true,
            dependabotAlerts: true,
            dependabotSecurityUpdates: true,
            secretScanning: true,
            secretScanningPushProtection: true
          }
        }
      }
    });

    const actions = await planGitHub(
      manifest,
      {
        isAvailable: async () => true,
        isAuthenticated: async () => true,
        tryApi: async (method: string, endpoint: string) => {
          if (endpoint === "/repos/acme/example") {
            return undefined;
          }
          if (endpoint.startsWith("/repos/acme/example/labels/")) {
            return undefined;
          }
          return undefined;
        },
        api: async (method: string, endpoint: string) => {
          if (endpoint === "/users/acme") {
            return { login: "acme", type: "Organization" };
          }
          if (endpoint === "/orgs/acme") {
            return {
              default_repository_permission: "write",
              members_can_create_repositories: true,
              members_can_create_public_repositories: true,
              members_can_create_private_repositories: true,
              dependabot_alerts_enabled_for_new_repositories: false,
              dependabot_security_updates_enabled_for_new_repositories: false,
              dependency_graph_enabled_for_new_repositories: false,
              secret_scanning_enabled_for_new_repositories: false,
              secret_scanning_push_protection_enabled_for_new_repositories: false
            };
          }
          return {};
        }
      } as never
    );

    expect(actions.find((action) => action.id === "organization")?.description).toContain(
      "Update organization defaults for acme."
    );
    expect(actions.find((action) => action.id === "issue-labels")?.description).toContain(
      `Create or update ${DEFAULT_ISSUE_LABELS.length} issue label(s)`
    );
  });

  it("plans fallback merge readiness when GitHub Free cannot auto-merge private repos", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme",
        visibility: "private"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        autoMerge: true
      }
    });

    const actions = await planGitHub(
      manifest,
      {
        isAvailable: async () => true,
        isAuthenticated: async () => true,
        tryApi: async (method: string, endpoint: string) => {
          if (endpoint === "/repos/acme/example") {
            return {
              name: "example",
              full_name: "acme/example",
              private: true,
              visibility: "private",
              allow_auto_merge: false
            };
          }
          return undefined;
        },
        api: async (method: string, endpoint: string) => {
          if (endpoint === "/users/acme") {
            return { login: "acme", type: "Organization" };
          }
          if (endpoint === "/orgs/acme") {
            return { plan: { name: "free" } };
          }
          return {};
        }
      } as never
    );

    const fallback = actions.find((action) => action.id === "auto-merge-plan-limited");
    expect(fallback?.description).toContain("fallback merge readiness");
    expect(fallback?.description).toContain("maintainer performs the merge manually");
  });

  it("does not plan fallback merge readiness when making a private repo public", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme",
        visibility: "public"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        autoMerge: true
      }
    });

    const actions = await planGitHub(
      manifest,
      {
        isAvailable: async () => true,
        isAuthenticated: async () => true,
        tryApi: async (method: string, endpoint: string) => {
          if (endpoint === "/repos/acme/example") {
            return {
              name: "example",
              full_name: "acme/example",
              private: true,
              visibility: "private",
              allow_auto_merge: false
            };
          }
          return undefined;
        },
        api: async (method: string, endpoint: string) => {
          if (endpoint === "/users/acme") {
            return { login: "acme", type: "Organization" };
          }
          if (endpoint === "/orgs/acme") {
            return { plan: { name: "free" } };
          }
          return {};
        }
      } as never
    );

    expect(actions.map((action) => action.id)).not.toContain("auto-merge-plan-limited");
  });

  it("falls back to bare environments when private-repo protection rules are unsupported", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme",
        visibility: "private"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        createRepo: false,
        reviewers: ["alice"]
      }
    });

    const calls: Array<{ method: string; endpoint: string; payload?: unknown }> = [];
    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async (method: string, endpoint: string) => {
        if (endpoint.startsWith("/repos/acme/example/labels/")) {
          return undefined;
        }
        return { name: "example", full_name: "acme/example", private: true, visibility: "private" };
      },
      api: async (method: string, endpoint: string, payload?: unknown) => {
        calls.push({ method, endpoint, payload });
        if (endpoint === "/users/acme") {
          return { login: "acme", type: "Organization" };
        }
        if (endpoint === "/users/alice") {
          return { id: 7 };
        }
        if (
          (endpoint === "/repos/acme/example/environments/stage" ||
            endpoint === "/repos/acme/example/environments/prod") &&
          payload &&
          typeof payload === "object" &&
          "reviewers" in payload
        ) {
          throw new Error(
            "gh: Failed to create the environment protection rule. Please ensure the billing plan supports the required reviewers protection rule. (HTTP 422)"
          );
        }
        if (
          endpoint === "/repos/acme/example/branches/main/protection" &&
          method === "PUT"
        ) {
          throw new Error(
            "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)"
          );
        }
        return {};
      }
    };

    const actions = await applyGitHub(manifest, client as never);
    expect(actions.map((action) => action.id)).toContain("branch-protection-blocked");
    expect(actions.map((action) => action.id)).toContain("environment-stage-plan-limited");
    expect(actions.map((action) => action.id)).toContain("environment-prod-plan-limited");
    expect(
      calls.filter((call) => call.endpoint === "/repos/acme/example/environments/stage").map((call) => call.payload)
    ).toEqual([
      expect.objectContaining({
        reviewers: [{ type: "User", id: 7 }]
      }),
      {}
    ]);
  });

  it("reports fallback merge readiness after apply when auto-merge remains disabled", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme",
        visibility: "private"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        createRepo: false,
        autoMerge: true
      }
    });

    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async () => ({
        name: "example",
        full_name: "acme/example",
        private: true,
        visibility: "private",
        allow_auto_merge: false
      }),
      api: async (method: string, endpoint: string) => {
        if (endpoint === "/users/acme") {
          return { login: "acme", type: "Organization" };
        }
        if (endpoint === "/orgs/acme") {
          return { plan: { name: "free" } };
        }
        return {};
      }
    };

    const actions = await applyGitHub(manifest, client as never);
    expect(actions.map((action) => action.id)).toContain("auto-merge-plan-limited");
  });

  it("plans existing public repository security drift", async () => {
    const client = publicPlanClient(
      (endpoint) => {
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`) return { enabled: false };
        if (endpoint === CODE_SCANNING_ENDPOINT) {
          return [analysis("javascript-typescript")];
        }
        return undefined;
      },
      publicRepo("disabled")
    );

    const actions = await planGitHub(publicManifest(), client as never);
    const security = actions.find((action) => action.id === "security-baseline");

    expect(security?.description).toContain("Dependabot security updates");
    expect(security?.description).toContain("secret scanning");
    expect(security?.description).toContain("private vulnerability reporting");
  });

  it("plans a single label read for an explicit case-variant Flow override", async () => {
    const endpoints: string[] = [];
    const client = publicPlanClient((endpoint) => { endpoints.push(endpoint); return undefined; });
    const manifest = normalizeManifest({
      project: { name: "example", owner: "acme", visibility: "public" },
      archetype: { kind: "node-ts-service" },
      github: { flowGovernance: true, issueLabels: [
        { name: "priority:P1", color: "d1242f", description: "Requires independent validation." }
      ] }
    });
    await planGitHub(manifest, client as never);
    expect(endpoints.filter((endpoint) => endpoint.toLowerCase().endsWith("/labels/priority%3ap1")))
      .toEqual([`${PUBLIC_REPO_ENDPOINT}/labels/priority%3AP1`]);
  });

  it("reports synchronized public security state from dedicated endpoints", async () => {
    let fixesPaused = false;
    const client = publicPlanClient(
      (endpoint) => {
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/vulnerability-alerts`) return {};
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/automated-security-fixes`) return { enabled: true, paused: fixesPaused };
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`) return { enabled: true };
        if (endpoint === CODE_SCANNING_ENDPOINT) {
          return [{ ...analysis("javascript-typescript"), analysis_key: undefined, category: `${advancedKey}/language:javascript-typescript` }];
        }
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/actions/variables/DEPENDENCY_REVIEW_ENABLED`) {
          return { name: "DEPENDENCY_REVIEW_ENABLED", value: "true" };
        }
        return undefined;
      },
      publicRepo("enabled")
    );

    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({ id: "security-baseline-sync" }));

    fixesPaused = true;
    const pausedActions = await planGitHub(publicManifest(), client as never);
    expect(pausedActions).toContainEqual(expect.objectContaining({
      id: "security-baseline",
      description: expect.stringContaining("Dependabot security updates")
    }));
  });

  it("reports an unsupported private-reporting planning capability without aborting", async () => {
    const client = publicPlanClient((endpoint) => {
      if (endpoint === `${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`) {
        throw new Error("gh: private vulnerability reporting is not available for this plan (HTTP 422)");
      }
      return undefined;
    });

    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({
      id: "security-baseline-unverified",
      description: expect.stringContaining("approved waiver")
    }));
  });

  it("does not report synchronization when code scanning cannot be verified", async () => {
    const client = publicPlanClient(
      (endpoint) => {
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/vulnerability-alerts`) return {};
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/automated-security-fixes`) return { enabled: true, paused: false };
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`) return { enabled: true };
        if (endpoint === `${PUBLIC_REPO_ENDPOINT}/actions/variables/DEPENDENCY_REVIEW_ENABLED`) return { value: "true" };
        if (endpoint === CODE_SCANNING_ENDPOINT) return [];
        return undefined;
      },
      publicRepo("enabled")
    );

    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({
      id: "security-baseline-unverified",
      description: expect.stringContaining("successful CodeQL analysis for every configured language")
    }));
    expect(actions).not.toContainEqual(expect.objectContaining({ id: "security-baseline-sync" }));
  });

  it("requires matching default-setup analyses and actual hosted jobs on the same branch head", async () => {
    const { rows, setup, jobs, verdict: securityPlan } = defaultScanningFixture();
    expect(await securityPlan()).toBe("security-baseline-sync");
    jobs[0]!.runner_group_name = "Private fleet";
    expect(await securityPlan()).toBe("security-baseline-unverified");
    jobs[0]!.runner_group_name = "GitHub Actions";
    jobs[0]!.completed_at = "2026-11-28T20:21:25Z";
    expect(await securityPlan()).toBe("security-baseline-unverified");
    jobs[0]!.completed_at = jobs[1]!.completed_at;
    rows[0]!.commit_sha = "b".repeat(40);
    expect(await securityPlan()).toBe("security-baseline-unverified");
    rows[0]!.commit_sha = planHead;
    rows[0]!.ref = "refs/pull/12/merge";
    expect(await securityPlan()).toBe("security-baseline-unverified");
    rows[0]!.ref = "refs/heads/main";
    rows.unshift({ ...rows[0]!, error: "analysis failed", created_at: "2026-11-28T20:22:00Z" });
    expect(await securityPlan()).toBe("security-baseline-unverified");
    rows.shift();
    setup.state = "not-configured";
    expect(await securityPlan()).toBe("security-baseline-unverified");
  });

  it("chooses the most recently updated matching run even when a lower run ID was retried", async () => {
    const f = defaultScanningFixture();
    const retried = { ...f.run, id: 41, created_at: "2026-11-28T20:17:00Z", run_started_at: "2026-11-28T20:23:00Z",
      updated_at: "2026-11-28T20:25:00Z", conclusion: "failure" };
    f.runPage.workflow_runs.push(retried, { ...retried, id: 43, path: "dynamic/other-workflow" });
    f.runPage.total_count = f.runPage.workflow_runs.length;
    expect(await f.verdict()).toBe("security-baseline-unverified");
    expect(f.seen).not.toContain(allJobsEndpoint(42));

    retried.conclusion = "success";
    for (const row of f.rows) row.created_at = "2026-11-28T20:24:30Z";
    f.responses.set(allJobsEndpoint(41), { total_count: 2, jobs: f.jobs.map(job => ({
      ...job, id: job.id + 100, run_id: 41, started_at: "2026-11-28T20:23:10Z", completed_at: "2026-11-28T20:24:55Z"
    })) });
    expect(await f.verdict()).toBe("security-baseline-sync");

    f.run.status = "in_progress";
    expect(await f.verdict()).toBe("security-baseline-unverified");
    f.run.status = "completed";
    f.run.updated_at = retried.updated_at;
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it("leaves a scan unverified when one language upload fits two default CodeQL runs on the same commit", async () => {
    const f = defaultScanningFixture();
    f.rows[1]!.created_at = "2026-11-28T20:22:08Z";
    // Both runs could have uploaded Actions at 20:21:52. Only run 42 was still open for Python.
    const earlier = { ...f.run, id: 41, created_at: "2026-11-28T20:17:00Z", run_started_at: "2026-11-28T20:20:30Z",
      updated_at: "2026-11-28T20:21:55Z" };
    f.runPage.workflow_runs.push(earlier);
    f.runPage.total_count++;
    f.responses.set(allJobsEndpoint(41), { total_count: 2, jobs: f.jobs.map(job => ({
      ...job, id: job.id - 100, run_id: 41, started_at: "2026-11-28T20:20:35Z", completed_at: "2026-11-28T20:21:54Z"
    })) });
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it.each([{ head_sha: "b".repeat(40) }, { head_branch: "other" }])(
    "rejects an inconsistent head or branch in the filtered run list (%o)", async (changed) => {
      const f = defaultScanningFixture();
      f.runPage.workflow_runs.push({ ...f.run, ...changed, id: 43 });
      f.runPage.total_count++;
      expect(await f.verdict()).toBe("security-baseline-unverified");
    }
  );

  it("reuses only the languages that were not rerun in a later attempt", async () => {
    const f = defaultScanningFixture();
    // GitHub's all-attempt listing can return this earlier successful Python job
    // before the newer attempt. Actions was successful once and was not rerun.
    const earlierPython = { ...f.jobs[1]!, id: 600, run_attempt: 1 };
    f.jobs[0]!.run_attempt = 1;
    f.jobs[1]!.started_at = "2026-11-28T20:25:00Z";
    f.jobs[1]!.completed_at = "2026-11-28T20:25:55Z";
    f.rows[1]!.created_at = "2026-11-28T20:25:20Z";
    f.run.updated_at = "2026-11-28T20:26:00Z";
    f.jobPage.jobs = [earlierPython, ...f.jobs];
    f.jobPage.total_count = 3;
    expect(await f.verdict()).toBe("security-baseline-sync");
    expect(f.seen).toContain(allJobsEndpoint(42));

    f.jobs[1]!.conclusion = "failure";
    expect(await f.verdict()).toBe("security-baseline-unverified");
    f.jobs[1]!.conclusion = "success";
    f.rows[1]!.created_at = "2026-11-28T20:21:52Z";
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it.each([
    ["private runner group with GitHub's display name", { runner_group_id: 3 }],
    ["missing runner group ID", { runner_group_id: undefined }],
    ["inconsistent hosted runner name and ID", { runner_name: "GitHub Actions 999" }],
    ["missing numeric runner ID", { runner_id: undefined }],
    ["self-hosted label", { labels: ["ubuntu-latest", "self-hosted"] }],
    ["non-string label", { labels: [null] }]
  ])("keeps %s unverified", async (_label, changes) => {
    const f = defaultScanningFixture();
    Object.assign(f.jobs[0]!, changes);
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it.each([{ run_attempt: 3 }, { run_id: 123 }, { head_sha: "b".repeat(40) }])(
    "rejects a job outside the checked run, its attempts, or its commit (%o)", async (changed) => {
      const f = defaultScanningFixture();
      Object.assign(f.jobs[1]!, changed);
      expect(await f.verdict()).toBe("security-baseline-unverified");
    }
  );

  it("rejects ambiguous jobs for one language and a non-CodeQL analysis", async () => {
    const f = defaultScanningFixture();
    f.jobPage.jobs = [...f.jobs, { ...f.jobs[0]!, id: 656 }];
    f.jobPage.total_count++;
    expect(await f.verdict()).toBe("security-baseline-unverified");
    f.jobPage.jobs = f.jobs;
    f.jobPage.total_count = f.jobs.length;
    f.rows[0]!.tool.name = "Other";
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it("checks the approved default-setup runner label on every language job", async () => {
    const f = defaultScanningFixture();
    f.setup.runner_type = "labeled";
    f.setup.runner_label = "codeql-pool";
    for (const job of f.jobs) job.labels.push("codeql-pool");
    expect(await f.verdict()).toBe("security-baseline-sync");
    f.jobs[1]!.labels = ["ubuntu-latest"];
    expect(await f.verdict()).toBe("security-baseline-unverified");
    f.setup.runner_label = null;
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it("reads complete run and all-attempt job lists across pages", async () => {
    const f = defaultScanningFixture();
    const otherRuns = Array.from({ length: 100 }, (_, i) => ({ ...f.run, id: 1000 + i, path: "dynamic/other" }));
    const otherJobs = Array.from({ length: 99 }, (_, i) => ({ ...f.jobs[0]!, id: 2000 + i, name: `Other ${i}` }));
    f.responses.set(defaultRunsEndpoint, { total_count: 101, workflow_runs: otherRuns });
    f.responses.set(defaultRunsEndpoint + "&page=2", { total_count: 101, workflow_runs: [f.run] });
    f.responses.set(allJobsEndpoint(42), { total_count: 101, jobs: [f.jobs[0]!, ...otherJobs] });
    const secondJobPage = { total_count: 101, jobs: [f.jobs[1]!] };
    f.responses.set(allJobsEndpoint(42) + "&page=2", secondJobPage);
    expect(await f.verdict()).toBe("security-baseline-sync");

    secondJobPage.total_count = 100;
    expect(await f.verdict()).toBe("security-baseline-unverified");
    secondJobPage.total_count = 101;
    secondJobPage.jobs = [];
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it.each([
    ["run list with no count", defaultRunsEndpoint, { workflow_runs: [] }],
    ["run list with malformed records", defaultRunsEndpoint, { total_count: 1, workflow_runs: [null] }],
    ["job list with no count", allJobsEndpoint(42), { jobs: [] }],
    ["job list with malformed records", allJobsEndpoint(42), { total_count: 1, jobs: [null] }]
  ])("returns an unverified plan for a %s", async (_reason, endpoint, page) => {
    const f = defaultScanningFixture();
    f.responses.set(endpoint as string, page);
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it("rejects invalid timestamps and nonunique IDs on otherwise valid run and job records", async () => {
    const f = defaultScanningFixture();
    const original = f.run.updated_at;
    f.run.updated_at = "not a timestamp";
    expect(await f.verdict()).toBe("security-baseline-unverified");
    f.run.updated_at = original;
    f.jobs[1]!.id = f.jobs[0]!.id;
    expect(await f.verdict()).toBe("security-baseline-unverified");
  });

  it("rejects stale or conflicting advanced-mode source evidence", async () => {
    const row = analysis("javascript-typescript");
    const setup = { state: "not-configured" };
    const client = publicPlanClient(endpoint => {
      if (endpoint === CODE_SCANNING_ENDPOINT) return [row];
      if (endpoint.endsWith("/code-scanning/default-setup")) return setup;
    });
    const check = async () => (await planGitHub(publicManifest(), client as never))
      .find(action => action.id.startsWith("security-baseline"))?.id;
    expect(await check()).toBe("security-baseline");
    row.analysis_key = "other.yml:upload";
    row.category = `${advancedKey}/language:javascript-typescript`;
    expect(await check()).toBe("security-baseline-unverified");
    row.analysis_key = advancedKey;
    row.commit_sha = "b".repeat(40);
    expect(await check()).toBe("security-baseline-unverified");
    row.commit_sha = planHead;
    setup.state = "configured";
    expect(await check()).toBe("security-baseline-unverified");
  });

  it("returns an unverified plan when the default setup response is null in advanced mode", async () => {
    const client = publicPlanClient(endpoint => {
      if (endpoint === CODE_SCANNING_ENDPOINT) return [analysis("javascript-typescript")];
      if (endpoint.endsWith("/code-scanning/default-setup")) return null;
    });
    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({ id: "security-baseline-unverified" }));
  });

  it("reports unavailable code scanning as unverified instead of aborting planning", async () => {
    const client = publicPlanClient((endpoint) => {
      if (endpoint.includes("/code-scanning/analyses?")) {
        throw new Error("gh: GitHub Advanced Security must be enabled (HTTP 403)");
      }
      return undefined;
    });

    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({
      id: "security-baseline-unverified",
      description: expect.stringContaining("code scanning is unavailable on the current plan")
    }));
  });

  it("reports the gh private-repository code scanning 403 as unverified instead of aborting planning", async () => {
    const client = publicPlanClient((endpoint) => {
      if (endpoint.includes("/code-scanning/analyses?")) {
        throw new Error("gh: Advanced Security must be enabled for this repository to use code scanning. (HTTP 403)");
      }
      return undefined;
    });

    const actions = await planGitHub(publicManifest(), client as never);
    expect(actions).toContainEqual(expect.objectContaining({
      id: "security-baseline-unverified",
      description: expect.stringContaining("code scanning is unavailable on the current plan")
    }));
  });

  it("fails closed on ambiguous security planning authorization and validation errors", async () => {
    const inaccessible = publicPlanClient((endpoint) => {
      if (endpoint.includes("/code-scanning/analyses?")) {
        throw new Error("gh: Resource not accessible by integration (HTTP 403)");
      }
      return undefined;
    });
    await expect(planGitHub(publicManifest(), inaccessible as never))
      .rejects.toThrow("Resource not accessible");

    const invalid = publicPlanClient((endpoint) => {
      if (endpoint === `${PUBLIC_REPO_ENDPOINT}/private-vulnerability-reporting`) {
        throw new Error("gh: Validation Failed (HTTP 422)");
      }
      return undefined;
    });
    await expect(planGitHub(publicManifest(), invalid as never)).rejects.toThrow("Validation Failed");
  });

  it("applies public security controls and reports unsupported capabilities distinctly", async () => {
    const manifest = normalizeManifest({
      project: { name: "example", owner: "acme", visibility: "public" },
      archetype: { kind: "node-ts-service" },
      github: { createRepo: false }
    });
    const calls: Array<{ method: string; endpoint: string; payload?: unknown }> = [];
    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async (method: string, endpoint: string) => {
        if (endpoint === "/repos/acme/example") {
          return { id: 42, name: "example", full_name: "acme/example", private: false, visibility: "public" };
        }
        if (endpoint.startsWith("/repos/acme/example/labels/")) return undefined;
        return undefined;
      },
      api: async (method: string, endpoint: string, payload?: unknown) => {
        calls.push({ method, endpoint, payload });
        if (endpoint === "/users/acme") return { login: "acme", type: "Organization" };
        if (endpoint === "/repos/acme/example/private-vulnerability-reporting" && method === "PUT") {
          throw new Error("gh: private vulnerability reporting is not available for this plan (HTTP 422)");
        }
        return {};
      }
    };

    const actions = await applyGitHub(manifest, client as never);

    expect(calls).toContainEqual(expect.objectContaining({
      method: "PATCH",
      endpoint: "/repos/acme/example",
      payload: expect.objectContaining({
        security_and_analysis: expect.objectContaining({
          secret_scanning: { status: "enabled" },
          secret_scanning_push_protection: { status: "enabled" }
        })
      })
    }));
    const securityPatch = calls.find((call) =>
      call.method === "PATCH" && call.endpoint === "/repos/acme/example" &&
      call.payload && typeof call.payload === "object" && "security_and_analysis" in call.payload
    );
    expect(securityPatch?.payload).not.toHaveProperty("security_and_analysis.dependabot_security_updates");
    expect(calls).toContainEqual(expect.objectContaining({ method: "PUT", endpoint: "/repos/acme/example/vulnerability-alerts" }));
    expect(calls).toContainEqual(expect.objectContaining({ method: "PUT", endpoint: "/repos/acme/example/automated-security-fixes" }));
    expect(calls).toContainEqual(expect.objectContaining({
      method: "POST",
      endpoint: "/repos/acme/example/actions/variables",
      payload: { name: "DEPENDENCY_REVIEW_ENABLED", value: "true" }
    }));
    expect(actions.map((action) => action.id)).toContain("security-private-reporting-unsupported");
    expect(actions.find((action) => action.id === "security-private-reporting-unsupported")?.description).toContain("remediation");
  });

  it("fails closed on ambiguous GitHub security authorization or validation errors", async () => {
    const manifest = normalizeManifest({
      project: { name: "example", owner: "acme", visibility: "public" },
      archetype: { kind: "node-ts-service" },
      github: { createRepo: false }
    });
    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async (method: string, endpoint: string) => endpoint === "/repos/acme/example"
        ? { name: "example", full_name: "acme/example", private: false, visibility: "public" }
        : undefined,
      api: async (method: string, endpoint: string, payload?: unknown) => {
        if (endpoint === "/users/acme") return { login: "acme", type: "Organization" };
        if (endpoint === "/repos/acme/example" && method === "PATCH" && payload && typeof payload === "object" && "security_and_analysis" in payload) {
          throw new Error("gh: Validation Failed (HTTP 422)");
        }
        return {};
      }
    };

    await expect(applyGitHub(manifest, client as never)).rejects.toThrow("Validation Failed");
  });

  it("defaults GitHub review protection to require approval from someone other than the last pusher", () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme"
      },
      archetype: {
        kind: "generic-empty"
      }
    });

    expect(manifest.github.autoMerge).toBe(true);
    expect(manifest.github.requireLastPushApproval).toBe(true);
  });

  it("updates drifted labels and leaves matching labels alone", async () => {
    const manifest = normalizeManifest({
      project: {
        name: "example",
        owner: "acme"
      },
      archetype: {
        kind: "generic-empty"
      },
      github: {
        createRepo: false,
        issueLabels: [
          {
            name: "area:frontend",
            color: "1f77b4",
            description: "Frontend and user-interface work."
          },
          {
            name: "risk:high",
            color: "d93f0b",
            description: "High implementation or operational risk."
          }
        ]
      }
    });

    const calls: Array<{ method: string; endpoint: string; payload?: unknown }> = [];
    const client = {
      isAvailable: async () => true,
      isAuthenticated: async () => true,
      tryApi: async (method: string, endpoint: string) => {
        calls.push({ method, endpoint });
        if (endpoint === "/repos/acme/example") {
          return { name: "example", full_name: "acme/example", private: true, visibility: "private" };
        }
        if (endpoint === "/repos/acme/example/labels/area%3Afrontend") {
          return {
            name: "area:frontend",
            color: "1f77b4",
            description: "Frontend and user-interface work."
          };
        }
        if (endpoint === "/repos/acme/example/labels/risk%3Ahigh") {
          return {
            name: "risk:high",
            color: "cccccc",
            description: "Old description."
          };
        }
        return undefined;
      },
      api: async (method: string, endpoint: string, payload?: unknown) => {
        calls.push({ method, endpoint, payload });
        if (endpoint === "/users/acme") {
          return { login: "acme", type: "Organization" };
        }
        return {};
      }
    };

    await applyGitHub(manifest, client as never);

    const labelWrites = calls.filter((call) => call.endpoint.includes("/labels/") && call.method === "PATCH");
    expect(labelWrites).toEqual([
      {
        method: "PATCH",
        endpoint: "/repos/acme/example/labels/risk%3Ahigh",
        payload: {
          name: "risk:high",
          color: "d93f0b",
          description: "High implementation or operational risk."
        }
      }
    ]);
  });
});

const RELEASE_ENDPOINT = "/repos/acme/example/environments/release-publish";
const BRANCH_ENDPOINT = "/repos/acme/example/branches/main";
type ReleaseCall = { method: string; endpoint: string; payload?: unknown };

function releaseManifest(reviewers = ["alice"]) {
  return normalizeManifest({
    project: { name: "example", owner: "acme", visibility: "private" },
    archetype: { kind: "generic-empty" },
    github: { createRepo: false, reviewers: [] },
    environments: {
      "release-publish": { reviewers, requireApproval: true, preventSelfReview: true, branches: ["main"] }
    }
  } as never);
}

function releaseRemote(reviewers = [{ type: "User", reviewer: { id: 7 } }]) {
  return {
    name: "release-publish",
    protection_rules: [{ type: "required_reviewers", prevent_self_review: true, reviewers }],
    deployment_branch_policy: { protected_branches: true, custom_branch_policies: false }
  };
}

const protectedBranch = { name: "main", protected: true };
const classicProtection = { url: `https://api.github.com${BRANCH_ENDPOINT}/protection`, enforce_admins: { enabled: true } };

function releaseClient(options: {
  environments?: unknown[];
  branch?: unknown;
  protection?: unknown;
  user?: unknown;
  branchRead?: (read: number) => unknown;
  readError?: Error;
  putError?: Error;
} = {}) {
  const calls: ReleaseCall[] = [];
  let reads = 0;
  let branchReads = 0;
  const client = {
    isAvailable: async () => true,
    isAuthenticated: async () => true,
    getReleaseEnvironment: async () => {
      calls.push({ method: "GET", endpoint: RELEASE_ENDPOINT });
      if (options.readError) throw options.readError;
      return (options.environments ?? [undefined, releaseRemote()])[reads++];
    },
    tryApi: async (method: string, endpoint: string) => {
      calls.push({ method, endpoint });
      return endpoint === PUBLIC_REPO_ENDPOINT ? { ...publicRepo(), private: true, visibility: "private" } : undefined;
    },
    api: async (method: string, endpoint: string, payload?: unknown) => {
      calls.push({ method, endpoint, payload });
      if (endpoint === "/users/acme") return { login: "acme", type: "User" };
      if (endpoint.startsWith("/users/")) return "user" in options ? options.user : { id: 7, type: "User" };
      if (endpoint.startsWith("/orgs/") && endpoint.includes("/teams/")) return { id: 7 };
      if (method === "GET" && endpoint === BRANCH_ENDPOINT) {
        return options.branchRead ? options.branchRead(++branchReads) : "branch" in options ? options.branch : protectedBranch;
      }
      if (method === "GET" && endpoint === `${BRANCH_ENDPOINT}/protection`) {
        return "protection" in options ? options.protection : classicProtection;
      }
      if (method === "PUT" && endpoint === RELEASE_ENDPOINT && options.putError) throw options.putError;
      return {};
    }
  };
  return { calls, client };
}

function releaseWrites(calls: ReleaseCall[]) {
  return calls.filter((call) => call.endpoint === RELEASE_ENDPOINT && call.method !== "GET");
}

describe("strict optional release-publish provisioning", () => {
  it("adds a read-only authenticated plan with the protected-branches and broad-writer limits", async () => {
    const { calls, client } = releaseClient();
    const actions = await planGitHub(releaseManifest(), client as never);
    const release = actions.find((action) => action.id === "environment-release-publish");
    expect(release?.description).toContain("protected branches");
    expect(release?.description).toContain("unverified");
    expect(release?.description).toContain("Administrators");
    expect(release?.description).toContain("broad writer");
    expect(calls.every((call) => call.method === "GET")).toBe(true);
    expect(calls.some((call) => call.endpoint === RELEASE_ENDPOINT)).toBe(false);
  });

  it("creates the absent target once with full protections and verifies it", async () => {
    const { calls, client } = releaseClient();
    const actions = await applyGitHub(releaseManifest(), client as never);
    expect(releaseWrites(calls)).toEqual([{
      method: "PUT", endpoint: RELEASE_ENDPOINT,
      payload: {
        wait_timer: 0, reviewers: [{ type: "User", id: 7 }], prevent_self_review: true,
        deployment_branch_policy: { protected_branches: true, custom_branch_policies: false }
      }
    }]);
    expect(calls.filter((call) => call.endpoint === BRANCH_ENDPOINT && call.method === "GET")).toHaveLength(2);
    expect(actions.find((action) => action.id === "environment-release-publish")?.description).toContain("at readback");
    const identityIndex = calls.findIndex((call) => call.endpoint === "/users/alice");
    expect(calls.findIndex((call) => call.method !== "GET")).toBeGreaterThan(identityIndex);
  });

  it("does not rewrite matching existing policy and preserves additional protections", async () => {
    const existing = releaseRemote();
    const value = { ...existing, protection_rules: [...existing.protection_rules, { type: "wait_timer", wait_timer: 30 }] };
    const { calls, client } = releaseClient({ environments: [value] });
    const actions = await applyGitHub(releaseManifest(), client as never);
    expect(releaseWrites(calls)).toEqual([]);
    expect(value.protection_rules).toHaveLength(2);
    expect(actions.find((action) => action.id === "environment-release-publish")?.description).toContain("without rewriting");
    expect(actions.find((action) => action.id === "environment-release-publish")?.description).toContain("outside this capability");
  });

  it("compares typed identities independently of order", async () => {
    const existing = releaseRemote([{ type: "Team", reviewer: { id: 7 } }, { type: "User", reviewer: { id: 7 } }]);
    const { calls, client } = releaseClient({ environments: [existing] });
    await applyGitHub(releaseManifest(["alice", "acme/release"]), client as never);
    expect(releaseWrites(calls)).toEqual([]);
    expect(calls.some((call) => call.endpoint === "/orgs/acme/teams/release")).toBe(true);
  });

  for (const invalid of [null, {}, { reviewers: [] }, { requireApproval: false }, { preventSelfReview: false }, { branches: [] }, { branches: ["other"] }, { extra: true }]) {
    it(`rejects programmatic invalid policy before any API call: ${JSON.stringify(invalid)}`, async () => {
      const manifest = releaseManifest();
      (manifest.environments as Record<string, unknown>)["release-publish"] = invalid === null || Object.keys(invalid).length === 0
        ? invalid : { ...manifest.environments["release-publish"], ...invalid };
      const { calls, client } = releaseClient();
      await expect(applyGitHub(manifest, client as never)).rejects.toThrow("release-publish");
      expect(calls).toEqual([]);
      await expect(planGitHub(manifest, client as never)).rejects.toThrow("release-publish");
      expect(calls).toEqual([]);
    });
  }

  for (const user of [undefined, {}, { id: 0, type: "User" }, { id: -1, type: "User" }, { id: 1.5, type: "User" }, { id: Number.MAX_SAFE_INTEGER + 1, type: "User" }, { id: "7", type: "User" }, { id: 7, type: "Organization" }, { id: 7, type: "Bot" }]) {
    it(`rejects invalid resolved user identity before any mutation: ${JSON.stringify(user)}`, async () => {
      const { calls, client } = releaseClient({ user });
      await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("unique valid user/team");
      expect(calls.every((call) => call.method === "GET")).toBe(true);
    });
  }

  for (const reviewers of [["alice", "@alice"], ["acme/release/extra"], ["acme:release:extra"], ["../alice"]]) {
    it(`rejects aliases or ambiguous reviewer targets before mutations: ${reviewers.join(",")}`, async () => {
      const { calls, client } = releaseClient();
      await expect(applyGitHub(releaseManifest(reviewers), client as never)).rejects.toThrow("unique valid user/team");
      expect(calls.every((call) => call.method === "GET")).toBe(true);
    });
  }

  for (const branch of [undefined, {}, { name: "other", protected: true }, { name: "main", protected: false }, { name: "main", protected: "true" }]) {
    it(`blocks the release target without a verified protected default branch: ${JSON.stringify(branch)}`, async () => {
      const { calls, client } = releaseClient({ branch });
      await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("no verified classic protection");
      expect(releaseWrites(calls)).toEqual([]);
      expect(calls.some((call) => call.endpoint === RELEASE_ENDPOINT)).toBe(false);
    });
  }

  for (const protection of [
    undefined, {}, { url: "" }, { url: "https://api.github.com/protection", enforce_admins: {} },
    { ...classicProtection, url: "invalid" },
    { ...classicProtection, url: `http://api.github.com${BRANCH_ENDPOINT}/protection` },
    { ...classicProtection, url: "https://api.github.com/repos/acme/example/branches/other/protection" }
  ]) {
    it(`rejects missing or malformed classic protection proof: ${JSON.stringify(protection)}`, async () => {
      const { calls, client } = releaseClient({ protection });
      await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("no verified classic protection");
      expect(releaseWrites(calls)).toEqual([]);
    });
  }

  const mismatches: Array<[string, () => unknown]> = [
    ["missing environment", () => undefined],
    ["wrong name", () => ({ ...releaseRemote(), name: "prod" })],
    ["malformed environment", () => null],
    ["missing rules", () => ({ ...releaseRemote(), protection_rules: undefined })],
    ["empty rules", () => ({ ...releaseRemote(), protection_rules: [] })],
    ["malformed rule", () => ({ ...releaseRemote(), protection_rules: [null] })],
    ["duplicate reviewer rules", () => ({ ...releaseRemote(), protection_rules: [...releaseRemote().protection_rules, ...releaseRemote().protection_rules] })],
    ["self-review allowed", () => ({ ...releaseRemote(), protection_rules: [{ ...releaseRemote().protection_rules[0], prevent_self_review: false }] })],
    ["missing reviewers", () => ({ ...releaseRemote(), protection_rules: [{ type: "required_reviewers", prevent_self_review: true }] })],
    ["wrong reviewer", () => releaseRemote([{ type: "User", reviewer: { id: 8 } }])],
    ["wrong reviewer type", () => releaseRemote([{ type: "Team", reviewer: { id: 7 } }])],
    ["invalid reviewer id", () => releaseRemote([{ type: "User", reviewer: { id: 0 } }])],
    ["extra reviewer", () => releaseRemote([{ type: "User", reviewer: { id: 7 } }, { type: "User", reviewer: { id: 8 } }])],
    ["wrong branch flags", () => ({ ...releaseRemote(), deployment_branch_policy: { protected_branches: false, custom_branch_policies: false } })],
    ["custom branch policies", () => ({ ...releaseRemote(), deployment_branch_policy: { protected_branches: true, custom_branch_policies: true } })],
    ["missing branch flags", () => ({ ...releaseRemote(), deployment_branch_policy: {} })]
  ];
  for (const [description, value] of mismatches) {
    it(`does not report success after an incorrect readback: ${description}`, async () => {
      const { calls, client } = releaseClient({ environments: [undefined, value()] });
      await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("potentially partial");
      expect(releaseWrites(calls)).toHaveLength(1);
    });
    if (description !== "missing environment") {
      it(`preserves conflicting existing environment: ${description}`, async () => {
        const { calls, client } = releaseClient({ environments: [value()] });
        await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("separate review");
        expect(releaseWrites(calls)).toEqual([]);
      });
    }
  }

  it("does not retry a protection-plan-limited release PUT with a bare payload", async () => {
    const { calls, client } = releaseClient({ putError: new Error("billing plan required reviewers protection rule HTTP422 BODY_CANARY") });
    await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("potentially partial");
    expect(releaseWrites(calls)).toHaveLength(1);
    expect(releaseWrites(calls)[0]?.payload).not.toEqual({});
  });

  it("rejects duplicate typed reviewer identities even when the count matches", async () => {
    const duplicate = releaseRemote([{ type: "User", reviewer: { id: 7 } }, { type: "User", reviewer: { id: 7 } }]);
    const { calls, client } = releaseClient({ environments: [duplicate] });
    await expect(applyGitHub(releaseManifest(["alice", "acme/release"]), client as never)).rejects.toThrow("separate review");
    expect(releaseWrites(calls)).toEqual([]);
  });

  it("rechecks protection after the environment write and stops on intervening loss", async () => {
    const { calls, client } = releaseClient({ branchRead: (read) => ({ name: "main", protected: read === 1 }) });
    await expect(applyGitHub(releaseManifest(), client as never)).rejects.toThrow("potentially partial");
    expect(releaseWrites(calls)).toHaveLength(1);
  });
});

function releaseHttpClient(
  environmentResponse: (read: number) => CommandResult,
  target = { owner: "acme", repo: "example", branch: "main", protectionUrl: classicProtection.url },
  listResponse: (page: number) => CommandResult = () => framedResponse(200, JSON.stringify({ total_count: 0, environments: [] }))
) {
  const calls: ReleaseCall[] = [];
  const repoEndpoint = `/repos/${target.owner}/${target.repo}`;
  const branchEndpoint = `${repoEndpoint}/branches/${encodeURIComponent(target.branch)}`;
  const releaseEndpoint = `${repoEndpoint}/environments/release-publish`;
  let reads = 0;
  const runner: CommandRunner = async (_command, args = [], options) => {
    if (args[0] !== "api") return { stdout: "", stderr: "", exitCode: 0 };
    const endpoint = args.find((arg) => arg.startsWith("/"))!;
    const method = args[args.indexOf("--method") + 1]!;
    calls.push({ method, endpoint, ...(options?.input ? { payload: JSON.parse(options.input) } : {}) });
    if (endpoint === releaseEndpoint && method === "GET") return environmentResponse(++reads);
    const listPage = endpoint.startsWith(`${repoEndpoint}/environments?per_page=100&page=`)
      ? Number(endpoint.split("page=").at(-1)) : undefined;
    if (listPage !== undefined && method === "GET") return listResponse(listPage);
    let body: unknown = {};
    if (endpoint === repoEndpoint) body = { ...publicRepo(), private: true, visibility: "private" };
    if (endpoint === `/users/${target.owner}`) body = { login: "acme", type: "User" };
    if (endpoint === "/users/alice") body = { id: 7, type: "User" };
    if (endpoint === branchEndpoint && method === "GET") body = { name: target.branch, protected: true };
    if (endpoint === `${branchEndpoint}/protection` && method === "GET") {
      body = { ...classicProtection, url: target.protectionUrl };
    }
    return { stdout: JSON.stringify(body), stderr: "", exitCode: 0 };
  };
  return { calls, client: new GitHubClient({ runner }) };
}

function framedResponse(status: number, body: string, stderr = "", exitCode = status === 200 ? 0 : 1): CommandResult {
  return { stdout: `HTTP/2.0 ${status} ${status === 200 ? "OK" : "Not Found"}\nContent-Type: application/json\r\n\r\n${body}`, stderr, exitCode };
}

describe("canonical repository casing in release branch protection", () => {
  const validTargets = [
    { owner: "ACME", repo: "example", branch: "main", protectionUrl: classicProtection.url },
    { owner: "acme", repo: "EXAMPLE", branch: "main", protectionUrl: classicProtection.url },
    { owner: "ACME", repo: "EXAMPLE", branch: "main", protectionUrl: "https://api.github.com/repos/Acme/Example/branches/main/protection" },
    { owner: "ACME", repo: "EXAMPLE", branch: "Release/Ready", protectionUrl: "https://github.example.com/api/v3/repos/Acme/Example/branches/Release/Ready/protection" },
    { owner: "ACME", repo: "EXAMPLE", branch: "Release/Ready", protectionUrl: "https://github.example.com/api/v3/repos/Acme/Example/branches/Release%2FReady/protection" }
  ];
  for (const target of validTargets) {
    it(`accepts canonical repository casing for ${target.owner}/${target.repo} at ${target.protectionUrl}`, async () => {
      const manifest = releaseManifest();
      manifest.project.owner = target.owner;
      manifest.project.name = target.repo;
      manifest.project.defaultBranch = target.branch;
      manifest.environments["release-publish"]!.branches = [target.branch];
      const { calls, client } = releaseHttpClient(() => framedResponse(200, JSON.stringify(releaseRemote())), target);
      await expect(applyGitHub(manifest, client)).resolves.toContainEqual(
        expect.objectContaining({ id: "environment-release-publish" })
      );
      expect(calls.filter((call) => call.method !== "GET" && call.endpoint.endsWith("/environments/release-publish"))).toEqual([]);
    });
  }

  const invalidUrls = [
    "https://api.github.com/repos/acme/example/branches/release/Ready/protection",
    "https://api.github.com/repos/acme/example/branches/Release%2Fready/protection",
    "https://api.github.com/repos/acme/other/branches/Release%2FReady/protection",
    "https://api.github.com/repos/other/example/branches/Release%2FReady/protection",
    "https://api.github.com/repos/acme/example/branches/Release%ZZReady/protection"
  ];
  for (const protectionUrl of invalidUrls) {
    it(`rejects wrong or malformed branch protection targets: ${protectionUrl}`, async () => {
      const target = { owner: "acme", repo: "example", branch: "Release/Ready", protectionUrl };
      const manifest = releaseManifest();
      manifest.project.defaultBranch = target.branch;
      manifest.environments["release-publish"]!.branches = [target.branch];
      const { calls, client } = releaseHttpClient(() => framedResponse(200, JSON.stringify(releaseRemote())), target);
      await expect(applyGitHub(manifest, client)).rejects.toThrow("no verified classic protection");
      expect(calls.filter((call) => call.method !== "GET" && call.endpoint.endsWith("/environments/release-publish"))).toEqual([]);
    });
  }
});

describe("release absence uses captured HTTP status in the actual client", () => {
  const missing = JSON.stringify({ message: "Not Found", documentation_url: "https://docs.github.com/rest", status: "404" });
  it("accepts actual endpoint404, writes once and validates the actual client readback", async () => {
    const { calls, client } = releaseHttpClient((read) => read === 1
      ? framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")
      : framedResponse(200, JSON.stringify(releaseRemote())));
    const actions = await applyGitHub(releaseManifest(), client);
    expect(releaseWrites(calls)).toHaveLength(1);
    expect(actions.some((action) => action.id === "environment-release-publish")).toBe(true);
    const inventoryRead = calls.findIndex((call) => call.endpoint === "/repos/acme/example/environments?per_page=100&page=1");
    expect(inventoryRead).toBeGreaterThanOrEqual(0);
    expect(inventoryRead).toBeLessThan(calls.findIndex((call) => call.endpoint === RELEASE_ENDPOINT && call.method === "PUT"));
  });

  for (const [name, listResponse] of [
    ["denied list", () => framedResponse(403, '{"message":"Forbidden"}', "gh: Forbidden (HTTP 403)\n")],
    ["masked list", () => framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")],
    ["listed existing target", () => framedResponse(200, JSON.stringify({ total_count: 1, environments: [{ id: 1, name: "Release-Publish" }] }))],
    ["incomplete list", () => framedResponse(200, JSON.stringify({ total_count: 1, environments: [] }))]
  ] as const) {
    it(`never overwrites policy after an ambiguous GET404 and ${name}`, async () => {
      const { calls, client } = releaseHttpClient((read) => read === 1
        ? framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")
        : framedResponse(200, JSON.stringify(releaseRemote())), undefined, listResponse);
      await expect(applyGitHub(releaseManifest(), client)).rejects.toThrow("release-publish read UNKNOWN:");
      expect(releaseWrites(calls)).toEqual([]);
    });
  }

  it("does not overwrite an existing mixed-case target discovered only on the last page", async () => {
    const first = Array.from({ length: 100 }, (_, index) => ({ id: index + 1, name: `environment-${index + 1}` }));
    const { calls, client } = releaseHttpClient((read) => read === 1
      ? framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")
      : framedResponse(200, JSON.stringify(releaseRemote())), undefined, (page) => framedResponse(200, JSON.stringify({
        total_count: 101, environments: page === 1 ? first : [{ id: 101, name: "RELEASE-Publish" }]
      })));
    await expect(applyGitHub(releaseManifest(), client)).rejects.toThrow("release-publish read UNKNOWN:");
    expect(releaseWrites(calls)).toEqual([]);
    expect(calls.some((call) => call.endpoint.endsWith("page=2"))).toBe(true);
  });

  it.each(["Release-Publish", "RELEASE-PUBLISH"])("preserves matching existing %s without PUT", async (name) => {
    const { calls, client } = releaseHttpClient(() => framedResponse(200, JSON.stringify({ ...releaseRemote(), name })));
    await expect(applyGitHub(releaseManifest(), client)).resolves.toContainEqual(expect.objectContaining({ id: "environment-release-publish" }));
    expect(releaseWrites(calls)).toEqual([]);
    expect(calls.some((call) => call.endpoint.includes("/environments?"))).toBe(false);
  });

  it("continues to reject a conflicting mixed-case existing target", async () => {
    const conflicting = { ...releaseRemote(), name: "Release-Publish", deployment_branch_policy: { protected_branches: false, custom_branch_policies: true } };
    const { calls, client } = releaseHttpClient(() => framedResponse(200, JSON.stringify(conflicting)));
    await expect(applyGitHub(releaseManifest(), client)).rejects.toThrow("separate review");
    expect(releaseWrites(calls)).toEqual([]);
  });

  it.each([null, 7, {}, ["release-publish"], " release-publish"])("rejects a nonmatching name without coercion %#", async (name) => {
    const { calls, client } = releaseHttpClient(() => framedResponse(200, JSON.stringify({ ...releaseRemote(), name })));
    await expect(applyGitHub(releaseManifest(), client)).rejects.toThrow("separate review");
    expect(releaseWrites(calls)).toEqual([]);
  });

  it("accepts preserved name casing at creation readback while verifying every policy field", async () => {
    const { calls, client } = releaseHttpClient((read) => read === 1
      ? framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")
      : framedResponse(200, JSON.stringify({ ...releaseRemote(), name: "Release-Publish" })));
    await expect(applyGitHub(releaseManifest(), client)).resolves.toContainEqual(expect.objectContaining({ id: "environment-release-publish" }));
    expect(releaseWrites(calls)).toHaveLength(1);
  });

  it("stops with safe partial-state diagnostics when actual readback fails after PUT", async () => {
    const { calls, client } = releaseHttpClient((read) => read === 1
      ? framedResponse(404, missing, "gh: Not Found (HTTP 404)\n")
      : framedResponse(500, '{"message":"BODY_CANARY"}', "HEADER_CANARY HTTP 500\n"));
    let error: unknown;
    try {
      await applyGitHub(releaseManifest(), client);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toContain("potentially partial");
    expect((error as Error).message).not.toMatch(/BODY_CANARY|HEADER_CANARY/);
    expect(releaseWrites(calls)).toHaveLength(1);
  });

  const errors: Array<[string, CommandResult]> = [
    ["raw text404", { stdout: missing, stderr: "HTTP 404", exitCode: 1 }],
    ["body404 with HTTP200", framedResponse(200, missing)],
    ["malformed404 JSON", framedResponse(404, '{"message":', "gh: Not Found (HTTP 404)\n")],
    ["malformed200 JSON", framedResponse(200, " ".repeat(404) + "invalid")],
    ["transport failure mentioning404", framedResponse(404, missing, "transport failed HTTP 404\n")],
    ["HTTP403", framedResponse(403, missing, "gh: Forbidden (HTTP 403)\n")],
    ["HTTP500", framedResponse(500, missing, "gh: Server error (HTTP 500)\n")]
  ];
  for (const [name, response] of errors) {
    it(`does not create an environment on ${name}`, async () => {
      const { calls, client } = releaseHttpClient(() => response);
      await expect(applyGitHub(releaseManifest(), client)).rejects.toThrow("release-publish");
      expect(releaseWrites(calls)).toEqual([]);
    });
  }
});
