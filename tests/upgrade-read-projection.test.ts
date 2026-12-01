import { describe, expect, it } from "vitest";
import { BrokerProtocolError, type BrokerReadRequest } from "../src/upgrade-read-protocol.js";
import { projectBrokerRead } from "../src/upgrade-read-projection.js";

const repository = "fixture/pilot";
const sha = "1".repeat(40);
const object = { sha, type: "commit" };
const repoIdentity = { id: 1, full_name: repository, private: false };

function project(request: BrokerReadRequest, input: unknown, expected: unknown) {
  expect(projectBrokerRead(request, input)).toStrictEqual(expected);
}

describe("broker public response projections", () => {
  it("retains repo identity, owner and active flags while omitting account and access metadata", () => {
    const response = { ...repoIdentity, name: "pilot", visibility: "public", default_branch: "main",
      fork: false, disabled: false, archived: false, owner: { id: 2, login: "fixture", type: "Organization" } };
    project({ kind: "repository", repository }, { ...response, permissions: { admin: true },
      owner: { ...response.owner, email: "omit" } }, response);
  });

  it("retains the Git graph coordinates, modes and blob data used by owned readers", () => {
    project({ kind: "head", repository, branch: "main" }, { ref: "refs/heads/main", object: { ...object, url: "omit" } },
      { ref: "refs/heads/main", object });
    project({ kind: "tagRef", repository, tag: "v1.2.3" }, { ref: "refs/tags/v1.2.3", object: { ...object, url: "omit" } },
      { ref: "refs/tags/v1.2.3", object });
    project({ kind: "tag", repository, sha }, { sha, object, tagger: { email: "omit" } }, { sha, object });
    project({ kind: "commit", repository, sha }, { sha, tree: { sha, url: "omit" }, message: "omit" }, { sha, tree: { sha } });
    const node = { path: "project.bootstrap.yaml", mode: "100644", type: "blob", sha, size: 1 };
    project({ kind: "tree", repository, sha }, { sha, truncated: false, tree: [{ ...node, url: "omit" }] },
      { sha, truncated: false, tree: [node] });
    project({ kind: "blob", repository, sha }, { sha, size: 1, encoding: "base64", content: "QQ==", url: "omit" },
      { sha, size: 1, encoding: "base64", content: "QQ==" });
    const ancestry = { status: "ahead", total_commits: 1, base_commit: { sha }, merge_base_commit: { sha }, commits: [{ sha }] };
    project({ kind: "compare", repository, base: sha, head: sha }, { ...ancestry, commits: [{ sha, author: "omit" }], files: ["omit"] },
      ancestry);
  });

  it("keeps the pilot PR binding and the issue discriminator", () => {
    const refs = { sha, ref: "main", repo: { id: 1 } };
    const pull = { number: 42, html_url: "https://github.com/fixture/pilot/pull/42", state: "closed",
      merged: true, merge_commit_sha: sha, head: refs, base: refs };
    project({ kind: "pull", repository, pull: 42 }, { ...pull, head: { ...refs, repo: { id: 1, private_details: "omit" } },
      metadata: "omit" }, pull);
    const issue = { number: 42, id: 12, html_url: "https://github.com/fixture/pilot/issues/42", comments: 1 };
    project({ kind: "issue", repository, issue: 42 }, { ...issue, pull_request: { url: "omit" } }, { ...issue, pull_request: true });
    project({ kind: "issue", repository, issue: 42 }, { ...issue, body: "omit" }, issue);
  });

  it("retains governance actor evidence and decision text exactly", () => {
    const comment = { id: 7, user: { id: 3, login: "reviewer", type: "User" },
      body: "# decision\n{\"kind\":\"cohort\"}", html_url: "https://github.com/fixture/pilot/issues/42#issuecomment-7",
      url: "https://api.github.com/repos/fixture/pilot/issues/comments/7",
      issue_url: "https://api.github.com/repos/fixture/pilot/issues/42",
      created_at: "2026-11-01T02:00:00Z", updated_at: "2026-11-01T02:00:00Z" };
    project({ kind: "comments", repository, issue: 42, page: 1 },
      [{ ...comment, author_association: "omit", user: { ...comment.user, email: "omit" } }], [comment]);
  });

  it("preserves CI workflow, run and selected job bindings and evidence order", () => {
    const workflow = { id: 11, path: ".github/workflows/extended-validation.yml", name: "Extended Validation", state: "active" };
    project({ kind: "workflow", repository }, { ...workflow, badge_url: "omit" }, workflow);
    const run = { id: 6, run_attempt: 2, check_suite_id: 9, workflow_id: 11, path: workflow.path, name: workflow.name,
      head_sha: sha, head_branch: "main", event: "push", html_url: "https://github.com/fixture/pilot/actions/runs/6",
      created_at: "2026-11-01T02:00:00Z", updated_at: "2026-11-01T02:01:00Z", status: "completed", conclusion: "success",
      run_started_at: "2026-11-01T02:00:00Z", repository: repoIdentity, head_repository: repoIdentity,
      referenced_workflows: [] };
    const providerRun = { node_id: "omit", ...run, repository: { ...repoIdentity, permissions: "omit" } };
    project({ kind: "run", repository, run: 6 }, providerRun, run);
    project({ kind: "workflowRuns", repository, workflow: 11, branch: "main", head: sha, page: 1 },
      { total_count: 1, workflow_runs: [providerRun], optional: "omit" }, { total_count: 1, workflow_runs: [run] });
    project({ kind: "run", repository, run: 6 }, { ...providerRun, referenced_workflows: [{ path: "omit" }] },
      { ...run, referenced_workflows: [null] });

    const step = { name: "Validate", number: 1, started_at: "2026-11-01T02:00:00Z",
      completed_at: "2026-11-01T02:01:00Z", conclusion: "success", status: "completed" };
    const job = { id: 8, run_id: 6, run_attempt: 2, head_sha: sha, head_branch: "main", workflow_name: "Extended Validation",
      name: "Validate", html_url: "https://github.com/fixture/pilot/actions/runs/6/job/8",
      check_run_url: "https://api.github.com/repos/fixture/pilot/check-runs/10", status: "completed", conclusion: "success",
      started_at: step.started_at, completed_at: step.completed_at, steps: [step] };
    expect(JSON.stringify(projectBrokerRead({ kind: "jobs", repository, run: 6, attempt: 2, page: 1 },
      { total_count: 1, jobs: [{ ...job, runner_name: "omit", steps: [{ ...step, metadata: "omit" }] }] })))
      .toBe(JSON.stringify({ total_count: 1, jobs: [job] }));

    const check = { id: 10, head_sha: sha, name: job.name, html_url: job.html_url, status: job.status, conclusion: job.conclusion,
      app: { id: 15368 }, check_suite: { id: 9 }, started_at: step.started_at, completed_at: step.completed_at };
    expect(JSON.stringify(projectBrokerRead({ kind: "check", repository, check: 10 },
      { output: { text: "omit" }, ...check, app: { ...check.app, internal_setting: "omit" } }))).toBe(JSON.stringify(check));
  });

  it("rejects malformed selected fields instead of forwarding nested data", () => {
    expect(() => projectBrokerRead({ kind: "blob", repository, sha }, { sha, content: { value: "omit" } }))
      .toThrow(BrokerProtocolError);
    expect(() => projectBrokerRead({ kind: "jobs", repository, run: 6, attempt: 2, page: 1 }, { jobs: {} }))
      .toThrow(BrokerProtocolError);
    expect(() => projectBrokerRead({ kind: "repository", repository }, { owner: null }))
      .toThrow(BrokerProtocolError);
  });
});
