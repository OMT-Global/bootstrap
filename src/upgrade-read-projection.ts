import { BrokerProtocolError, type BrokerReadRequest } from "./upgrade-read-protocol.js";

type Project = (value: unknown) => unknown;

function scalar(value: unknown): string | number | boolean | null {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  throw new BrokerProtocolError();
}

function projectList(project: Project): Project {
  return (value) => {
    if (!Array.isArray(value)) throw new BrokerProtocolError();
    return value.map(project);
  };
}

function projectFields(names: readonly string[], nested: Readonly<Record<string, Project>> = {}): Project {
  return (value) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new BrokerProtocolError();
    const fields: Record<string, unknown> = {};
    for (const [name, field] of Object.entries(value)) {
      if (Object.hasOwn(nested, name)) fields[name] = nested[name]!(field);
      else if (names.includes(name)) fields[name] = scalar(field);
    }
    return fields;
  };
}

const id = projectFields(["id"]);
const sha = projectFields(["sha"]);
const refObject = projectFields(["sha", "type"]);
const repositoryIdentity = projectFields(["id", "full_name", "private"]);
const pullRef = projectFields(["sha", "ref"], { repo: id });
const step = projectFields(["number", "name", "status", "conclusion", "started_at", "completed_at"]);
const run = projectFields([
  "id", "run_attempt", "check_suite_id", "workflow_id", "path", "name", "head_sha", "head_branch", "event",
  "html_url", "created_at", "updated_at", "status", "conclusion", "run_started_at",
], {
  repository: repositoryIdentity,
  head_repository: repositoryIdentity,
  referenced_workflows: projectList(() => null),
});
const job = projectFields([
  "id", "run_id", "run_attempt", "head_sha", "head_branch", "workflow_name", "name", "html_url", "check_run_url",
  "status", "conclusion", "started_at", "completed_at",
], { steps: (value) => value === null ? value : projectList(step)(value) });
const ref = projectFields(["ref"], { object: refObject });

const publicFields: Readonly<Record<BrokerReadRequest["kind"], Project>> = {
  repository: projectFields(["id", "name", "full_name", "private", "visibility", "default_branch", "fork", "archived", "disabled"], {
    owner: projectFields(["id", "login", "type"]),
  }),
  head: ref,
  tagRef: ref,
  commit: projectFields(["sha"], { tree: sha }),
  tree: projectFields(["sha", "truncated"], { tree: projectList(projectFields(["path", "mode", "type", "sha", "size"])) }),
  blob: projectFields(["sha", "size", "encoding", "content"]),
  tag: projectFields(["sha"], { object: refObject }),
  compare: projectFields(["status", "total_commits"], {
    base_commit: sha, merge_base_commit: sha, commits: projectList(sha),
  }),
  pull: projectFields(["number", "html_url", "state", "merged", "merge_commit_sha"], { head: pullRef, base: pullRef }),
  issue: projectFields(["number", "id", "html_url", "comments"], { pull_request: Boolean }),
  comments: projectList(projectFields(["id", "body", "html_url", "url", "issue_url", "created_at", "updated_at"], {
    user: projectFields(["id", "login", "type"]),
  })),
  workflow: projectFields(["id", "path", "name", "state"]),
  workflowRuns: projectFields(["total_count"], { workflow_runs: projectList(run) }),
  run,
  jobs: projectFields(["total_count"], { jobs: projectList(job) }),
  check: projectFields(["id", "head_sha", "name", "html_url", "status", "conclusion", "started_at", "completed_at"], {
    app: id, check_suite: id,
  }),
};

/**
 * Project token-backed responses before releasing them from the broker. The original anonymous
 * document is still the digest input for pull requests, check runs and job steps.
 */
export function projectBrokerRead(request: BrokerReadRequest, value: unknown): unknown {
  return publicFields[request.kind](value);
}
