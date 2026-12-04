import { createHash, type KeyObject, verify } from "node:crypto";
import { performance } from "node:perf_hooks";
import { z } from "zod";

import { controlBase, controlDigest, controlTime, parsePrivateControl } from "./private-provenance-control.js";
import type { BrokerControllerProof, BrokerEndpoint } from "./upgrade-read-channel.js";
import { createReadAppIssuer, type ReadAppLease, type ReadPermissions } from "./upgrade-read-issuer.js";
import { brokerReadLink, brokerReadPath, brokerReadRole, isBrokerPage, parseBrokerReadPath,
  type BrokerReadRequest } from "./upgrade-read-protocol.js";
import { projectBrokerRead } from "./upgrade-read-projection.js";
import { ObservationFailure, objectId, record, repositoryPath, verifyPublicTree } from "./upgrade-public-read.js";

const CONTROLLER = { id: 1194768990, repository: "OMT-Global/bootstrap" };
const FLOW = { id: 1232476439, repository: "OMT-Global/flow" };
const INVOCATION_MS = 300_000;
const positive = z.number().int().positive().safe();
const oid = z.string().length(40).regex(/^[0-9a-f]+$/);
const repository = z.string().max(140).superRefine((name, ctx) => {
  try { repositoryPath(name); } catch { ctx.addIssue({ code: "custom", message: "Invalid enrolled repository" }); }
});
const enrolledRepository = z.object({
  id: positive,
  repository,
  inventory: z.boolean(),
  pilot: z.boolean(),
  historical: z.boolean().optional(),
  governanceIssue: positive.optional(),
  publishedCommits: z.array(oid).max(128).optional()
}).strict();
const readPermission = z.literal("read").optional();
const enrollmentSchema = z.object({
  ...controlBase("bootstrap-fleet-public-read"),
  epoch: z.number().int().nonnegative().safe(),
  issuedAt: controlTime,
  expiresAt: controlTime,
  controllerSha256: controlDigest,
  app: z.object({
    appId: positive,
    installationId: positive,
    organizationId: positive,
    organization: z.literal("OMT-Global"),
    permissions: z.object({
      metadata: z.literal("read"),
      contents: z.literal("read"),
      issues: readPermission,
      actions: readPermission,
      checks: readPermission
    }).strict()
  }).strict(),
  repositories: z.array(enrolledRepository).min(2).max(500)
}).strict();
type EnrolledRepository = z.infer<typeof enrolledRepository>;
type Enrollment = z.infer<typeof enrollmentSchema>;
type ReadRole = ReturnType<typeof brokerReadRole>;

const permissions: Record<ReadRole, ReadPermissions> = {
  objects: { metadata: "read", contents: "read" },
  governance: { metadata: "read", issues: "read" },
  ci: { metadata: "read", actions: "read", checks: "read" }
};
type LaunchTrust = Readonly<{
  ownerSigningKey: KeyObject;
  minimumEpoch: number;
  verifiedControllerSha256: string;
  organizationId: number;
}>;

function demand(condition: unknown, code = "invalid-response"): asserts condition {
  if (!condition) throw new ObservationFailure(code);
}

function readEnrollment(bytes: Uint8Array, signature: Uint8Array, trust: LaunchTrust, now: number): Enrollment {
  try {
    const input = Buffer.from(bytes);
    const value = enrollmentSchema.parse(parsePrivateControl(input, 128 * 1024, 10));
    demand(trust.ownerSigningKey.type === "public" && trust.ownerSigningKey.asymmetricKeyType === "ed25519"
      && signature.byteLength === 64 && verify(null, input, trust.ownerSigningKey, Buffer.from(signature)));
    demand(Number.isSafeInteger(trust.minimumEpoch) && trust.minimumEpoch >= 0 && value.epoch >= trust.minimumEpoch
      && value.controllerSha256 === trust.verifiedControllerSha256 && value.app.organizationId === trust.organizationId
      && Date.parse(value.issuedAt) <= now && now < Date.parse(value.expiresAt));
    const names = new Set(value.repositories.map((row) => row.repository.toLowerCase()));
    const ids = new Set(value.repositories.map((row) => row.id));
    demand(names.size === value.repositories.length && ids.size === names.size);
    for (const row of value.repositories) {
      demand(row.repository.startsWith(value.app.organization + "/") && (row.governanceIssue === undefined || value.app.permissions.issues)
        && (!row.pilot || value.app.permissions.actions && value.app.permissions.checks));
    }
    demand([CONTROLLER, FLOW].every((fixed) => value.repositories.some((row) =>
      row.id === fixed.id && row.repository === fixed.repository && row.inventory)));
    return value;
  } catch { throw new ObservationFailure("broker-enrollment"); }
}

function repositoryIdentity(input: unknown, row: EnrolledRepository, app: Enrollment["app"]) {
  const repo = record(input);
  const owner = record(repo.owner);
  demand(repo.id === row.id && repo.full_name === row.repository && owner.id === app.organizationId
    && owner.login === app.organization && owner.type === "Organization" && repo.private === false && repo.visibility === "public"
    && typeof repo.archived === "boolean" && typeof repo.disabled === "boolean" && typeof repo.fork === "boolean"
    && typeof repo.default_branch === "string", "broker-repository");
  // Validate using the same closed ref route that serves the actual default head read.
  brokerReadPath({ kind: "head", repository: row.repository, branch: repo.default_branch });
  return { branch: repo.default_branch, archived: repo.archived, disabled: repo.disabled, fork: repo.fork };
}

function graph(row: EnrolledRepository) {
  return {
    commits: new Set(row.publishedCommits), trees: new Set<string>(), blobs: new Set<string>(), tags: new Set<string>(),
    rootByCommit: new Map<string, string>(), manifestByRoot: new Map<string, string>(), digestByBlob: new Map<string, string>(),
    pulls: new Set<number>(), workflows: new Set<number>(),
    runs: new Map<number, { workflow: number; branch: string; head: string }>(),
    attempts: new Map<number, number>(), checks: new Map<number, string>(),
    head: undefined as string | undefined, branch: undefined as string | undefined
  };
}
type ObjectGraph = ReturnType<typeof graph>;

function allowRead(request: BrokerReadRequest, row: EnrolledRepository, known: ObjectGraph,
  view: ReturnType<typeof repositoryIdentity>, bound: BrokerControllerProof | undefined) {
  if (!bound) demand(row.id === CONTROLLER.id && ["repository", "head", "commit", "tree", "blob"].includes(request.kind), "broker-controller");
  const active = !view.archived && !view.disabled && !view.fork;
  if (row.id === CONTROLLER.id) demand(active, "broker-controller");
  if (request.kind === "repository") return;
  if (request.kind === "head") {
    demand(request.branch === view.branch, "broker-scope");
    return;
  }
  const controllerRoot = known.head && known.rootByCommit.get(known.head);
  switch (request.kind) {
    case "tagRef":
      demand(bound && active && row.id === FLOW.id, "broker-scope"); break;
    case "commit":
      demand(known.commits.has(request.sha) && (bound || request.sha === known.head), "broker-object"); break;
    case "tag":
      demand(active && row.id === FLOW.id && known.tags.has(request.sha), "broker-object"); break;
    case "tree":
      demand(known.trees.has(request.sha) && (bound || request.sha === controllerRoot), "broker-object"); break;
    case "blob":
      demand(known.blobs.has(request.sha) && (bound || Boolean(controllerRoot && known.manifestByRoot.get(controllerRoot) === request.sha)), "broker-object"); break;
    case "compare":
      demand(active && bound && (row.pilot || row.historical) && request.head === known.head && known.commits.has(request.base), "broker-object"); break;
    case "pull":
      demand(active && row.pilot && known.pulls.has(request.pull), "broker-scope"); break;
    case "issue":
    case "comments":
      demand(active && row.governanceIssue === request.issue, "broker-scope"); break;
    case "workflow":
      demand(active && row.pilot, "broker-scope"); break;
    case "workflowRuns":
      demand(active && row.pilot && known.workflows.has(request.workflow) && request.branch === view.branch
        && known.commits.has(request.head), "broker-scope"); break;
    case "run":
      demand(active && row.pilot && known.runs.has(request.run), "broker-scope"); break;
    case "jobs":
      demand(active && row.pilot && known.attempts.get(request.run) === request.attempt, "broker-scope"); break;
    case "check":
      demand(active && row.pilot && known.checks.has(request.check), "broker-scope"); break;
  }
}

function recordEvidence(request: BrokerReadRequest, row: EnrolledRepository, known: ObjectGraph, value: unknown, count: () => void) {
  const add = <T>(set: Set<T>, entry: T) => { if (!set.has(entry)) { count(); set.add(entry); } };
  switch (request.kind) {
    case "head":
    case "tagRef":
    case "tag": {
      const reference = record(value);
      const object = record(reference.object);
      if (request.kind === "head") {
        demand(reference.ref === "refs/heads/" + request.branch && object.type === "commit");
        known.head = objectId(object.sha);
        known.branch = request.branch;
      } else if (request.kind === "tagRef") demand(reference.ref === "refs/tags/" + request.tag);
      else demand(reference.sha === request.sha);
      demand(object.type === "commit" || object.type === "tag");
      add(object.type === "commit" ? known.commits : known.tags, objectId(object.sha));
      break;
    }
    case "commit": {
      const commit = record(value);
      demand(commit.sha === request.sha);
      const tree = objectId(record(commit.tree).sha);
      add(known.trees, tree);
      known.rootByCommit.set(request.sha, tree);
      break;
    }
    case "tree": {
      for (const item of verifyPublicTree(request.sha, value)) {
        if (item.type === "tree") add(known.trees, item.sha);
        if (item.type === "blob" && (item.mode === "100644" || item.mode === "100755")) {
          add(known.blobs, item.sha);
          if (item.path === "project.bootstrap.yaml" && item.mode === "100644") known.manifestByRoot.set(request.sha, item.sha);
        }
      }
      break;
    }
    case "blob": {
      if (![...known.manifestByRoot.values()].includes(request.sha)) break;
      const blob = record(value);
      demand(blob.sha === request.sha && blob.encoding === "base64" && typeof blob.content === "string"
        && typeof blob.size === "number" && blob.size <= 1024 * 1024);
      const base64 = blob.content.replace(/[\r\n]/g, "");
      const bytes = Buffer.from(base64, "base64");
      demand(bytes.length === blob.size && bytes.toString("base64") === base64
        && createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex") === request.sha);
      known.digestByBlob.set(request.sha, createHash("sha256").update(bytes).digest("hex"));
      break;
    }
    case "compare": {
      const comparison = record(value);
      demand(record(comparison.base_commit).sha === request.base);
      break;
    }
    case "workflow": {
      const workflow = record(value);
      demand(workflow.path === ".github/workflows/extended-validation.yml" && typeof workflow.id === "number");
      add(known.workflows, workflow.id);
      break;
    }
    case "workflowRuns": {
      const list = record(value).workflow_runs;
      demand(Array.isArray(list));
      for (const entry of list) {
        const run = record(entry);
        demand(run.head_sha === request.head && run.head_branch === request.branch
          && run.workflow_id === request.workflow && typeof run.id === "number" && Number.isSafeInteger(run.id) && run.id > 0);
        const facts = { workflow: request.workflow, branch: request.branch, head: request.head };
        const prior = known.runs.get(run.id);
        demand(!prior || JSON.stringify(prior) === JSON.stringify(facts));
        if (!prior) { count(); known.runs.set(run.id, facts); }
      }
      break;
    }
    case "run": {
      const run = record(value);
      const expected = known.runs.get(request.run);
      demand(expected && run.id === request.run && run.workflow_id === expected.workflow
        && run.head_branch === expected.branch && run.head_sha === expected.head
        && [run.repository, run.head_repository].every((identity) => {
          const repo = record(identity);
          return repo.id === row.id && repo.full_name === row.repository && repo.private === false;
        }) && typeof run.run_attempt === "number" && Number.isSafeInteger(run.run_attempt) && run.run_attempt > 0);
      known.attempts.set(request.run, run.run_attempt);
      break;
    }
    case "jobs": {
      const list = record(value).jobs;
      const expected = known.runs.get(request.run);
      demand(expected && Array.isArray(list));
      for (const entry of list) {
        const job = record(entry);
        demand(job.run_id === request.run && (job.run_attempt === undefined || job.run_attempt === request.attempt)
          && job.head_sha === expected.head && job.head_branch === expected.branch && job.workflow_name === "Extended Validation"
          && typeof job.check_run_url === "string" && job.check_run_url.startsWith("https://api.github.com"));
        const check = parseBrokerReadPath(job.check_run_url.slice("https://api.github.com".length));
        demand(check.kind === "check" && check.repository === request.repository);
        const prior = known.checks.get(check.check);
        demand(!prior || prior === expected.head);
        if (!prior) { count(); known.checks.set(check.check, expected.head); }
      }
      break;
    }
    case "check": {
      const check = record(value);
      demand(check.id === request.check && check.head_sha === known.checks.get(request.check));
      break;
    }
  }
}

function translate(error: unknown): ObservationFailure {
  if (error instanceof ObservationFailure) return error;
  if (error instanceof Error && "code" in error && error.code === "http-error" && "httpStatus" in error
      && typeof error.httpStatus === "number") return new ObservationFailure("http-error", error.httpStatus);
  const code = error instanceof Error && "code" in error ? error.code : undefined;
  return new ObservationFailure(code === "rate-limit" || code === "deadline" || code === "request-limit"
    || code === "aborted" || code === "response-limit" || code === "invalid-response"
    || code === "issuance-unconfirmed" || code === "cleanup-unconfirmed" ? code : "broker-unavailable");
}

/** The verified launcher supplies its pinned trust and the app signer inside the broker process. */
export function createFleetReadBroker(signedEnrollment: Uint8Array, signature: Uint8Array, trust: LaunchTrust,
  signAppJwt: (signal: AbortSignal) => Promise<string>, invocation: AbortSignal): BrokerEndpoint {
  const wall = Date.now();
  const elapsed = performance.now();
  const enrollment = readEnrollment(signedEnrollment, signature, trust, wall);
  const deadline = Math.min(Date.parse(enrollment.expiresAt), wall + INVOCATION_MS);
  const ceiling = enrollment.app.permissions;
  const issuer = createReadAppIssuer({ ...enrollment.app, permissions: {
    metadata: ceiling.metadata, contents: ceiling.contents,
    ...(ceiling.issues && { issues: ceiling.issues }),
    ...(ceiling.actions && { actions: ceiling.actions }),
    ...(ceiling.checks && { checks: ceiling.checks })
  } }, signAppJwt);
  const repos = new Map(enrollment.repositories.map((row) => [row.repository, row]));
  const seen = new Map(enrollment.repositories.map((row) => [row.id, graph(row)]));
  const leases = new Map<string, ReadAppLease>();
  const closing = new AbortController();
  const lifetime = AbortSignal.any([invocation, closing.signal, AbortSignal.timeout(deadline - wall)]);
  let closed = false;
  let pending: Promise<void> | undefined;
  let bound: BrokerControllerProof | undefined;
  let objects = 0;
  let cleanupUnconfirmed = false;
  let close: Promise<void> | undefined;
  const count = () => { demand(++objects <= 50_000, "request-limit"); };

  function current(signal: AbortSignal) {
    demand(!closed && !signal.aborted && !lifetime.aborted, "aborted");
    demand(Date.now() >= wall && Math.max(Date.now(), wall + performance.now() - elapsed) < deadline, "deadline");
  }

  async function readIdentity(lease: ReadAppLease, row: EnrolledRepository, signal: AbortSignal) {
    const controller = row.id === CONTROLLER.id ? bound : undefined;
    try {
      const metadata = await lease.get(repositoryPath(row.repository), signal);
      const view = repositoryIdentity(metadata.value, row, enrollment.app);
      if (controller) demand(view.branch === controller.defaultBranch, "broker-controller");
      return { metadata, view };
    } catch (error) {
      if (controller) closing.abort();
      throw error;
    }
  }

  return {
    async read(request, paginated, signal) {
      const path = brokerReadPath(request);
      const row = repos.get(request.repository);
      demand(row?.inventory && !pending && paginated === isBrokerPage(request), "broker-scope");
      if (!bound) demand(row.id === CONTROLLER.id && ["repository", "head", "commit", "tree", "blob"].includes(request.kind), "broker-controller");
      const role = brokerReadRole(request);
      if (role === "governance") demand(row.governanceIssue !== undefined, "broker-scope");
      if (role === "ci") demand(row.pilot, "broker-scope");
      const scoped = AbortSignal.any([signal, lifetime]);
      const leaseId = JSON.stringify([row.id, role]);
      let settled!: () => void;
      pending = new Promise<void>((resolve) => { settled = resolve; });
      try {
        current(scoped);
        let lease = leases.get(leaseId);
        if (!lease) {
          lease = await issuer.issue(row, permissions[role], scoped);
          leases.set(leaseId, lease);
        }
        current(scoped);
        demand(Date.now() < lease.expiresAt, "deadline");
        const { metadata, view: before } = await readIdentity(lease, row, scoped);
        const graph = seen.get(row.id)!;
        allowRead(request, row, graph, before, bound);
        const result = request.kind === "repository" ? metadata : await lease.get(path, scoped);
        const { view: after } = await readIdentity(lease, row, scoped);
        demand(JSON.stringify(before) === JSON.stringify(after), "broker-repository");
        current(scoped);
        demand(Date.now() < lease.expiresAt, "deadline");
        const value = projectBrokerRead(request, result.value);
        const link = brokerReadLink(request, result.link);
        if (row.id === CONTROLLER.id && request.kind === "head" && bound
          && (record(record(value).object).sha !== bound.commit || request.branch !== bound.defaultBranch)) {
          closing.abort();
          throw new ObservationFailure("broker-controller");
        }
        recordEvidence(request, row, graph, value, count);
        return { value, link, bytes: result.bytes };
      } catch (error) {
        const failure = translate(error);
        if (failure.code === "issuance-unconfirmed" || failure.code === "cleanup-unconfirmed") cleanupUnconfirmed = true;
        if (row.id === CONTROLLER.id && (failure.code === "broker-controller"
          || bound && failure.code === "broker-repository")) closing.abort();
        throw failure;
      } finally {
        pending = undefined;
        settled();
      }
    },
    async bindController(proof, signal) {
      current(signal);
      const graph = seen.get(CONTROLLER.id)!;
      const root = graph.rootByCommit.get(proof.commit);
      const manifest = root && graph.manifestByRoot.get(root);
      demand(!pending && proof.repository === CONTROLLER.repository && proof.id === CONTROLLER.id && graph.head === proof.commit
        && graph.branch === proof.defaultBranch && manifest && graph.digestByBlob.get(manifest) === proof.manifestSha256, "broker-controller");
      if (bound) demand(bound.commit === proof.commit && bound.manifestSha256 === proof.manifestSha256, "broker-controller");
      else bound = Object.freeze({ ...proof });
    },
    async authorizeEvidence(locator, signal) {
      current(signal);
      const row = repos.get(locator.repository);
      demand(!pending && bound && row?.id === locator.id, "broker-scope");
      const graph = seen.get(row.id)!;
      if (locator.kind === "pilot") {
        demand(row.pilot && Number.isSafeInteger(locator.pull) && locator.pull > 0 && locator.commits.length > 0
          && locator.commits.length <= 16 && locator.commits.every((sha) => oid.safeParse(sha).success), "broker-scope");
        if (!graph.pulls.has(locator.pull)) { count(); graph.pulls.add(locator.pull); }
        for (const sha of locator.commits) if (!graph.commits.has(sha)) { count(); graph.commits.add(sha); }
      } else {
        demand(locator.kind === "adr" && row.historical && oid.safeParse(locator.commit).success, "broker-scope");
        if (!graph.commits.has(locator.commit)) { count(); graph.commits.add(locator.commit); }
      }
    },
    close() {
      if (!close) {
        closed = true;
        closing.abort();
        close = (async () => {
          await pending;
          const owned = [...leases.values()];
          leases.clear();
          let failed = cleanupUnconfirmed;
          for (let offset = 0; offset < owned.length; offset += 8) {
            const batch = await Promise.allSettled(owned.slice(offset, offset + 8).map((lease) => lease.close()));
            failed ||= batch.some((result) => result.status === "rejected");
          }
          if (failed) throw new ObservationFailure("broker-cleanup");
        })();
      }
      return close;
    }
  };
}
