import { parseDocument } from "yaml";
import { z } from "zod";

const origin = "https://api.github.com";
const maxPath = 8192;
const maxPage = 10;
// Existing discovery supports 10,000 entries in a single verified Git tree.
const maxJsonNodes = 100_000;

export class BrokerProtocolError extends Error {
  constructor() { super("Invalid GitHub public-read broker message."); }
}

function requireValid(condition: unknown): asserts condition {
  if (!condition) throw new BrokerProtocolError();
}

function branchName(value: string): boolean {
  return value.length > 0 && value.length <= 255 && value !== "@" && !/\p{Surrogate}/u.test(value) &&
    !/[\x00-\x20\x7f~^:?*[\]\\]/.test(value) && !/%[0-9a-f]{2}/i.test(value) &&
    !value.includes("..") && !value.includes("@{") &&
    value.split("/").every((part) => part && !part.startsWith(".") && !part.endsWith(".") && !part.endsWith(".lock"));
}

const repo = { repository: z.string().refine((value) => /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/.test(value)
  && !/[\r\n]/.test(value)) };
const sha = z.string().refine((value) => value.length === 40 && !/[^a-f0-9]/.test(value));
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const page = z.number().int().min(1).max(maxPage);
const branch = z.string().refine(branchName);

const requestSchema = z.discriminatedUnion("kind", [
  z.strictObject({ ...repo, kind: z.literal("repository") }),
  z.strictObject({ ...repo, kind: z.literal("head"), branch }),
  z.strictObject({ ...repo, kind: z.literal("tagRef"), tag: z.string().max(128).refine((value) =>
    /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(value) && !/[\r\n]/.test(value)) }),
  z.strictObject({ ...repo, kind: z.enum(["commit", "tree", "blob", "tag"]), sha }),
  z.strictObject({ ...repo, kind: z.literal("compare"), base: sha, head: sha }),
  z.strictObject({ ...repo, kind: z.literal("pull"), pull: id }),
  z.strictObject({ ...repo, kind: z.literal("issue"), issue: id }),
  z.strictObject({ ...repo, kind: z.literal("comments"), issue: id, page }),
  z.strictObject({ ...repo, kind: z.literal("workflow") }),
  z.strictObject({ ...repo, kind: z.literal("workflowRuns"), workflow: id, branch, head: sha, page }),
  z.strictObject({ ...repo, kind: z.literal("run"), run: id }),
  z.strictObject({ ...repo, kind: z.literal("jobs"), run: id, attempt: id, page }),
  z.strictObject({ ...repo, kind: z.literal("check"), check: id }),
]);

export type BrokerReadRequest = Readonly<z.infer<typeof requestSchema>>;
type BrokerPage = Extract<BrokerReadRequest, { page: number }>;
export type BrokerReadRole = "objects" | "governance" | "ci";

function validatedRequest(value: unknown): BrokerReadRequest {
  const result = requestSchema.safeParse(value);
  requireValid(result.success);
  return Object.freeze(result.data);
}

export function brokerReadRole(request: BrokerReadRequest): BrokerReadRole {
  switch (request.kind) {
    case "issue":
    case "comments": return "governance";
    case "workflow":
    case "workflowRuns":
    case "run":
    case "jobs":
    case "check": return "ci";
    default: return "objects";
  }
}

export function isBrokerPage(request: BrokerReadRequest): request is BrokerPage {
  return request.kind === "comments" || request.kind === "workflowRuns" || request.kind === "jobs";
}

function pageQuery(pageNumber: number, parameters = new URLSearchParams()): string {
  parameters.set("per_page", "100");
  parameters.set("page", String(pageNumber));
  return "?" + parameters.toString();
}

function pathFor(request: BrokerReadRequest): string {
  const prefix = "/repos/" + request.repository;
  switch (request.kind) {
    case "repository": return prefix;
    case "head": return prefix + "/git/ref/heads/" + encodeURIComponent(request.branch);
    case "tagRef": return prefix + "/git/ref/tags/" + request.tag;
    case "commit":
    case "tree":
    case "blob":
    case "tag": return prefix + "/git/" + request.kind + "s/" + request.sha;
    case "compare": return prefix + "/compare/" + request.base + "..." + request.head;
    case "pull": return prefix + "/pulls/" + request.pull;
    case "issue": return prefix + "/issues/" + request.issue;
    case "comments": return prefix + "/issues/" + request.issue + "/comments" + pageQuery(request.page);
    case "workflow": return prefix + "/actions/workflows/extended-validation.yml";
    case "workflowRuns":
      return prefix + "/actions/workflows/" + request.workflow + "/runs" + pageQuery(request.page,
        new URLSearchParams({ branch: request.branch, head_sha: request.head }));
    case "run": return prefix + "/actions/runs/" + request.run;
    case "jobs": return prefix + "/actions/runs/" + request.run + "/attempts/" + request.attempt + "/jobs" + pageQuery(request.page);
    case "check": return prefix + "/check-runs/" + request.check;
  }
}

/** Reconstruct the provider URL suffix from the message, using only a closed set of GETs. */
export function brokerReadPath(request: unknown): string {
  try { return pathFor(validatedRequest(request)); }
  catch { throw new BrokerProtocolError(); }
}

function decimal(value: string | undefined): number {
  requireValid(value !== undefined && /^[1-9][0-9]*$/.test(value) && !/[\r\n]/.test(value));
  const parsed = Number(value);
  requireValid(Number.isSafeInteger(parsed));
  return parsed;
}

function queryValues(search: string | undefined): Map<string, string> {
  const values = new Map<string, string>();
  if (search === undefined) return values;
  for (const field of search.split("&")) {
    const match = /^([a-z_]+)=([^=]+)$/.exec(field);
    requireValid(match && !values.has(match[1]!));
    values.set(match[1]!, decodeURIComponent(match[2]!.replace(/\+/g, " ")));
  }
  return values;
}

function parsePath(path: string, canonicalQuery: boolean): BrokerReadRequest {
  requireValid(typeof path === "string" && path.length <= maxPath && !/[\x00-\x20\x7f#\\]/.test(path));
  const match = /^\/repos\/([^/?]+)\/([^/?]+)(\/[^?]*)?(?:\?([^?]*))?$/.exec(path);
  requireValid(match);
  const repository = match[1]! + "/" + match[2]!;
  const suffix = match[3] ?? "";
  const [family, route, first, second, third, fourth] = suffix.slice(1).split("/");
  const query = queryValues(match[4]);
  let request: unknown;
  const paging = () => {
    requireValid(query.get("per_page") === "100");
    return decimal(query.get("page"));
  };
  switch (family) {
    case "": request = { repository, kind: "repository" }; break;
    case "git":
      if (route === "ref") {
        if (first === "heads") request = { repository, kind: "head", branch: decodeURIComponent(second ?? "") };
        if (first === "tags") request = { repository, kind: "tagRef", tag: second };
      } else if (route === "commits" || route === "trees" || route === "blobs" || route === "tags") {
        request = { repository, kind: route.slice(0, -1), sha: first };
      }
      break;
    case "compare": {
      const [base, head] = route?.split("...") ?? [];
      request = { repository, kind: "compare", base, head };
      break;
    }
    case "pulls": request = { repository, kind: "pull", pull: decimal(route) }; break;
    case "issues":
      request = first === "comments" ? { repository, kind: "comments", issue: decimal(route), page: paging() }
        : { repository, kind: "issue", issue: decimal(route) };
      break;
    case "actions":
      if (route === "workflows" && first === "extended-validation.yml") request = { repository, kind: "workflow" };
      else if (route === "workflows" && second === "runs") request = { repository, kind: "workflowRuns",
        workflow: decimal(first), branch: query.get("branch"), head: query.get("head_sha"), page: paging() };
      else if (route === "runs" && second === "attempts" && fourth === "jobs") {
        request = { repository, kind: "jobs", run: decimal(first), attempt: decimal(third), page: paging() };
      } else if (route === "runs") request = { repository, kind: "run", run: decimal(first) };
      break;
    case "check-runs": request = { repository, kind: "check", check: decimal(route) }; break;
  }
  const checked = validatedRequest(request);
  const reconstructed = pathFor(checked);
  if (canonicalQuery) requireValid(reconstructed === path);
  else {
    const [pathname, search] = reconstructed.split("?");
    requireValid(pathname === "/repos/" + repository + suffix);
    const canonical = queryValues(search);
    requireValid(query.size === canonical.size && [...query].every(([name, value]) => canonical.get(name) === value));
  }
  return checked;
}

/** Adapt existing producer URLs without exposing their URL strings over the broker channel. */
export function parseBrokerReadPath(path: string): BrokerReadRequest {
  try { return parsePath(path, true); }
  catch { throw new BrokerProtocolError(); }
}

/** Accept complete pagination headers only for the exact current repository and request filters. */
export function brokerReadLink(request: BrokerReadRequest, link: string | null): string | null {
  if (link === null) return null;
  try {
    const current = validatedRequest(request);
    requireValid(isBrokerPage(current) && typeof link === "string" && link.length > 0 && link.length <= maxPath);
    const relations = new Set<string>();
    const normalized: string[] = [];
    for (const item of link.split(/,\s*(?=<)/)) {
      const match = /^\s*<([^<>]+)>;\s*rel="(next|prev|first|last)"\s*$/.exec(item);
      requireValid(match && match[1]!.startsWith(origin + "/") && !relations.has(match[2]!));
      const relation = match[2]!;
      relations.add(relation);
      const linked = parsePath(match[1]!.slice(origin.length), false);
      requireValid(isBrokerPage(linked) && pathFor({ ...linked, page: current.page }) === pathFor(current));
      requireValid(relation !== "next" || linked.page === current.page + 1);
      requireValid(relation !== "prev" || linked.page === current.page - 1);
      requireValid(relation !== "first" || linked.page === 1);
      requireValid(relation !== "last" || linked.page >= current.page);
      normalized.push("<" + origin + pathFor(linked) + '>; rel="' + relation + '"');
    }
    return normalized.join(", ");
  } catch { throw new BrokerProtocolError(); }
}

/** Reject invalid UTF-8, duplicate JSON fields and unsafe or excessive structure before ownership. */
export function parseBrokerJson(bytes: Uint8Array, maxBytes = 2 * 1024 ** 2): unknown {
  try {
    requireValid(bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= maxBytes);
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const value: unknown = JSON.parse(text);
    const pending = [{ value, depth: 0 }];
    let count = 0;
    while (pending.length) {
      const item = pending.pop()!;
      requireValid(++count <= maxJsonNodes && item.depth <= 32);
      if (typeof item.value === "number") requireValid(Number.isFinite(item.value));
      if (item.value === null || typeof item.value !== "object") continue;
      const entries = Object.entries(item.value);
      requireValid(count + pending.length + entries.length <= maxJsonNodes);
      for (const [key, child] of entries) {
        requireValid(key !== "__proto__" && key !== "constructor" && key !== "prototype");
        pending.push({ value: child, depth: item.depth + 1 });
      }
    }
    const guard = parseDocument(text, { schema: "json", uniqueKeys: true, prettyErrors: false, customTags: [], logLevel: "silent" });
    requireValid(guard.errors.length === 0 && guard.warnings.length === 0);
    return value;
  } catch { throw new BrokerProtocolError(); }
}
