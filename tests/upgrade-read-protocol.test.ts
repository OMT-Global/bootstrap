import { describe, expect, it } from "vitest";
import {
  BrokerProtocolError,
  brokerReadLink,
  brokerReadPath,
  brokerReadRole,
  isBrokerPage,
  parseBrokerJson,
  parseBrokerReadPath,
  type BrokerReadRequest,
  type BrokerReadRole,
} from "../src/upgrade-read-protocol.js";

const repository = "OMT-Global/bootstrap";
const prefix = "/repos/" + repository;
const sha = "a".repeat(40);
const nextSha = "b".repeat(40);
const head = "release/v1#verified%";
const headPath = encodeURIComponent(head);
const origin = "https://api.github.com";

const routeCases: readonly [string, BrokerReadRequest, BrokerReadRole, boolean][] = [
  ["", { repository, kind: "repository" }, "objects", false],
  ["/git/ref/heads/" + headPath, { repository, kind: "head", branch: head }, "objects", false],
  ["/git/ref/tags/v1.24.03", { repository, kind: "tagRef", tag: "v1.24.03" }, "objects", false],
  ["/git/commits/" + sha, { repository, kind: "commit", sha }, "objects", false],
  ["/git/trees/" + sha, { repository, kind: "tree", sha }, "objects", false],
  ["/git/blobs/" + sha, { repository, kind: "blob", sha }, "objects", false],
  ["/git/tags/" + sha, { repository, kind: "tag", sha }, "objects", false],
  ["/compare/" + sha + "..." + nextSha, { repository, kind: "compare", base: sha, head: nextSha }, "objects", false],
  ["/pulls/149", { repository, kind: "pull", pull: 149 }, "objects", false],
  ["/issues/62", { repository, kind: "issue", issue: 62 }, "governance", false],
  ["/issues/62/comments?per_page=100&page=1", { repository, kind: "comments", issue: 62, page: 1 }, "governance", true],
  ["/actions/workflows/extended-validation.yml", { repository, kind: "workflow" }, "ci", false],
  ["/actions/workflows/5/runs?branch=" + headPath + "&head_sha=" + sha + "&per_page=100&page=2",
    { repository, kind: "workflowRuns", workflow: 5, branch: head, head: sha, page: 2 }, "ci", true],
  ["/actions/runs/4000", { repository, kind: "run", run: 4000 }, "ci", false],
  ["/actions/runs/4000/attempts/2/jobs?per_page=100&page=3", { repository, kind: "jobs", run: 4000, attempt: 2, page: 3 }, "ci", true],
  ["/check-runs/501", { repository, kind: "check", check: 501 }, "ci", false],
];

describe("closed GitHub broker GET protocol", () => {
  it.each(routeCases)("round-trips the exact producer path %s", (path, request, role, paginated) => {
    expect(brokerReadPath(request)).toBe(prefix + path);
    const parsed = parseBrokerReadPath(prefix + path);
    expect(parsed).toEqual(request);
    expect(Object.isFrozen(parsed)).toBe(true);
    expect(brokerReadRole(parsed)).toBe(role);
    expect(isBrokerPage(parsed)).toBe(paginated);
  });

  it.each([
    "/git/ref/heads/a%2fmain",
    "/git/ref/heads/a/b",
    "/git/ref/heads/%2E%2E",
    "/git/ref/heads/branch%250ame",
    "/git/ref/heads/group%2Fother.lock",
    "/git/ref/tags/latest",
    "/git/ref/tags/v1.2.3%0A",
    "/git/commits/" + "A".repeat(40),
    "/git/commits/" + sha + "/comments",
    "/git/commits/" + sha + "?",
    "/git/trees/" + sha + "?recursive=1",
    "/git/blobs/" + sha + "?length=0",
    "/compare/" + sha + ".." + sha,
    "/compare/" + sha + "..." + sha + "...extra",
    "/issues/0",
    "/issues/062",
    "/issues/9007199254740992",
    "/issues/62/comments",
    "/issues/62/comments?per_page=100&page=01",
    "/issues/62/comments?per_page=100&page=11",
    "/issues/62/comments?per_page=100&page=1&page=2",
    "/issues/62/comments?page=1&per_page=100",
    "/issues/62/comments?per_page=100&page=1&state=closed",
    "/issues/62/comments/%2E",
    "/actions/workflows/arbitrary.yml",
    "/actions/workflows/4/dispatches",
    "/actions/runs/4000/artifacts",
    "/actions/runs/4000/attempts/1/jobs?per_page=50&page=1",
    "/actions/workflows/5/runs?branch=main&head_sha=" + sha + "&per_page=100&page=1&status=success",
    "/check-runs/500/annotations",
    "/pulls/62#fragment",
    "/pulls/62\n",
    "/pulls/62\\",
    "/contents/LICENSE",
    "/secret-scanning/alerts",
  ])("rejects an unbound or noncanonical provider suffix %s", (path) => {
    expect(() => parseBrokerReadPath(prefix + path)).toThrow(BrokerProtocolError);
  });

  it.each([
    "https://api.github.com" + prefix,
    "//api.github.com" + prefix,
    "/orgs/OMT-Global/repos",
    "/repos/OMT-Global/..",
    "/repos/OMT-Global/%2e%2e",
    "/repos/OMT-Global/%62ootstrap",
  ])("does not broker a non-repository root or alias %s", (path) => {
    expect(() => parseBrokerReadPath(path)).toThrow(BrokerProtocolError);
  });

  it.each([
    { repository, kind: "head", branch: "../main" },
    { repository, kind: "head", branch: "\ud800" },
    { repository, kind: "workflowRuns", branch: "\ud800", workflow: 42, head: sha, page: 1 },
    { repository, kind: "head", branch: "some\nbranch" },
    { repository, kind: "tagRef", tag: "v1.2.3\n" },
    { repository: repository + "\n", kind: "repository" },
    { repository, kind: "repository", method: "POST" },
    { repository, kind: "repository", headers: {} },
    { repository, kind: "run", run: "25" },
    { repository, kind: "comments", issue: 62, page: 0 },
    { repository, kind: "check", check: -5 },
  ])("reconstructs only validated typed messages", (request) => {
    expect(() => brokerReadPath(request)).toThrow(BrokerProtocolError);
  });
});

describe("brokered pagination", () => {
  const request = { repository, kind: "workflowRuns", workflow: 5, branch: "release/v1",
    head: sha, page: 2 } as const;
  const collection = prefix + "/actions/workflows/5/runs";
  const next = (path: string): string => "<" + origin + path + '>; rel="next"';

  it("validates a continuation against the current typed operation and canonicalizes query order", () => {
    const reordered = collection + "?page=3&head_sha=" + sha + "&per_page=100&branch=release%2fv1";
    expect(brokerReadLink(request, next(reordered))).toBe(next(brokerReadPath({ ...request, page: 3 })));
    expect(brokerReadLink(request, null)).toBe(null);
  });

  it("preserves a full, valid link header for the existing completeness check", () => {
    const link = [next(brokerReadPath({ ...request, page: 3 })),
      "<" + origin + brokerReadPath({ ...request, page: 1 }) + '>; rel="prev"',
      "<" + origin + brokerReadPath({ ...request, page: 4 }) + '>; rel="last"'].join(", ");
    expect(brokerReadLink(request, link)).toBe(link);
  });

  it.each([
    next(brokerReadPath({ ...request, repository: "OMT-Global/elsewhere", page: 3 })),
    next(brokerReadPath({ ...request, workflow: 9, page: 3 })),
    next(brokerReadPath({ ...request, head: nextSha, page: 3 })),
    next(brokerReadPath({ ...request, branch: "unrelated", page: 3 })),
    next(brokerReadPath({ ...request, page: 4 })),
    next(brokerReadPath({ ...request, page: 3 }) + "&page=4"),
    next(brokerReadPath({ ...request, page: 3 }) + "&filter=forbidden"),
    next(brokerReadPath({ ...request, page: 3 })).replace("api.github.com", "api.github.com@untrusted.example"),
    next(brokerReadPath({ ...request, page: 3 })).replace("https://", "http://"),
    next(brokerReadPath({ ...request, page: 3 })) + ", " + next(brokerReadPath({ ...request, page: 3 })),
    next(brokerReadPath({ ...request, page: 3 })).replace('rel="next"', 'rel="other"'),
    "",
  ])("blocks unsafe or incomplete next link %s", (link) => {
    expect(() => brokerReadLink(request, link)).toThrow(BrokerProtocolError);
  });

  it("forbids pagination on a single-resource GET", () => {
    expect(() => brokerReadLink({ repository, kind: "repository" }, next(prefix))).toThrow(BrokerProtocolError);
  });
});

describe("bounded broker JSON", () => {
  it("preserves current JSON semantics for complete responses", () => {
    const bytes = Buffer.from('{"resource":[{"n":1,"string":"hello","bool":true,"none":null}]}');
    expect(parseBrokerJson(bytes)).toEqual(JSON.parse(bytes.toString()));
  });

  it.each([
    Buffer.from('{"value":1,"value":2}'),
    Buffer.from('{"outer":{"a":0,"\\u0061":1}}'),
    Buffer.from('{"outer":{"__proto__":{"unexpected":true}}}'),
    Buffer.from('{"value":1e999}'),
    Buffer.from("[".repeat(33) + "1" + "]".repeat(33)),
    Buffer.from([0xff, 0x20]),
    Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("{}")]),
    Buffer.from("value: literal"),
  ])("rejects ambiguous or invalid broker messages", (bytes) => {
    expect(() => parseBrokerJson(bytes)).toThrow(BrokerProtocolError);
  });

  it("fits the discovery tree entry limit inside the broker frame", () => {
    const tree = { sha, truncated: false, tree: Array.from({ length: 10_000 }, (_, index) => ({
      path: String(index), mode: "100644", sha, size: 1, type: "blob",
    })) };
    const bytes = Buffer.from(JSON.stringify(tree));
    expect(parseBrokerJson(bytes)).toEqual(tree);
  });

  it("still bounds the JSON node count inside a small frame", () => {
    const bytes = Buffer.from("[" + "0,".repeat(99_999) + "0]");
    expect(() => parseBrokerJson(bytes)).toThrow(BrokerProtocolError);
  });

  it("enforces the frame byte bound before parsing", () => {
    const bytes = Buffer.from('{"x":1}');
    expect(() => parseBrokerJson(bytes, bytes.length - 1)).toThrow(BrokerProtocolError);
    expect(parseBrokerJson(bytes, bytes.length)).toEqual({ x: 1 });
  });
});
