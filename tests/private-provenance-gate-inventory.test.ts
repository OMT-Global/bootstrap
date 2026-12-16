import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  disposePrivateRoleIdentity, observePrivateGateSharedHead, PrivateIdentityError, type PrivateRoleIdentity
} from "../src/private-provenance-identity.js";
import { now, payloadHarness } from "./helpers/private-provenance-aws-fixture.js";

const origin = "https://api.github.com";
const prefix = `${origin}/repos/fixture/control`;
const repo = { id: 123, full_name: "fixture/control", owner: { id: 456 }, private: false, visibility: "public" };
const head = "b".repeat(40);
const base = "c".repeat(40);
const expected = { repositoryId: "123", pullNumber: 1, pullId: "100001", pullNodeId: "PR_fixture_1",
  baseRef: "refs/heads/main", baseSha: base, headSha: head, headRepositoryId: "123" };
const parameters = "state=open&sort=created&direction=asc&per_page=100";
const identities: PrivateRoleIdentity[] = [];

function pull(number: number, sha = "d".repeat(40)) {
  return { number, id: 100000 + number, node_id: `PR_fixture_${number}`, state: "open", draft: false,
    base: { ref: "main", sha: base, repo },
    head: { ref: `branch-${number}`, sha, repo } };
}

function pageRows(page: number, count = 100) {
  return Array.from({ length: count }, (_, index) => {
    const number = (page - 1) * 100 + index + 1;
    return pull(number, number === 1 ? head : undefined);
  });
}

const link = (page: number, rel: string, query = parameters) =>
  `<${origin}/repositories/123/pulls?${query}&page=${page}>; rel="${rel}"`;
const byPages = (page: number, last: number, count = 100) => ({
  rows: pageRows(page, count), links: [page > 1 && link(page - 1, "prev"), page < last && link(page + 1, "next"),
    link(last, "last")].filter(Boolean).join(", ")
});
type Page = { rows: unknown; links?: string; headers?: Record<string, string> };

async function setup(list: (page: number, pass: number) => Page = () => ({ rows: [pull(1, head)] }),
  role: "gate-verifier" | "capture" = "gate-verifier") {
  let controlAge = "0";
  const harness = await payloadHarness(role, (phase, value) => {
    if (role === "gate-verifier" && ["repository", "attempt", "jobs", "current"].includes(phase)) {
      return new Response(JSON.stringify(value), { headers: { date: now.toUTCString(), age: controlAge } });
    }
  });
  const identity = await harness.start();
  identities.push(identity);
  const capturedFetch = globalThis.fetch;
  const pages: number[] = [];
  let pass = 0;
  const respond = (url: string, value: unknown, headers: Record<string, string> = {}) => {
    const response = new Response(JSON.stringify(value),
      { headers: { "content-type": "application/json", date: now.toUTCString(), ...headers } });
    Object.defineProperty(response, "url", { value: url });
    return response;
  };
  const targetCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    // The protected control-repo reads use the existing job token. No token accompanies the public target reads.
    if (url !== prefix && !url.startsWith(prefix + "/pulls?")) return capturedFetch(input, init);
    const headers = new Headers(init?.headers);
    if (headers.has("authorization")) {
      expect(url).toBe(prefix);
      return capturedFetch(input, init);
    }
    targetCalls.push(url);
    expect(init).toMatchObject({ method: "GET", credentials: "omit", redirect: "error", cache: "no-store" });
    if (url === prefix) return respond(url, repo);
    const parsed = new URL(url);
    const page = Number(parsed.searchParams.get("page"));
    expect(parsed.search).toBe(`?${parameters}&page=${page}`);
    pages.push(page);
    if (page === 1) pass++;
    const result = list(page, pass);
    return respond(url, result.rows, { ...result.headers, ...(result.links === undefined ? {} : { link: result.links }) });
  }));
  return { harness, identity, pages, targetCalls, setControlAge: (age: string) => { controlAge = age; } };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(now);
});
afterEach(() => {
  for (const identity of identities.splice(0)) disposePrivateRoleIdentity(identity);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe("private gate shared-head inventory", () => {
  it("observes every page twice, using the enrolled role and no token for target inventory", async () => {
    const { identity, harness, pages, targetCalls } = await setup((page) => byPages(page, 2, page === 1 ? 100 : 1));
    const result = await observePrivateGateSharedHead(identity, expected);

    expect(result).toMatchObject({ status: "unique", expected, openPullRequests: 101, sameHeadPullRequests: 1 });
    expect(result.inventorySha256).toMatch(/^[a-f0-9]{64}$/);
    expect(Object.isFrozen(result)).toBe(true);
    expect(pages).toEqual([1, 2, 1, 2]);
    expect(targetCalls).toHaveLength(6);
    expect(harness.payloadCalls()).toEqual([]);
    expect(harness.stsCalls).toHaveLength(1);
  });

  it("refuses a second PR at that SHA even if it is a draft from a fork into another base", async () => {
    const fork = { ...repo, id: 987, full_name: "forker/control" };
    const other = { ...pull(101, head), draft: true, base: { ...pull(101).base, ref: "release/next" },
      head: { ...pull(101, head).head, repo: fork } };
    const { identity, pages } = await setup((page) => page === 1 ? byPages(page, 2) :
      { rows: [other], links: link(1, "prev") });

    await expect(observePrivateGateSharedHead(identity, expected)).resolves.toMatchObject({
      status: "shared-head-blocked", sameHeadPullRequests: 2
    });
    expect(pages).toEqual([1, 2, 1, 2]);
  });

  it.each([{ pullNumber: 2 }, { pullId: "100002" }, { pullNodeId: "other" },
    { baseSha: "f".repeat(40) }, { headSha: "e".repeat(40) }, { headRepositoryId: "999" }])(
    "refuses a stable inventory without the exact requested PR scope %j", async (change) => {
      const { identity } = await setup();
      await expect(observePrivateGateSharedHead(identity, { ...expected, ...change })).resolves
        .toMatchObject({ status: "shared-head-blocked" });
    });

  it("checks the current pointer and rejects caller-fabricated identity, unenrolled target, and cancellation", async () => {
    const { harness, identity, pages } = await setup();
    await expect(observePrivateGateSharedHead({ ...identity }, expected)).rejects.toThrow(PrivateIdentityError);
    await expect(observePrivateGateSharedHead(identity, { ...expected, repositoryId: "456" })).rejects.toThrow(PrivateIdentityError);
    await expect(observePrivateGateSharedHead(identity, expected, AbortSignal.abort())).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([]);
    const pointer = { ...harness.f.pointer(), epoch: 5 };
    harness.setPointer(pointer);
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([]);
  });

  it.each(["topic/[draft", "topic/trailing.", "topic/locked.lock/child"])(
    "blocks an invalid Git ref on an unrelated PR (%s)", async (ref) => {
      const { identity } = await setup(() => ({ rows: [pull(1, head), { ...pull(2), head: { ...pull(2).head, ref } }] }));
      await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    });

  it.each(["topic/end]bracket", "topic/release./fix"])(
    "counts an unrelated valid Git ref in the complete open PR inventory (%s)", async (ref) => {
      const { identity } = await setup(() => ({ rows: [pull(1, head), { ...pull(2), head: { ...pull(2).head, ref } }] }));
      await expect(observePrivateGateSharedHead(identity, expected)).resolves.toMatchObject({
        status: "unique", openPullRequests: 2, sameHeadPullRequests: 1
      });
    });

  it("blocks a sole matching PR in draft state", async () => {
    const { identity } = await setup(() => ({ rows: [{ ...pull(1, head), draft: true }] }));
    await expect(observePrivateGateSharedHead(identity, expected)).resolves.toMatchObject({
      status: "shared-head-blocked", openPullRequests: 1, sameHeadPullRequests: 1
    });
  });

  it("rejects other genuinely enrolled roles before target reads", async () => {
    const { identity, targetCalls } = await setup(undefined, "capture");
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(targetCalls).toEqual([]);
  });

  it("rejects a requested PR against an unenrolled base before target reads", async () => {
    const original = pull(1, head);
    const { identity, targetCalls } = await setup(() => ({ rows: [{ ...original, base: { ...original.base, ref: "other" } }] }));
    await expect(observePrivateGateSharedHead(identity, { ...expected, baseRef: "refs/heads/other" })).rejects.toThrow(PrivateIdentityError);
    expect(targetCalls).toEqual([]);
  });

  it("rejects a pointer change after both successful inventories", async () => {
    const { harness, identity, pages } = await setup((_page, pass) => {
      if (pass === 2) harness.setPointer({ ...harness.f.pointer(), validUntil: new Date(now.getTime() + 180_000).toISOString() });
      return { rows: [pull(1, head)] };
    });
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([1, 1]);
  });

  it("refuses stale gate workload observations before attempting target reads", async () => {
    const { identity, targetCalls, setControlAge } = await setup();
    setControlAge("1");
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(targetCalls).toEqual([]);
  });

  it.each([
    { title: "deleted/unknown fork on an unrelated head", rows: [pull(1, head), { ...pull(2), head: { ...pull(2).head, repo: null } }] },
    { title: "duplicate PR opaque ID", rows: [pull(1, head), { ...pull(2), node_id: expected.pullNodeId }] },
    { title: "inconsistent repository name for a head ID", rows: [pull(1, head), { ...pull(2), head: {
      ...pull(2).head, repo: { ...repo, full_name: "forker/control" }
    } }] },
    { title: "conflicting IDs for one repository name", rows: [pull(1, head), { ...pull(2), head: {
      ...pull(2).head, repo: { ...repo, id: 124 }
    } }] },
    { title: "response with a non-open PR", rows: [pull(1, head), { ...pull(2), state: "closed" }] }
  ])("blocks $title without filtering bad rows out of the inventory", async ({ rows }) => {
    const { identity, pages } = await setup(() => ({ rows }));
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([1]);
  });

  it("rejects even an unrelated PR changing during the repeated scan", async () => {
    const { identity, pages } = await setup((_page, pass) => ({
      rows: [pull(1, head), { ...pull(2), draft: pass === 2 }]
    }));
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([1, 1]);
  });

  it.each<{ title: string; headers: Record<string, string> }>([
    { title: "cached", headers: { age: "1" } },
    { title: "stale clock", headers: { date: new Date(now.getTime() - 61_000).toUTCString() } },
    { title: "malformed Date", headers: { date: now.toISOString() } }
  ])("refuses a $title public inventory response", async ({ headers }) => {
    const { identity } = await setup(() => ({ rows: [pull(1, head)], headers }));
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
  });

  it.each([
    { rows: pageRows(1), links: link(3, "next") },
    { rows: pageRows(1), links: link(2, "next", parameters + "&base=main") },
    { rows: [pull(1, head)], links: link(2, "next") },
    { rows: pageRows(1), links: link(11, "last") },
    { rows: pageRows(1), links: link(3, "last") },
    { rows: pageRows(1), links: link(2, "next").replace(origin, "https://foreign.invalid") }
  ])("fails closed on malformed, partial, or over-limit pagination", async (page) => {
    const { identity, pages } = await setup(() => page);
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([1]);
  });

  it("probes an ambiguous full terminal page within the bound instead of silently truncating the list", async () => {
    const { identity, pages } = await setup((page) => ({ rows: page === 1 ? pageRows(1) : [] }));
    await expect(observePrivateGateSharedHead(identity, expected)).resolves.toMatchObject({ status: "unique", openPullRequests: 100 });
    expect(pages).toEqual([1, 2, 1, 2]);
  });

  it("rejects a missing next link when the terminal probe finds another PR", async () => {
    const { identity, pages } = await setup((page) => ({ rows: pageRows(page, page === 1 ? 100 : 1) }));
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toEqual([1, 2]);
  });

  it("allows 1000 entries with an explicit last page and refuses uncertainty at the inventory bound", async () => {
    let includeLast = true;
    const { identity, pages } = await setup((page) => {
      const { rows, links } = byPages(page, 10);
      return { rows, links: includeLast ? links : links.split(", ").filter((value) => !value.endsWith('rel="last"')).join(", ") };
    });
    await expect(observePrivateGateSharedHead(identity, expected)).resolves.toMatchObject({ status: "unique", openPullRequests: 1000 });
    expect(pages).toHaveLength(20);
    includeLast = false;
    await expect(observePrivateGateSharedHead(identity, expected)).rejects.toThrow(PrivateIdentityError);
    expect(pages).toHaveLength(30);
    expect(Math.max(...pages)).toBe(10);
  });
});
