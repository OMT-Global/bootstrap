import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { controlWire } from "../src/private-provenance-control.js";
import { createFleetReadBroker } from "../src/upgrade-read-broker.js";
import { createReadAppIssuer, type ReadPermissions } from "../src/upgrade-read-issuer.js";
import { parseBrokerReadPath } from "../src/upgrade-read-protocol.js";

vi.mock("../src/upgrade-read-issuer.js");

const controller = { id: 1194768990, repository: "OMT-Global/bootstrap" };
const flow = { id: 1232476439, repository: "OMT-Global/flow" };
const ownId = 500;
const build = "f".repeat(64);
const controllerHead = "a".repeat(40);
const flowHead = "b".repeat(40);
const extraTree = "d".repeat(40);
const manifest = Buffer.from("version: 1\n");
const manifestBlob = createHash("sha1").update(`blob ${manifest.length}\0`).update(manifest).digest("hex");
const manifestSha256 = createHash("sha256").update(manifest).digest("hex");
const rootTreeBytes = Buffer.concat([
  Buffer.from("40000 nested\0"), Buffer.from(extraTree, "hex"),
  Buffer.from("100644 project.bootstrap.yaml\0"), Buffer.from(manifestBlob, "hex")
]);
const rootTree = createHash("sha1").update(`tree ${rootTreeBytes.length}\0`).update(rootTreeBytes).digest("hex");
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const trust = { ownerSigningKey: publicKey, minimumEpoch: 3, verifiedControllerSha256: build, organizationId: ownId };
const now = new Date("2026-11-17T20:00:00.000Z");

function enrollment() {
  return {
    domain: "bootstrap-fleet-public-read", version: 1, canonicalization: "sorted-json-v1", epoch: 3,
    issuedAt: new Date(now.getTime() - 10_000).toISOString(),
    expiresAt: new Date(now.getTime() + 60_000).toISOString(),
    controllerSha256: build,
    app: { appId: 3, installationId: 4, organizationId: ownId, organization: "OMT-Global",
      permissions: { metadata: "read", contents: "read", issues: "read", actions: "read", checks: "read" } },
    repositories: [{ ...controller, inventory: true, pilot: true, governanceIssue: 62 },
      { ...flow, inventory: true, pilot: false }]
  };
}

function create(doc = enrollment(), changes: Partial<typeof trust> = {}, signatureOverride?: Uint8Array) {
  const bytes = controlWire(doc);
  const signal = new AbortController().signal;
  return { endpoint: createFleetReadBroker(bytes, signatureOverride ?? sign(null, bytes, privateKey),
    { ...trust, ...changes }, async () => "fabricated-test-signature", signal), signal };
}

function provider() {
  const close = vi.fn(async () => {});
  const output: string[] = [];
  const metadata = (row: typeof controller) => ({ id: row.id, name: row.repository.split("/")[1], full_name: row.repository,
    owner: { id: ownId, login: "OMT-Global", type: "Organization" }, visibility: "public", private: false,
    default_branch: "main", archived: false, disabled: false, fork: false, temp_clone_token: "fabricated-provider-only" });
  const replies = new Map<string, unknown>([
    ["/repos/OMT-Global/bootstrap", metadata(controller)],
    ["/repos/OMT-Global/flow", metadata(flow)],
    ["/repos/OMT-Global/bootstrap/git/ref/heads/main", { ref: "refs/heads/main", object: { type: "commit", sha: controllerHead } }],
    ["/repos/OMT-Global/flow/git/ref/heads/main", { ref: "refs/heads/main", object: { type: "commit", sha: flowHead } }],
    [`/repos/OMT-Global/bootstrap/git/commits/${controllerHead}`, { sha: controllerHead, tree: { sha: rootTree } }],
    [`/repos/OMT-Global/bootstrap/git/trees/${rootTree}`, { sha: rootTree, truncated: false, tree: [
      { path: "nested", type: "tree", mode: "040000", sha: extraTree },
      { path: "project.bootstrap.yaml", type: "blob", mode: "100644", sha: manifestBlob, size: manifest.length }
    ] }],
    [`/repos/OMT-Global/bootstrap/git/blobs/${manifestBlob}`, { sha: manifestBlob, size: manifest.length,
      encoding: "base64", content: manifest.toString("base64") }],
    ["/repos/OMT-Global/bootstrap/issues/62", { id: 62, number: 62, comments: 0 }],
  ]);
  let mutate: ((path: string, value: unknown) => unknown) | undefined;
  const issue = vi.fn(async (_row: { id: number; repository: string }, _permissions: ReadPermissions) => ({
    expiresAt: Date.now() + 120_000, close,
    async get(path: string) {
      output.push(path);
      if (!replies.has(path)) throw new Error("Unexpected fabricated provider route");
      const value = mutate ? mutate(path, replies.get(path)) : replies.get(path);
      return { value, bytes: Buffer.byteLength(JSON.stringify(value)), link: null };
    }
  }));
  vi.mocked(createReadAppIssuer).mockReturnValue({ issue, get stats() { return { requests: output.length, receivedBytes: 0 }; } });
  return { close, output, issue, metadata, replies, mutate(fn: typeof mutate) { mutate = fn; } };
}

async function read(ctx: ReturnType<typeof create>, path: string) {
  return ctx.endpoint.read(parseBrokerReadPath(path), false, ctx.signal);
}

async function bootstrap(ctx: ReturnType<typeof create>, hash = manifestSha256) {
  await read(ctx, "/repos/OMT-Global/bootstrap");
  await read(ctx, "/repos/OMT-Global/bootstrap/git/ref/heads/main");
  await read(ctx, `/repos/OMT-Global/bootstrap/git/commits/${controllerHead}`);
  await read(ctx, `/repos/OMT-Global/bootstrap/git/trees/${rootTree}`);
  await read(ctx, `/repos/OMT-Global/bootstrap/git/blobs/${manifestBlob}`);
  await ctx.endpoint.bindController({ ...controller, defaultBranch: "main", commit: controllerHead, manifestSha256: hash }, ctx.signal);
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(now);
  vi.resetAllMocks();
});
afterEach(() => vi.useRealTimers());

describe("protected fleet read enrollment", () => {
  it("rejects malformed, wrong-signature, stale and wrong-build enrollment before calling issuer", () => {
    expect(() => create(enrollment(), {}, new Uint8Array(64))).toThrowError(expect.objectContaining({ code: "broker-enrollment" }));
    expect(() => create(enrollment(), { minimumEpoch: 4 })).toThrowError(expect.objectContaining({ code: "broker-enrollment" }));
    expect(() => create(enrollment(), { verifiedControllerSha256: "a".repeat(64) })).toThrowError(expect.objectContaining({ code: "broker-enrollment" }));
    const doc = enrollment();
    doc.repositories[1]!.id = controller.id;
    expect(() => create(doc)).toThrowError(expect.objectContaining({ code: "broker-enrollment" }));
    expect(createReadAppIssuer).not.toHaveBeenCalled();
  });

  it("rejects nested bootstrap objects before activation and verifies tree bytes before granting descendants", async () => {
    const f = provider();
    const ctx = create();
    await read(ctx, "/repos/OMT-Global/bootstrap/git/ref/heads/main");
    await read(ctx, `/repos/OMT-Global/bootstrap/git/commits/${controllerHead}`);
    f.mutate((path, value) => path.endsWith(rootTree)
      ? { ...(value as Record<string, unknown>), tree: [{ path: "project.bootstrap.yaml", mode: "100644", type: "blob",
        sha: manifestBlob, size: manifest.length }] } : value);
    await expect(read(ctx, `/repos/OMT-Global/bootstrap/git/trees/${rootTree}`)).rejects.toMatchObject({ code: "invalid-response" });
    await expect(read(ctx, `/repos/OMT-Global/bootstrap/git/blobs/${manifestBlob}`)).rejects.toMatchObject({ code: "broker-object" });
    f.mutate(undefined);
    await read(ctx, `/repos/OMT-Global/bootstrap/git/trees/${rootTree}`);
    await expect(read(ctx, `/repos/OMT-Global/bootstrap/git/trees/${extraTree}`)).rejects.toMatchObject({ code: "broker-object" });
    expect(f.output).not.toContain(`/repos/OMT-Global/bootstrap/git/trees/${extraTree}`);
    await ctx.endpoint.close();
  });

  it("refuses an inactive fixed controller without applying that rule to public inventory", async () => {
    const f = provider();
    const ctx = create();
    f.mutate((path, value) => path === "/repos/OMT-Global/bootstrap" ? { ...f.metadata(controller), archived: true } : value);
    await expect(read(ctx, "/repos/OMT-Global/bootstrap")).rejects.toMatchObject({ code: "broker-controller" });
    await expect(read(ctx, "/repos/OMT-Global/bootstrap")).rejects.toMatchObject({ code: "aborted" });
    await ctx.endpoint.close();
    f.mutate((path, value) => path === "/repos/OMT-Global/flow" ? { ...f.metadata(flow), archived: true } : value);
    const fresh = create();
    await bootstrap(fresh);
    await expect(read(fresh, "/repos/OMT-Global/flow")).resolves.toMatchObject({ value: { archived: true } });
    await fresh.endpoint.close();
  });

  it("uses only controller objects until the exact current manifest is observed and bound", async () => {
    const f = provider();
    const ctx = create();
    await expect(read(ctx, "/repos/OMT-Global/flow")).rejects.toMatchObject({ code: "broker-controller" });
    expect(f.issue).not.toHaveBeenCalled();
    await expect(bootstrap(ctx, "e".repeat(64))).rejects.toMatchObject({ code: "broker-controller" });
    await expect(read(ctx, "/repos/OMT-Global/flow")).rejects.toMatchObject({ code: "broker-controller" });
    await bootstrap(ctx);
    const report = await read(ctx, "/repos/OMT-Global/flow");
    expect(report.value).toMatchObject({ id: flow.id, visibility: "public" });
    expect(report.value).not.toHaveProperty("temp_clone_token");
    expect(f.issue).toHaveBeenNthCalledWith(1, expect.objectContaining(controller), { metadata: "read", contents: "read" }, expect.any(AbortSignal));
    expect(f.issue).toHaveBeenNthCalledWith(2, expect.objectContaining(flow), { metadata: "read", contents: "read" }, expect.any(AbortSignal));
    await ctx.endpoint.close();
    expect(f.close).toHaveBeenCalledTimes(2);
  });

  it("requires enrolled routes and a public object graph", async () => {
    const f = provider();
    const ctx = create();
    await bootstrap(ctx);
    await expect(read(ctx, "/repos/OMT-Global/unknown")).rejects.toMatchObject({ code: "broker-scope" });
    const unknownTree = "e".repeat(40);
    await expect(read(ctx, `/repos/OMT-Global/bootstrap/git/trees/${unknownTree}`)).rejects.toMatchObject({ code: "broker-object" });
    await expect(read(ctx, "/repos/OMT-Global/flow/actions/workflows/extended-validation.yml")).rejects.toMatchObject({ code: "broker-scope" });
    expect(f.output).not.toContain(`/repos/OMT-Global/bootstrap/git/trees/${unknownTree}`);
    expect(f.issue).toHaveBeenCalledTimes(1);
    await expect(read(ctx, "/repos/OMT-Global/bootstrap/issues/62")).resolves.toMatchObject({ value: { number: 62 } });
    expect(f.issue).toHaveBeenNthCalledWith(2, expect.objectContaining(controller), { metadata: "read", issues: "read" }, expect.any(AbortSignal));
    await expect(read(ctx, "/repos/OMT-Global/bootstrap/issues/63")).rejects.toMatchObject({ code: "broker-scope" });
    expect(f.output).not.toContain("/repos/OMT-Global/bootstrap/issues/63");
    await ctx.endpoint.close();
  });

  it("binds pilot and historical reads to exact decision locators from the controller channel", async () => {
    const f = provider();
    const ctx = create();
    const selected = "/repos/OMT-Global/bootstrap/pulls/11";
    const other = "/repos/OMT-Global/bootstrap/pulls/12";
    const commit = "9".repeat(40);
    const historic = `/repos/OMT-Global/bootstrap/git/commits/${commit}`;
    f.replies.set(selected, { number: 11, state: "closed", merged: true });
    f.replies.set(historic, { sha: commit, tree: { sha: rootTree } });
    await bootstrap(ctx);
    await expect(read(ctx, selected)).rejects.toMatchObject({ code: "broker-scope" });
    await expect(read(ctx, historic)).rejects.toMatchObject({ code: "broker-object" });
    await expect(ctx.endpoint.authorizeEvidence!({ ...flow, kind: "pilot", pull: 11, commits: [commit] }, ctx.signal)).rejects.toMatchObject({ code: "broker-scope" });
    await expect(ctx.endpoint.authorizeEvidence!({ ...flow, kind: "adr", commit }, ctx.signal)).rejects.toMatchObject({ code: "broker-scope" });
    await ctx.endpoint.authorizeEvidence!({ ...controller, kind: "pilot", pull: 11, commits: [commit] }, ctx.signal);
    await expect(read(ctx, selected)).resolves.toMatchObject({ value: { number: 11 } });
    await expect(read(ctx, historic)).resolves.toMatchObject({ value: { sha: commit } });
    await expect(read(ctx, other)).rejects.toMatchObject({ code: "broker-scope" });
    expect(f.output).not.toContain(other);
    await ctx.endpoint.close();
  });

  it("reports unconfirmed issuance and cannot claim confirmed cleanup", async () => {
    const f = provider();
    const ctx = create();
    f.issue.mockRejectedValueOnce(Object.assign(new Error("fabricated provider data"), { code: "issuance-unconfirmed" }));
    await expect(read(ctx, "/repos/OMT-Global/bootstrap")).rejects.toMatchObject({ code: "issuance-unconfirmed" });
    await expect(ctx.endpoint.close()).rejects.toMatchObject({ code: "broker-cleanup" });
  });

  it.each([
    [{ default_branch: "changed" }, "broker-controller"],
    [{ default_branch: "changed%2fbranch" }, "broker-unavailable"],
    [{ owner: null }, "invalid-response"]
  ])("revokes invocation authority after observing bound-controller identity drift %j", async (changes, code) => {
    const f = provider();
    const ctx = create();
    await bootstrap(ctx);
    f.mutate((path, value) => path === "/repos/OMT-Global/bootstrap"
      ? { ...f.metadata(controller), ...changes } : value);
    await expect(read(ctx, "/repos/OMT-Global/bootstrap")).rejects.toMatchObject({ code });
    await expect(read(ctx, "/repos/OMT-Global/flow")).rejects.toMatchObject({ code: "aborted" });
    expect(f.issue).toHaveBeenCalledTimes(1);
    await ctx.endpoint.close();
  });

  it("withholds the batch when visibility changes during its provider reads", async () => {
    const f = provider();
    const ctx = create();
    await bootstrap(ctx);
    let reads = 0;
    f.mutate((path, value) => path === "/repos/OMT-Global/flow" && ++reads === 2
      ? { ...f.metadata(flow), private: true, visibility: "private" } : value);
    await expect(read(ctx, "/repos/OMT-Global/flow/git/ref/heads/main")).rejects.toMatchObject({ code: "broker-repository" });
    expect(f.output.slice(-3)).toEqual(["/repos/OMT-Global/flow", "/repos/OMT-Global/flow/git/ref/heads/main", "/repos/OMT-Global/flow"]);
    await ctx.endpoint.close();
  });

  it("waits for issuer settlement and closes a late lease before returning cleanup", async () => {
    const f = provider();
    const ctx = create();
    let release: ((lease: Awaited<ReturnType<typeof f.issue>>) => void) | undefined;
    const pending = new Promise<Awaited<ReturnType<typeof f.issue>>>((resolve) => { release = resolve; });
    f.issue.mockReturnValueOnce(pending);
    const inFlight = read(ctx, "/repos/OMT-Global/bootstrap");
    const denied = expect(inFlight).rejects.toMatchObject({ code: "aborted" });
    const closing = ctx.endpoint.close();
    expect(f.close).not.toHaveBeenCalled();
    release?.({ expiresAt: Date.now() + 120_000, close: f.close, get: vi.fn() });
    await denied;
    await closing;
    expect(f.close).toHaveBeenCalledOnce();
  });
});
