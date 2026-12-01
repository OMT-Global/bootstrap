import { afterEach, describe, expect, it, vi } from "vitest";
import { createReadAppIssuer, type ReadAppIdentity, type ReadPermissions } from "../src/upgrade-read-issuer.js";

const api = "https://api.github.com";
const jwt = "fabricated.application.signature";
const access = "fabricated-read-grant-abcdef12345";
const org = { id: 421, login: "FixtureOrg", type: "Organization" };
const repository = { id: 875, repository: "FixtureOrg/sample" };
const metadata = { id: repository.id, full_name: repository.repository, private: false, visibility: "public", owner: org };
const ceiling: ReadPermissions = { metadata: "read", contents: "read", actions: "read" };
const grant: ReadPermissions = { metadata: "read", contents: "read" };
const config: ReadAppIdentity = { appId: 17, installationId: 29, organizationId: org.id, organization: org.login, permissions: ceiling };

function json(path: string, body: unknown, status = 200, headers?: HeadersInit): Response {
  const fields = new Headers(headers);
  if (!fields.has("content-type")) fields.set("content-type", "application/json");
  const response = new Response(status === 204 ? null : JSON.stringify(body), { status, headers: fields });
  Object.defineProperty(response, "url", { value: api + path });
  return response;
}

function fixture() {
  const app = { id: config.appId, owner: { ...org }, permissions: { ...ceiling } };
  const installation = { id: config.installationId, app_id: config.appId, target_id: org.id, target_type: "Organization",
    account: { ...org }, repository_selection: "selected", suspended_at: null, permissions: { ...ceiling } };
  const minted = {
    token: access, permissions: { ...grant }, repository_selection: "selected",
    repositories: [metadata], expires_at: new Date(Date.now() + 60 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z")
  };
  const inventory = { total_count: 1, repositories: [metadata] };
  const handlers: Record<string, () => Response | Promise<Response>> = {};
  const fetch = vi.fn(async (input: string, init: RequestInit) => {
    const path = input.slice(api.length);
    const route = `${init.method} ${path}`;
    if (handlers[route]) return handlers[route]();
    switch (route) {
      case "GET /app": return json(path, app);
      case "GET /app/installations/29": return json(path, installation);
      case "POST /app/installations/29/access_tokens": return json(path, minted, 201);
      case "GET /installation/repositories?per_page=100&page=1": return json(path, inventory);
      case "GET /repos/FixtureOrg/sample": return json(path, metadata);
      case "DELETE /installation/token": return json(path, null, 204);
      default: throw new Error("Unexpected fabricated GitHub route.");
    }
  });
  vi.stubGlobal("fetch", fetch);
  const signer = vi.fn(async (_signal: AbortSignal) => jwt);
  const issuer = createReadAppIssuer(config, signer);
  const invocation = new AbortController();
  const call = () => issuer.issue(repository, grant, invocation.signal);
  return { app, installation, minted, inventory, handlers, fetch, signer, issuer, invocation, call };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("fixed GitHub read App issuer", () => {
  it("validates the pinned App, issues one repository grant, and revokes it exactly once", async () => {
    const f = fixture();
    const lease = await f.call();
    expect(Object.keys(lease)).toEqual(["expiresAt", "get", "close"]);
    expect(lease.expiresAt).toBeLessThanOrEqual(Date.now() + 5 * 60_000);
    const caller = new AbortController();
    const result = await lease.get("/repos/FixtureOrg/sample", caller.signal);
    expect(result.value).toEqual(metadata);
    expect(result.bytes).toBeGreaterThan(0);
    expect(result.link).toBeNull();
    expect(f.signer).toHaveBeenCalledOnce();
    const [mintUrl, mint] = f.fetch.mock.calls[2]!;
    expect(mintUrl).toBe(api + "/app/installations/29/access_tokens");
    expect(JSON.parse(String(mint.body))).toEqual({ repository_ids: [repository.id], permissions: grant });
    await Promise.all([lease.close(), lease.close()]);
    expect(f.fetch.mock.calls.map(([url, init]) => [init.method, url])).toEqual([
      ["GET", api + "/app"], ["GET", api + "/app/installations/29"],
      ["POST", api + "/app/installations/29/access_tokens"], ["GET", api + "/installation/repositories?per_page=100&page=1"],
      ["GET", api + "/repos/FixtureOrg/sample"], ["DELETE", api + "/installation/token"]
    ]);
    for (const [index, [, request]] of f.fetch.mock.calls.entries()) {
      expect(new Headers(request.headers).get("authorization")).toBe(`Bearer ${index < 3 ? jwt : access}`);
      expect(request).toMatchObject({ redirect: "error", credentials: "omit", cache: "no-store" });
    }
    await expect(lease.get("/repos/FixtureOrg/sample", caller.signal)).rejects.toMatchObject({ code: "aborted" });
    expect(f.issuer.stats).toEqual({ requests: 6, receivedBytes: expect.any(Number) });
  });

  it.each(["app identity", "app owner", "app write", "installation identity", "installation scope",
    "installation suspended", "installation write"] as const)("refuses drift in %s before minting", async (fault) => {
    const f = fixture();
    if (fault === "app identity") f.app.id = 20;
    if (fault === "app owner") f.app.owner.id = 123;
    if (fault === "app write") Object.assign(f.app.permissions, { contents: "write" });
    if (fault === "installation identity") f.installation.target_id = 456;
    if (fault === "installation scope") f.installation.repository_selection = "all";
    if (fault === "installation suspended") Object.assign(f.installation, { suspended_at: "2025-01-01T00:00:00Z" });
    if (fault === "installation write") Object.assign(f.installation.permissions, { contents: "write" });
    await expect(f.call()).rejects.toMatchObject({ name: "Error" });
    expect(f.fetch.mock.calls.every(([, request]) => request.method === "GET")).toBe(true);
    expect(f.fetch.mock.calls.length).toBeLessThanOrEqual(2);
  });

  it.each(["overbroad permission", "missing permission", "expiry", "nonselected grant", "extra repository",
    "moved inventory", "private inventory", "paginated inventory"] as const)("revokes a known grant on %s", async (fault) => {
    const f = fixture();
    if (fault === "overbroad permission") Object.assign(f.minted.permissions, { actions: "read" });
    if (fault === "missing permission") f.minted.permissions = { metadata: "read" };
    if (fault === "expiry") f.minted.expires_at = "2000-01-01T00:00:00Z";
    if (fault === "nonselected grant") f.minted.repository_selection = "all";
    if (fault === "extra repository") f.minted.repositories = [metadata, metadata];
    if (fault === "moved inventory") f.inventory.repositories = [{ ...metadata, full_name: "FixtureOrg/new" }];
    if (fault === "private inventory") f.inventory.repositories = [{ ...metadata, private: true }];
    const path = "/installation/repositories?per_page=100&page=1";
    if (fault === "paginated inventory") f.handlers["GET " + path] = () => json(path, f.inventory, 200, { link: "</next>; rel=next" });
    await expect(f.call()).rejects.toMatchObject({ name: "Error" });
    expect(f.fetch.mock.calls.at(-1)).toEqual([api + "/installation/token", expect.objectContaining({
      method: "DELETE", headers: expect.objectContaining({ Authorization: `Bearer ${access}` })
    })]);
  });

  it("never retries an ambiguous mint and never includes provider error text", async () => {
    const f = fixture();
    f.handlers["POST /app/installations/29/access_tokens"] = () => { throw new Error(access); };
    const expected = { code: "issuance-unconfirmed", message: "GitHub read grant unavailable: issuance-unconfirmed." };
    await expect(f.call()).rejects.toMatchObject(expected);
    await expect(f.call()).rejects.toMatchObject(expected);
    expect(f.signer).toHaveBeenCalledOnce();
    expect(f.fetch).toHaveBeenCalledTimes(3);
  });

  it.each([
    { profile: "primary", status: 403, headers: new Headers({ "X-RateLimit-Remaining": "0" }) },
    { profile: "secondary", status: 429, headers: new Headers({ "Retry-After": "60" }) }
  ])("blocks new calls after $profile rate exhaustion while allowing revocation", async ({ status, headers }) => {
    const f = fixture();
    const lease = await f.call();
    const path = "/repos/FixtureOrg/sample";
    f.handlers["GET " + path] = () => json(path, { ignored: access }, status, headers);
    await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "rate-limit", httpStatus: status });
    await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "rate-limit" });
    await expect(f.call()).rejects.toMatchObject({ code: "rate-limit" });
    expect(f.fetch).toHaveBeenCalledTimes(5);
    await lease.close();
    expect(f.fetch).toHaveBeenCalledTimes(6);
  });

  it("blocks unauthorized path forms and failed cleanup without reusing the grant", async () => {
    const f = fixture();
    const lease = await f.call();
    for (const path of ["/repos/FixtureOrg/other", "//other.test/repos/FixtureOrg/sample",
      "/repos/FixtureOrg/sample/../../FixtureOrg/other", "/repos/FixtureOrg/sample#fragment",
      "/repos/FixtureOrg/sample/actions/runs/123/logs"]) {
      await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "invalid-input" });
    }
    await expect(lease.get("/repos/FixtureOrg/sample/actions/runs/123", f.invocation.signal))
      .rejects.toMatchObject({ code: "permission-mismatch" });
    expect(f.fetch).toHaveBeenCalledTimes(4);
    f.handlers["DELETE /installation/token"] = () => json("/installation/token", { ignored: access }, 503);
    await expect(lease.close()).rejects.toMatchObject({ code: "cleanup-unconfirmed" });
    await expect(lease.close()).rejects.toMatchObject({ code: "cleanup-unconfirmed" });
    await expect(f.call()).rejects.toMatchObject({ code: "cleanup-unconfirmed" });
    expect(f.fetch).toHaveBeenCalledTimes(5);
  });

  it("accepts the provider's abbreviated minted repository summary", async () => {
    const f = fixture();
    const { visibility: _, ...abbreviated } = metadata;
    const { metadata: _implicit, ...explicit } = grant;
    const path = "/app/installations/29/access_tokens";
    f.handlers["POST " + path] = () => json(path, { ...f.minted, permissions: explicit, repositories: [abbreviated] }, 201);
    const lease = await f.call();
    await lease.close();
  });

  it("serializes grant issuance and refuses data reads after the shorter local lease expires", async () => {
    const f = fixture();
    const pending = f.call();
    await expect(f.call()).rejects.toMatchObject({ code: "request-limit" });
    const lease = await pending;
    vi.spyOn(Date, "now").mockReturnValue(lease.expiresAt);
    await expect(lease.get("/repos/FixtureOrg/sample", f.invocation.signal)).rejects.toMatchObject({ code: "lease-expired" });
    await lease.close();
    expect(f.fetch.mock.calls.map(([, init]) => init.method)).toEqual(["GET", "GET", "POST", "GET", "DELETE"]);
  });

  it("binds a cached lease read to its current call instead of the completed issuer request", async () => {
    const f = fixture();
    const lease = await f.call();
    f.invocation.abort();
    const later = new AbortController();
    const path = "/repos/FixtureOrg/sample";
    await expect(lease.get(path, later.signal)).resolves.toMatchObject({ value: metadata });
    later.abort();
    await expect(lease.get(path, later.signal)).rejects.toMatchObject({ code: "aborted" });
    await lease.close();
    expect(f.fetch).toHaveBeenCalledTimes(6);
  });

  it("returns on caller cancellation even while the protected signer is waiting", async () => {
    const f = fixture();
    let notifySigned!: () => void;
    const signing = new Promise<void>((ready) => { notifySigned = ready; });
    f.signer.mockImplementationOnce(() => {
      notifySigned();
      return new Promise<string>(() => undefined);
    });
    const pending = f.call();
    await signing;
    f.invocation.abort();
    await expect(pending).rejects.toMatchObject({ code: "aborted" });
    expect(f.fetch).not.toHaveBeenCalled();
  });

  it("rejects an aborted issuance before signing and revokes a known grant when readback is canceled", async () => {
    const f = fixture();
    f.invocation.abort();
    await expect(f.call()).rejects.toMatchObject({ code: "aborted" });
    expect(f.signer).not.toHaveBeenCalled();
    expect(f.fetch).not.toHaveBeenCalled();
    const next = fixture();
    const path = "/installation/repositories?per_page=100&page=1";
    next.handlers["GET " + path] = () => {
      next.invocation.abort();
      return json(path, next.inventory);
    };
    await expect(next.call()).rejects.toMatchObject({ code: "aborted" });
    expect(next.fetch.mock.calls.at(-1)?.[1].method).toBe("DELETE");
  });

  it("rejects truncated, duplicate-member and redirected credentialed responses", async () => {
    const f = fixture();
    const lease = await f.call();
    const path = "/repos/FixtureOrg/sample";
    const accepted = json(path, {}, 200, { "content-length": "6" });
    f.handlers["GET " + path] = () => accepted;
    await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "invalid-response" });
    const duplicate = new Response('{"x":1,"x":2}', { headers: { "content-type": "application/json" } });
    Object.defineProperty(duplicate, "url", { value: api + path });
    f.handlers["GET " + path] = () => duplicate;
    await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "invalid-response" });
    const redirected = json(path, {});
    Object.defineProperty(redirected, "redirected", { value: true });
    f.handlers["GET " + path] = () => redirected;
    await expect(lease.get(path, f.invocation.signal)).rejects.toMatchObject({ code: "invalid-response" });
    await lease.close();
  });
});
