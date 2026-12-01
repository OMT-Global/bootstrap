import { performance } from "node:perf_hooks";
import { brokerReadRole, isBrokerPage, parseBrokerJson, parseBrokerReadPath } from "./upgrade-read-protocol.js";

const api = "https://api.github.com";
const responseLimit = 2 * 1024 ** 2;
const operationLimit = 5 * 60_000;
const invocationByteLimit = 256 * 1024 ** 2;
const requestLimit = 10_000;
const requestConcurrency = 8;
const permissionKeys = ["metadata", "contents", "issues", "actions", "checks"] as const;
const rolePermissions = { objects: "contents", governance: "issues", ci: "actions" } as const;
type Permission = typeof permissionKeys[number];

export type ReadPermissions = Readonly<Partial<Record<Permission, "read">>>;
export interface ReadAppIdentity {
  readonly appId: number;
  readonly installationId: number;
  readonly organizationId: number;
  readonly organization: string;
  readonly permissions: ReadPermissions;
}
interface Repository {
  readonly id: number;
  readonly repository: string;
}
export interface ReadAppLease {
  readonly expiresAt: number;
  get(path: string, signal: AbortSignal): Promise<{ value: unknown; link: string | null; bytes: number }>;
  close(): Promise<void>;
}
export class ReadAppIssuerError extends Error {
  constructor(readonly code: string, readonly httpStatus?: number) {
    super(`GitHub read grant unavailable: ${code}.`);
  }
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new ReadAppIssuerError("invalid-response");
  return value as Record<string, unknown>;
}

function permissions(value: unknown): ReadPermissions {
  const input = object(value);
  if (Object.entries(input).some(([name, mode]) => !permissionKeys.some((key) => key === name) || mode !== "read")) {
    throw new ReadAppIssuerError("permission-mismatch");
  }
  return Object.freeze({ metadata: "read", ...input }) as ReadPermissions;
}

function samePermissions(left: ReadPermissions, right: ReadPermissions): boolean {
  return permissionKeys.every((key) => left[key] === right[key]);
}

function token(value: unknown): value is string {
  return typeof value === "string" && value.length >= 20 && value.length <= 4096 &&
    /^[A-Za-z0-9._~+/-]+={0,2}(?![\s\S])/.test(value);
}

function positiveId(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function expiration(value: unknown, issued: number): number {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z(?![\s\S])/.test(value)) {
    throw new ReadAppIssuerError("invalid-expiry");
  }
  const expires = Date.parse(value);
  if (!Number.isFinite(expires) || new Date(expires).toISOString().replace(".000Z", "Z") !== value ||
      expires - issued < 30_000 || expires - issued > 3_660_000) {
    throw new ReadAppIssuerError("invalid-expiry");
  }
  return Math.min(expires, issued + operationLimit);
}

function account(value: unknown, config: ReadAppIdentity): boolean {
  const row = object(value);
  return row.id === config.organizationId && row.login === config.organization && row.type === "Organization";
}

function checkedUrl(path: string): URL {
  if (!/^\/(?!\/)/.test(path) || path.length > 8192) throw new ReadAppIssuerError("invalid-input");
  const url = new URL(path, api);
  if (url.origin !== api || url.username || url.password || url.hash || url.pathname + url.search !== path) {
    throw new ReadAppIssuerError("invalid-input");
  }
  return url;
}

function onePublicRepository(value: unknown, repo: Repository, config: ReadAppIdentity): boolean {
  if (!Array.isArray(value) || value.length !== 1) return false;
  const row = object(value[0]);
  // The token response can omit visibility. Broker metadata checks require it explicitly.
  return row.id === repo.id && row.full_name === repo.repository && row.private === false &&
    (row.visibility === undefined || row.visibility === "public") && account(row.owner, config);
}

/** Internal to the credential-owning broker process. The trusted signer stays in that process. */
export function createReadAppIssuer(config: ReadAppIdentity, signAppJwt: (signal: AbortSignal) => Promise<string>) {
  if (![config.appId, config.installationId, config.organizationId].every(positiveId) ||
      !/^[A-Za-z0-9][A-Za-z0-9-]{0,38}(?![\s\S])/.test(config.organization)) {
    throw new ReadAppIssuerError("invalid-identity");
  }
  const identity = Object.freeze({ ...config, permissions: permissions(config.permissions) });
  let requests = 0;
  let receivedBytes = 0;
  let inFlight = 0;
  let rateLimited = false;
  let issuing = false;
  let terminal: "issuance-unconfirmed" | "cleanup-unconfirmed" | undefined;

  async function request(path: string, method: "GET" | "POST" | "DELETE", authorization: string, signal: AbortSignal,
    status: number, body?: object, paginated = false): Promise<{ value: unknown; link: string | null; bytes: number }> {
    if (signal.aborted) throw new ReadAppIssuerError("aborted");
    const url = checkedUrl(path);
    if (method !== "DELETE") {
      if (terminal) throw new ReadAppIssuerError(terminal);
      if (rateLimited) throw new ReadAppIssuerError("rate-limit");
      if (inFlight >= requestConcurrency || requests >= requestLimit || receivedBytes >= invocationByteLimit) {
        throw new ReadAppIssuerError("request-limit");
      }
    }
    const deadline = AbortSignal.timeout(15_000);
    const operation = AbortSignal.any([signal, deadline]);
    let response: Response | undefined;
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    let finished = false;
    try {
      requests++;
      inFlight++;
      response = await fetch(url.href, {
        method, redirect: "error", credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", signal: operation,
        headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${authorization}`,
          "X-GitHub-Api-Version": "2026-03-10", ...(body ? { "Content-Type": "application/json" } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {})
      });
      if (operation.aborted) throw new ReadAppIssuerError("aborted");
      if (response.redirected || response.url !== url.href) throw new ReadAppIssuerError("invalid-response");
      if (response.status === 429 || response.headers.get("x-ratelimit-remaining") === "0" ||
          response.status === 403 && response.headers.has("retry-after")) {
        rateLimited = true;
      }
      if (response.status !== status) {
        throw new ReadAppIssuerError(rateLimited ? "rate-limit" : "http-error", response.status);
      }
      const link = response.headers.get("link");
      if ((link?.length ?? 0) > 8192 || link && !paginated) throw new ReadAppIssuerError("pagination");
      if (status === 204) {
        if (response.body) throw new ReadAppIssuerError("invalid-response");
        return { value: null, link: null, bytes: 0 };
      }
      const type = response.headers.get("content-type")?.split(";", 1)[0]?.trim();
      const length = response.headers.get("content-length");
      if (!["application/json", "application/vnd.github+json"].includes(type ?? "") ||
          length !== null && (!/^\d+(?![\s\S])/.test(length) || Number(length) > responseLimit) ||
          !response.body) throw new ReadAppIssuerError("invalid-response");
      reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      for (;;) {
        const part = await reader.read();
        if (operation.aborted) throw new ReadAppIssuerError("aborted");
        if (part.done) break;
        bytes += part.value.byteLength;
        receivedBytes += part.value.byteLength;
        if (bytes > responseLimit || receivedBytes > invocationByteLimit) throw new ReadAppIssuerError("response-limit");
        chunks.push(part.value);
      }
      finished = true;
      const encoding = response.headers.get("content-encoding");
      if (length !== null && (!encoding || encoding === "identity") && Number(length) !== bytes) {
        throw new ReadAppIssuerError("invalid-response");
      }
      try {
        return { value: parseBrokerJson(Buffer.concat(chunks, bytes), responseLimit), link, bytes };
      } catch {
        throw new ReadAppIssuerError("invalid-response");
      }
    } catch (error) {
      if (signal.aborted) throw new ReadAppIssuerError("aborted");
      if (deadline.aborted) throw new ReadAppIssuerError("deadline");
      if (error instanceof ReadAppIssuerError) throw error;
      throw new ReadAppIssuerError("transport");
    } finally {
      inFlight--;
      if (reader) {
        if (!finished) void reader.cancel().catch(() => undefined);
        reader.releaseLock();
      } else if (response?.body) {
        void response.body.cancel().catch(() => undefined);
      }
    }
  }

  async function revoke(accessToken: string): Promise<void> {
    try {
      await request("/installation/token", "DELETE", accessToken, AbortSignal.timeout(15_000), 204);
    } catch {
      terminal = "cleanup-unconfirmed";
      throw new ReadAppIssuerError(terminal);
    }
  }

  async function issue(repo: Repository, requested: ReadPermissions, signal: AbortSignal): Promise<ReadAppLease> {
    if (signal.aborted) throw new ReadAppIssuerError("aborted");
    if (terminal) throw new ReadAppIssuerError(terminal);
    if (rateLimited) throw new ReadAppIssuerError("rate-limit");
    repo = Object.freeze({ ...repo });
    if (typeof repo.repository !== "string") throw new ReadAppIssuerError("invalid-repository");
    const [owner, slug, extra] = repo.repository.split("/");
    if (!positiveId(repo.id) || owner !== identity.organization || extra !== undefined || !slug ||
        [".", ".."].includes(slug) || !/^[A-Za-z0-9_.-]{1,100}(?![\s\S])/.test(slug)) {
      throw new ReadAppIssuerError("invalid-repository");
    }
    const grant = permissions(requested);
    if (permissionKeys.some((key) => grant[key] && !identity.permissions[key])) throw new ReadAppIssuerError("permission-mismatch");
    const signerDeadline = AbortSignal.timeout(15_000);
    const signerSignal = AbortSignal.any([signal, signerDeadline]);
    let rejectCanceled: ((error: ReadAppIssuerError) => void) | undefined;
    const cancelSigner = () => rejectCanceled?.(new ReadAppIssuerError(signal.aborted ? "aborted" : "deadline"));
    const cancelled = new Promise<never>((_, reject) => { rejectCanceled = reject; });
    signerSignal.addEventListener("abort", cancelSigner, { once: true });
    let jwt: string;
    try {
      jwt = await Promise.race([Promise.resolve().then(() => {
        if (signerSignal.aborted) throw new ReadAppIssuerError(signal.aborted ? "aborted" : "deadline");
        return signAppJwt(signerSignal);
      }), cancelled]);
    } catch {
      throw new ReadAppIssuerError(signal.aborted ? "aborted" : signerDeadline.aborted ? "deadline" : "signer");
    } finally {
      signerSignal.removeEventListener("abort", cancelSigner);
    }
    if (typeof jwt !== "string" || jwt.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![\s\S])/.test(jwt)) {
      throw new ReadAppIssuerError("signer");
    }
    const app = object((await request("/app", "GET", jwt, signal, 200)).value);
    if (app.id !== identity.appId || !account(app.owner, identity) || !samePermissions(permissions(app.permissions), identity.permissions)) {
      throw new ReadAppIssuerError("invalid-app");
    }
    const installation = `/app/installations/${identity.installationId}`;
    const live = object((await request(installation, "GET", jwt, signal, 200)).value);
    if (live.id !== identity.installationId || live.app_id !== identity.appId || !account(live.account, identity) ||
        live.target_id !== identity.organizationId || live.target_type !== "Organization" || live.repository_selection !== "selected" ||
        live.suspended_at !== null || !samePermissions(permissions(live.permissions), identity.permissions)) {
      throw new ReadAppIssuerError("invalid-installation");
    }
    const started = Date.now();
    const startedMonotonic = performance.now();
    let result: Record<string, unknown>;
    try {
      result = object((await request(`${installation}/access_tokens`, "POST", jwt, signal, 201, {
        repository_ids: [repo.id], permissions: grant
      })).value);
    } catch (error) {
      if (error instanceof ReadAppIssuerError && error.code === "rate-limit") throw error;
      terminal = "issuance-unconfirmed";
      throw new ReadAppIssuerError(terminal);
    }
    let accessToken = token(result.token) ? result.token : undefined;
    delete result.token;
    if (!accessToken) {
      terminal = "issuance-unconfirmed";
      throw new ReadAppIssuerError(terminal);
    }
    let expiresAt: number;
    try {
      expiresAt = expiration(result.expires_at, started);
      if (!samePermissions(permissions(result.permissions), grant) || result.repository_selection !== "selected" ||
          !onePublicRepository(result.repositories, repo, identity)) throw new ReadAppIssuerError("grant-mismatch");
      const inventory = object((await request("/installation/repositories?per_page=100&page=1", "GET", accessToken, signal, 200)).value);
      if (inventory.total_count !== 1 || !onePublicRepository(inventory.repositories, repo, identity)) {
        throw new ReadAppIssuerError("grant-mismatch");
      }
    } catch (error) {
      await revoke(accessToken);
      throw error;
    }
    const leaseAbort = new AbortController();
    let cleanup: Promise<void> | undefined;
    const elapsedExpiry = startedMonotonic + expiresAt - started;
    const check = (caller: AbortSignal) => {
      if (caller.aborted || leaseAbort.signal.aborted) throw new ReadAppIssuerError("aborted");
      if (terminal) throw new ReadAppIssuerError(terminal);
      const now = Date.now();
      if (now < started || now >= expiresAt || performance.now() >= elapsedExpiry) throw new ReadAppIssuerError("lease-expired");
    };
    const lease: ReadAppLease = {
      expiresAt,
      async get(path, caller) {
        check(caller);
        let coordinate: ReturnType<typeof parseBrokerReadPath>;
        try {
          coordinate = parseBrokerReadPath(path);
        } catch {
          throw new ReadAppIssuerError("invalid-input");
        }
        if (coordinate.repository !== repo.repository) throw new ReadAppIssuerError("invalid-input");
        const required = coordinate.kind === "repository" ? "metadata"
          : coordinate.kind === "check" ? "checks" : rolePermissions[brokerReadRole(coordinate)];
        if (grant[required] !== "read") throw new ReadAppIssuerError("permission-mismatch");
        const result = await request(path, "GET", accessToken!, AbortSignal.any([caller, leaseAbort.signal]),
          200, undefined, isBrokerPage(coordinate));
        check(caller);
        return result;
      },
      close() {
        if (cleanup) return cleanup;
        const disposing = accessToken!;
        accessToken = undefined;
        cleanup = Promise.resolve().then(() => revoke(disposing));
        leaseAbort.abort();
        return cleanup;
      }
    };
    try {
      check(signal);
      return Object.freeze(lease);
    } catch (error) {
      await lease.close();
      throw error;
    }
  }

  return Object.freeze({
    async issue(repo: Repository, requested: ReadPermissions, signal: AbortSignal): Promise<ReadAppLease> {
      if (issuing) throw new ReadAppIssuerError("request-limit");
      issuing = true;
      try {
        return await issue(repo, requested, signal);
      } finally {
        issuing = false;
      }
    },
    get stats() { return Object.freeze({ requests, receivedBytes }); }
  });
}
