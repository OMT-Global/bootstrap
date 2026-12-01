import { AsyncLocalStorage } from "node:async_hooks";
import { Socket } from "node:net";
import { performance } from "node:perf_hooks";

import {
  BrokerProtocolError, brokerReadLink, brokerReadPath, isBrokerPage, parseBrokerJson, parseBrokerReadPath, type BrokerReadRequest
} from "./upgrade-read-protocol.js";
import { ObservationFailure } from "./upgrade-public-read.js";

export interface BrokerControllerProof {
  repository: string;
  id: number;
  defaultBranch: string;
  commit: string;
  manifestSha256: string;
}

export type BrokerEvidenceLocator =
  | { kind: "pilot"; repository: string; id: number; pull: number; commits: string[] }
  | { kind: "adr"; repository: string; id: number; commit: string };

export interface BrokerReadResponse {
  value: unknown;
  link: string | null;
  bytes: number;
}

export interface BrokerEndpoint {
  read(request: BrokerReadRequest, paginated: boolean, signal: AbortSignal): Promise<BrokerReadResponse>;
  bindController(proof: BrokerControllerProof, signal: AbortSignal): Promise<void>;
  authorizeEvidence?(locator: BrokerEvidenceLocator, signal: AbortSignal): Promise<void>;
  close(): Promise<void>;
}

type Command = { op: "read"; request: BrokerReadRequest; paginated: boolean }
  | { op: "bind"; proof: BrokerControllerProof }
  | { op: "authorize-evidence"; locator: BrokerEvidenceLocator }
  | { op: "close" };
type ReadCommand = Extract<Command, { op: "read" }>;
type Reply = { ok: true } | ({ ok: true } & BrokerReadResponse)
  | { ok: false; code: string; httpStatus?: number };
type InvocationClock = { original: AbortSignal; signal: AbortSignal; timeout: AbortSignal; deadline: number };

const version = 1;
const invocationMilliseconds = 300_000;
const maxCommands = 10_000;
const maxRequestFrame = 16 * 1024;
const maxResponseBytes = 2 * 1024 ** 2;
const maxResponseFrame = maxResponseBytes + 16 * 1024;
const ownedSockets = new WeakSet<Socket>();
const errorCodes = new Set([
  "aborted", "deadline", "transport", "invalid-input", "invalid-response", "response-limit",
  "request-limit", "rate-limit", "http-error", "pagination", "permission-mismatch", "invalid-expiry",
  "invalid-identity", "cleanup-unconfirmed", "invalid-repository", "signer", "invalid-app",
  "invalid-installation", "issuance-unconfirmed", "grant-mismatch", "lease-expired",
  "broker-failed", "broker-protocol", "broker-cleanup", "broker-unavailable",
  "broker-enrollment", "broker-repository", "broker-controller", "broker-object", "broker-scope"
]);

function failure(code: string): ObservationFailure {
  return new ObservationFailure(code);
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw failure("broker-protocol");
  return value as Record<string, unknown>;
}

function fields(value: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(value).length !== expected.length ||
      expected.some((name) => !Object.hasOwn(value, name))) throw failure("broker-protocol");
}

function safeStatus(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 100 && value <= 599;
}

function positiveId(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function commitId(value: unknown): value is string {
  return typeof value === "string" && value.length === 40 && !/[^a-f0-9]/.test(value);
}

function controllerProof(value: unknown): BrokerControllerProof {
  const proof = object(value);
  fields(proof, ["repository", "id", "defaultBranch", "commit", "manifestSha256"]);
  if (typeof proof.repository !== "string" || !positiveId(proof.id) ||
      typeof proof.defaultBranch !== "string" || !commitId(proof.commit) ||
      typeof proof.manifestSha256 !== "string" || !/^[a-f0-9]{64}$/.test(proof.manifestSha256) ||
      proof.manifestSha256.length !== 64) throw failure("broker-protocol");
  brokerReadPath({ repository: proof.repository, kind: "head", branch: proof.defaultBranch });
  return { repository: proof.repository, id: proof.id, defaultBranch: proof.defaultBranch,
    commit: proof.commit, manifestSha256: proof.manifestSha256 };
}

function evidenceLocator(value: unknown): BrokerEvidenceLocator {
  const locator = object(value);
  const { repository, id } = locator;
  if (typeof repository !== "string" || !positiveId(id)) throw failure("broker-protocol");
  brokerReadPath({ repository, kind: "repository" });
  if (locator.kind === "adr") {
    fields(locator, ["kind", "repository", "id", "commit"]);
    if (!commitId(locator.commit)) throw failure("broker-protocol");
    return { kind: "adr", repository, id, commit: locator.commit };
  }
  if (locator.kind !== "pilot") throw failure("broker-protocol");
  fields(locator, ["kind", "repository", "id", "pull", "commits"]);
  if (!positiveId(locator.pull) || !Array.isArray(locator.commits) ||
      locator.commits.length === 0 || locator.commits.length > 16) throw failure("broker-protocol");
  const commits: unknown[] = [...locator.commits];
  if (!commits.every(commitId)) throw failure("broker-protocol");
  return { kind: "pilot", repository, id, pull: locator.pull, commits };
}

function readCommand(request: BrokerReadRequest, paginated: unknown): ReadCommand {
  if (typeof paginated !== "boolean" || paginated !== isBrokerPage(request)) throw failure("broker-protocol");
  return { op: "read", request, paginated };
}

function response(value: Record<string, unknown>, command: ReadCommand): BrokerReadResponse {
  if (value.link !== null && typeof value.link !== "string" || typeof value.bytes !== "number" ||
      !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > maxResponseBytes) {
    throw failure("broker-protocol");
  }
  return { value: value.value, link: brokerReadLink(command.request, value.link), bytes: value.bytes };
}

function safeError(error: unknown): Extract<Reply, { ok: false }> {
  if (error instanceof BrokerProtocolError) return { ok: false, code: "broker-protocol" };
  if (error instanceof Error) {
    const { code, httpStatus } = error as { code?: unknown; httpStatus?: unknown };
    if (typeof code === "string" && errorCodes.has(code)) {
      return { ok: false, code, ...(safeStatus(httpStatus) ? { httpStatus } : {}) };
    }
  }
  return { ok: false, code: "broker-failed" };
}

function assertLive(signal: AbortSignal): void {
  if (signal.aborted) throw failure("aborted");
}

function invocationClock(original: AbortSignal): InvocationClock {
  const deadline = performance.now() + invocationMilliseconds;
  const timeout = AbortSignal.timeout(invocationMilliseconds);
  return { original, timeout, deadline, signal: AbortSignal.any([original, timeout]) };
}

function assertInvocation(clock: InvocationClock): void {
  assertLive(clock.original);
  if (clock.timeout.aborted || performance.now() >= clock.deadline) throw failure("deadline");
}

function own(socket: Socket): void {
  if (!(socket instanceof Socket) || socket.pending || socket.destroyed || !socket.readable ||
      !socket.writable || socket.remoteAddress !== undefined || socket.localAddress !== undefined ||
      socket.readableEncoding !== null || socket.readableFlowing === true || socket.listenerCount("data") !== 0 ||
      socket.listenerCount("readable") !== 0 || ownedSockets.has(socket)) {
    throw failure("broker-unavailable");
  }
  ownedSockets.add(socket);
  socket.on("error", () => socket.destroy());
}

async function whileLive<T>(signal: AbortSignal, operation: () => Promise<T>): Promise<T> {
  assertLive(signal);
  let onAbort: () => void = () => {};
  try {
    const canceled = new Promise<never>((_, reject) => {
      onAbort = () => reject(failure("aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
    });
    const result = await Promise.race([canceled, Promise.resolve().then(() => {
      assertLive(signal);
      return operation();
    })]);
    assertLive(signal);
    return result;
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

// A command's complete reply precedes the next command. Extra bytes in the same
// frame are invalid, including a second pipelined command.
class Framing {
  private readonly input: AsyncIterator<Buffer>;
  constructor(private readonly socket: Socket) {
    this.input = socket.iterator({ destroyOnReturn: false }) as AsyncIterator<Buffer>;
  }

  async receive(limit: number): Promise<unknown> {
    let frame = Buffer.allocUnsafe(Math.min(4096, limit));
    let used = 0;
    try {
      while (true) {
        const part = await this.input.next();
        if (part.done) throw failure("transport");
        if (!Buffer.isBuffer(part.value)) throw failure("broker-protocol");
        const end = part.value.indexOf(10);
        if (end !== -1 && end !== part.value.length - 1) throw failure("broker-protocol");
        const size = end === -1 ? part.value.length : end;
        if (used + size > limit) throw failure("response-limit");
        if (used + size > frame.length) {
          const expanded = Buffer.allocUnsafe(Math.min(limit, Math.max(used + size, frame.length * 2)));
          frame.copy(expanded, 0, 0, used);
          frame = expanded;
        }
        part.value.copy(frame, used, 0, size);
        used += size;
        if (end !== -1) return parseBrokerJson(frame.subarray(0, used), limit);
      }
    } catch (error) {
      if (error instanceof ObservationFailure) throw error;
      throw failure(error instanceof BrokerProtocolError ? "broker-protocol" : "transport");
    }
  }

  async send(message: unknown, limit: number): Promise<void> {
    const text = JSON.stringify(message);
    if (Buffer.byteLength(text) > limit) throw failure("response-limit");
    await new Promise<void>((resolve, reject) => {
      this.socket.write(text + "\n", (error) => error ? reject(failure("transport")) : resolve());
    });
  }
}

function parseCommand(value: unknown, sequence: number): Command {
  const data = object(value);
  if (data.v !== version || data.seq !== sequence) throw failure("broker-protocol");
  switch (data.op) {
    case "read":
      fields(data, ["v", "seq", "op", "request", "paginated"]);
      return readCommand(parseBrokerReadPath(brokerReadPath(data.request)), data.paginated);
    case "bind":
      fields(data, ["v", "seq", "op", "proof"]);
      return { op: "bind", proof: controllerProof(data.proof) };
    case "authorize-evidence":
      fields(data, ["v", "seq", "op", "locator"]);
      return { op: "authorize-evidence", locator: evidenceLocator(data.locator) };
    case "close":
      fields(data, ["v", "seq", "op"]);
      return { op: "close" };
    default:
      throw failure("broker-protocol");
  }
}

function parseReply(value: unknown, sequence: number, command: Command): Reply {
  const data = object(value);
  if (data.v !== version || data.seq !== sequence || data.op !== command.op) throw failure("broker-protocol");
  const header = ["v", "seq", "op", "ok"];
  if (data.ok === false) {
    fields(data, data.httpStatus === undefined ? [...header, "code"] : [...header, "code", "httpStatus"]);
    if (typeof data.code !== "string" || !errorCodes.has(data.code) ||
        data.httpStatus !== undefined && !safeStatus(data.httpStatus)) throw failure("broker-protocol");
    return { ok: false, code: data.code, ...(data.httpStatus === undefined ? {} : { httpStatus: data.httpStatus }) };
  }
  if (data.ok !== true) throw failure("broker-protocol");
  if (command.op === "read") {
    fields(data, [...header, "value", "link", "bytes"]);
    return { ok: true, ...response(data, command) };
  }
  fields(data, header);
  return { ok: true };
}

const invocation = new AsyncLocalStorage<BrokerClient>();

class BrokerClient {
  private readonly frames: Framing;
  private queue = Promise.resolve();
  private sequence = 0;
  private scheduled = 0;
  private pending = 0;
  private closing = false;

  constructor(private readonly socket: Socket, private readonly clock: InvocationClock) {
    this.frames = new Framing(socket);
  }

  async request(command: Exclude<Command, { op: "close" }>, signal: AbortSignal): Promise<Reply> {
    assertInvocation(this.clock);
    assertLive(signal);
    if (this.closing || this.socket.destroyed) throw failure("broker-unavailable");
    if (this.scheduled === maxCommands - 1) throw failure("request-limit");
    this.scheduled++;
    const onAbort = () => this.socket.destroy();
    this.pending++;
    signal.addEventListener("abort", onAbort, { once: true });
    const operation = this.queue.then(() => this.exchange(command, signal));
    this.queue = operation.then(() => {}, () => {});
    try {
      return await operation;
    } finally {
      this.pending--;
      signal.removeEventListener("abort", onAbort);
    }
  }

  async finish(): Promise<void> {
    this.closing = true;
    if (this.pending !== 0 || this.socket.destroyed) throw failure("broker-cleanup");
    try {
      await this.exchange({ op: "close" }, this.clock.signal);
    } catch {
      assertInvocation(this.clock);
      throw failure("broker-cleanup");
    }
  }

  private async exchange(command: Command, signal: AbortSignal): Promise<Reply> {
    assertInvocation(this.clock);
    assertLive(signal);
    const sequence = ++this.sequence;
    if (sequence > maxCommands) throw failure("request-limit");
    let reply: Reply;
    try {
      await this.frames.send({ v: version, seq: sequence, ...command }, maxRequestFrame);
      reply = parseReply(await this.frames.receive(maxResponseFrame), sequence, command);
      assertInvocation(this.clock);
      assertLive(signal);
    } catch (error) {
      this.socket.destroy();
      assertInvocation(this.clock);
      assertLive(signal);
      if (error instanceof ObservationFailure) throw error;
      throw failure("broker-protocol");
    }
    if (!reply.ok) throw new ObservationFailure(reply.code, reply.httpStatus);
    return reply;
  }
}

export function hasFleetReadBroker(): boolean {
  return invocation.getStore() !== undefined;
}

export function brokeredRepositoryRead(path: string, paginated: boolean, signal: AbortSignal): Promise<BrokerReadResponse> | undefined {
  const client = invocation.getStore();
  if (!client) return undefined;
  return (async () => {
    let command: ReadCommand;
    try {
      command = readCommand(parseBrokerReadPath(path), paginated);
    } catch {
      throw failure("invalid-input");
    }
    const reply = await client.request(command, signal);
    if (!reply.ok || !("bytes" in reply)) throw failure("broker-protocol");
    const { value, link, bytes } = reply;
    return { value, link, bytes };
  })();
}

export async function bindBrokerController(input: BrokerControllerProof, signal: AbortSignal): Promise<void> {
  const client = invocation.getStore();
  if (!client) return;
  let proof: BrokerControllerProof;
  try {
    proof = controllerProof(input);
  } catch {
    throw failure("invalid-input");
  }
  await client.request({ op: "bind", proof }, signal);
}

/** The verified controller supplies locators from authenticated, owned decisions. */
export async function authorizeBrokerEvidence(input: BrokerEvidenceLocator, signal: AbortSignal): Promise<void> {
  const client = invocation.getStore();
  if (!client) return;
  let locator: BrokerEvidenceLocator;
  try {
    locator = evidenceLocator(input);
  } catch {
    throw failure("invalid-input");
  }
  await client.request({ op: "authorize-evidence", locator }, signal);
}

/** Internal entry for a trusted launcher holding an already connected local endpoint. */
export async function withFleetReadBroker<T>(socket: Socket, signal: AbortSignal, operation: () => Promise<T>): Promise<T> {
  if (hasFleetReadBroker()) throw failure("broker-unavailable");
  own(socket);
  const clock = invocationClock(signal);
  const onAbort = () => socket.destroy();
  clock.signal.addEventListener("abort", onAbort, { once: true });
  try {
    assertInvocation(clock);
    const client = new BrokerClient(socket, clock);
    let result: T;
    try {
      result = await whileLive(clock.signal, () => invocation.run(client, operation));
    } catch (error) {
      assertInvocation(clock);
      if (!socket.destroyed) await client.finish();
      throw error;
    }
    await client.finish();
    assertInvocation(clock);
    return result;
  } finally {
    socket.destroy();
    clock.signal.removeEventListener("abort", onAbort);
  }
}

/** The trusted launcher supplies the other endpoint and the credential-owner handler. */
export async function serveFleetReadBroker(
  socket: Socket, handler: BrokerEndpoint, options: { requireClose?: boolean } = {}
): Promise<void> {
  own(socket);
  const closed = new AbortController();
  const onClose = () => closed.abort();
  socket.once("close", onClose);
  socket.once("end", onClose);
  const clock = invocationClock(closed.signal);
  const onAbort = () => socket.destroy();
  clock.signal.addEventListener("abort", onAbort, { once: true });
  const frames = new Framing(socket);
  let cleanup: Promise<void> | undefined;
  const close = (): Promise<void> => cleanup ??= Promise.resolve().then(() => handler.close());

  try {
    for (let sequence = 1; sequence <= maxCommands; sequence++) {
      assertInvocation(clock);
      const command = parseCommand(await frames.receive(maxRequestFrame), sequence);
      assertInvocation(clock);
      if (command.op === "close") {
        let reply: Reply = { ok: true };
        try { await close(); }
        catch { reply = { ok: false, code: "broker-cleanup" }; }
        assertInvocation(clock);
        await frames.send({ v: version, seq: sequence, op: command.op, ...reply }, maxResponseFrame);
        return;
      }
      let reply: Reply;
      try {
        if (command.op === "read") {
          const observed = await whileLive(clock.signal, () => handler.read(command.request, command.paginated, clock.signal));
          reply = { ok: true, ...response(object(observed), command) };
        } else if (command.op === "bind") {
          await whileLive(clock.signal, () => handler.bindController(command.proof, clock.signal));
          reply = { ok: true };
        } else {
          const authorize = handler.authorizeEvidence;
          if (!authorize) throw failure("broker-scope");
          await whileLive(clock.signal, () => authorize.call(handler, command.locator, clock.signal));
          reply = { ok: true };
        }
      } catch (error) {
        reply = safeError(error);
      }
      assertInvocation(clock);
      await frames.send({ v: version, seq: sequence, op: command.op, ...reply }, maxResponseFrame);
    }
    throw failure("request-limit");
  } catch {
    if (options.requireClose || !closed.signal.aborted) {
      assertInvocation(clock);
      throw failure("broker-protocol");
    }
  } finally {
    socket.destroy();
    clock.signal.removeEventListener("abort", onAbort);
    await close().catch(() => { throw failure("broker-cleanup"); });
  }
}
