import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, createConnection, Socket } from "node:net";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { setImmediate as nextTurn } from "node:timers/promises";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  authorizeBrokerEvidence, bindBrokerController, brokeredRepositoryRead, hasFleetReadBroker,
  serveFleetReadBroker, withFleetReadBroker, type BrokerEndpoint, type BrokerEvidenceLocator
} from "../src/upgrade-read-channel.js";
import { ObservationFailure, PublicObservationRead } from "../src/upgrade-public-read.js";

const repository = "OMT-Global/bootstrap";
const path = `/repos/${repository}`;
const proof = {
  repository,
  id: 1194768990,
  defaultBranch: "main",
  commit: "a".repeat(40),
  manifestSha256: "b".repeat(64)
};
const request = { v: 1, seq: 1, op: "read", request: { repository, kind: "repository" }, paginated: false };
const pilot = { kind: "pilot", repository, id: proof.id, pull: 272, commits: [proof.commit] } satisfies BrokerEvidenceLocator;
const adr = { kind: "adr", repository, id: proof.id, commit: proof.commit } satisfies BrokerEvidenceLocator;
const cleanup: Array<() => Promise<void>> = [];

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((success) => { resolve = success; });
  return { promise, resolve };
}

async function pair(): Promise<{ client: Socket; broker: Socket }> {
  const directory = await mkdtemp("/tmp/bootstrap-read-");
  const socketPath = join(directory, "broker.sock");
  const server = createServer();
  const accepted = once(server, "connection");
  server.listen(socketPath);
  await once(server, "listening");
  const client = createConnection(socketPath);
  const [broker] = await accepted as [Socket];
  if (client.connecting) await once(client, "connect");
  cleanup.push(async () => {
    client.destroy();
    broker.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(directory, { recursive: true, force: true });
  });
  return { client, broker };
}

function endpoint() {
  return {
    read: vi.fn<BrokerEndpoint["read"]>().mockResolvedValue({ value: { full_name: repository }, bytes: 40, link: null }),
    bindController: vi.fn<BrokerEndpoint["bindController"]>().mockResolvedValue(undefined),
    close: vi.fn<BrokerEndpoint["close"]>().mockResolvedValue(undefined)
  };
}

function send(socket: Socket, data: string | Buffer): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    socket.write(data, (error) => error ? reject(error) : resolve());
  });
}

afterEach(async () => {
  for (const dispose of cleanup.splice(0).reverse()) await dispose();
});

describe("owned public-read broker channel", () => {
  it("keeps ordinary reads anonymous and accepts validated proof only inside the owned invocation", async () => {
    const signal = new AbortController().signal;
    expect(hasFleetReadBroker()).toBe(false);
    expect(brokeredRepositoryRead(path, false, signal)).toBeUndefined();
    await expect(bindBrokerController(proof, signal)).resolves.toBeUndefined();

    const { client, broker } = await pair();
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    const result = await withFleetReadBroker(client, signal, async () => {
      expect(hasFleetReadBroker()).toBe(true);
      await bindBrokerController(proof, signal);
      return brokeredRepositoryRead(path, false, signal);
    });
    await serving;
    expect(result).toEqual({ value: { full_name: repository }, bytes: 40, link: null });
    expect(handler.bindController).toHaveBeenCalledWith(proof, expect.any(AbortSignal));
    expect(handler.read).toHaveBeenCalledWith({ repository, kind: "repository" }, false, expect.any(AbortSignal));
    expect(handler.close).toHaveBeenCalledOnce();
    expect(hasFleetReadBroker()).toBe(false);
  });

  it("refuses a freshness-sensitive observation inside a fleet broker session", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    const signal = new AbortController().signal;
    const fetch = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Unexpected direct request"));
    try {
      await withFleetReadBroker(client, signal, async () => {
        const read = new PublicObservationRead(signal, repository, undefined, 30_000);
        try { await expect(read.json(path)).rejects.toMatchObject({ code: "invalid-input" }); }
        finally { await read.close(); }
      });
      expect(fetch).not.toHaveBeenCalled();
    } finally { fetch.mockRestore(); await serving; }
    expect(handler.read).not.toHaveBeenCalled();
  });

  it("dispatches exact evidence locators and declines them when the broker has no handler", async () => {
    const signal = new AbortController().signal;
    await expect(authorizeBrokerEvidence(pilot, signal)).resolves.toBeUndefined();

    const first = await pair();
    const handler = { ...endpoint(), authorizeEvidence: vi.fn<NonNullable<BrokerEndpoint["authorizeEvidence"]>>()
      .mockResolvedValue(undefined) };
    const serving = serveFleetReadBroker(first.broker, handler);
    await withFleetReadBroker(first.client, signal, async () => {
      await expect(authorizeBrokerEvidence({ ...pilot, commits: [proof.commit + "\n"] }, signal))
        .rejects.toMatchObject({ code: "invalid-input" });
      await authorizeBrokerEvidence(pilot, signal);
      await authorizeBrokerEvidence(adr, signal);
    });
    await serving;
    expect(handler.authorizeEvidence.mock.calls.map(([locator]) => locator)).toEqual([pilot, adr]);

    const second = await pair();
    const refusing = endpoint();
    const servingRefusal = serveFleetReadBroker(second.broker, refusing);
    await expect(withFleetReadBroker(second.client, signal, () => authorizeBrokerEvidence(adr, signal)))
      .rejects.toMatchObject({ code: "broker-scope" });
    await servingRefusal;
    expect(refusing.close).toHaveBeenCalledOnce();
  });

  it("serializes concurrent reads and waits for cleanup acknowledgment before returning", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const firstStarted = deferred<void>();
    const firstFinished = deferred<void>();
    const closing = deferred<void>();
    const cleanupFinished = deferred<void>();
    handler.read.mockImplementationOnce(async () => {
      firstStarted.resolve();
      await firstFinished.promise;
      return { value: "first", bytes: 7, link: null };
    });
    handler.read.mockResolvedValueOnce({ value: "second", bytes: 8, link: null });
    handler.close.mockImplementation(async () => {
      closing.resolve();
      await cleanupFinished.promise;
    });
    const serving = serveFleetReadBroker(broker, handler);
    const signal = new AbortController().signal;
    let published = false;
    const output = withFleetReadBroker(client, signal, async () => {
      const first = brokeredRepositoryRead(path, false, signal);
      const second = brokeredRepositoryRead(path, false, signal);
      return Promise.all([first, second]);
    }).then((value) => { published = true; return value; });

    await firstStarted.promise;
    expect(handler.read).toHaveBeenCalledOnce();
    firstFinished.resolve();
    await closing.promise;
    expect(handler.read).toHaveBeenCalledTimes(2);
    expect(published).toBe(false);
    cleanupFinished.resolve();
    await expect(output).resolves.toEqual([
      { value: "first", bytes: 7, link: null }, { value: "second", bytes: 8, link: null }
    ]);
    await serving;
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it("keeps escaped continuations broker-owned and rejects endpoint reuse", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    const late = deferred<void>();
    const signal = new AbortController().signal;
    let escaped: Promise<unknown> | undefined;
    await withFleetReadBroker(client, signal, async () => {
      escaped = late.promise.then(() => {
        expect(hasFleetReadBroker()).toBe(true);
        return brokeredRepositoryRead(path, false, signal);
      });
    });
    await serving;
    late.resolve();
    await expect(escaped).rejects.toMatchObject({ code: "broker-unavailable" });
    await expect(withFleetReadBroker(client, signal, async () => {})).rejects.toMatchObject({ code: "broker-unavailable" });
    expect(handler.read).not.toHaveBeenCalled();
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it("forwards fixed provider codes and strips error messages", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    handler.read.mockRejectedValue(Object.assign(new Error("fabricated upstream detail"), { code: "rate-limit", httpStatus: 429 }));
    const serving = serveFleetReadBroker(broker, handler);
    const signal = new AbortController().signal;
    const operation = withFleetReadBroker(client, signal, async () => brokeredRepositoryRead(path, false, signal));
    await expect(operation).rejects.toMatchObject({
      code: "rate-limit", httpStatus: 429, message: "Public observation stopped: rate-limit."
    } satisfies Partial<ObservationFailure>);
    await serving;
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it("aborts in-flight work promptly and closes even if the provider is still settling", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const caller = new AbortController();
    const reading = deferred<AbortSignal>();
    const late = deferred<void>();
    handler.read.mockImplementation(async (_request, _paginated, signal) => {
      reading.resolve(signal);
      await late.promise;
      return { value: "late", bytes: 6, link: null };
    });
    const serving = serveFleetReadBroker(broker, handler);
    const output = withFleetReadBroker(client, caller.signal, async () => brokeredRepositoryRead(path, false, caller.signal));
    const rejected = expect(output).rejects.toMatchObject({ code: "aborted" });
    const serverSignal = await reading.promise;
    caller.abort();
    await rejected;
    await serving;
    expect(serverSignal.aborted).toBe(true);
    expect(handler.close).toHaveBeenCalledOnce();
    late.resolve();
  });

  it("withholds success when cleanup fails or the caller cancels during cleanup", async () => {
    for (const cause of ["cleanup error", "caller cancellation"] as const) {
      const { client, broker } = await pair();
      const handler = endpoint();
      const controller = new AbortController();
      const closing = deferred<void>();
      const afterClose = deferred<void>();
      handler.close.mockImplementation(async () => {
        closing.resolve();
        await afterClose.promise;
        if (cause === "cleanup error") throw new Error("fabricated upstream detail");
      });
      const serving = serveFleetReadBroker(broker, handler);
      const serverResult = serving.catch((error: unknown) => error);
      const output = withFleetReadBroker(client, controller.signal, async () => "withheld");
      const rejection = expect(output).rejects.toMatchObject({
        code: cause === "cleanup error" ? "broker-cleanup" : "aborted"
      });
      await closing.promise;
      if (cause === "caller cancellation") controller.abort();
      afterClose.resolve();
      await rejection;
      if (cause === "cleanup error") expect(await serverResult).toMatchObject({ code: "broker-cleanup" });
      else await serverResult;
      expect(handler.close).toHaveBeenCalledOnce();
    }
  });

  it("rejects an expired observation even before the timeout callback runs", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const now = performance.now.bind(performance);
    let offset = 0;
    const clock = vi.spyOn(performance, "now").mockImplementation(() => now() + offset);
    handler.close.mockImplementation(async () => { offset = 300_100; });
    try {
      const serving = serveFleetReadBroker(broker, handler);
      const rejected = expect(serving).rejects.toMatchObject({ code: "deadline" });
      await expect(withFleetReadBroker(client, new AbortController().signal, async () => "withheld"))
        .rejects.toMatchObject({ code: "deadline" });
      await rejected;
      expect(handler.close).toHaveBeenCalledOnce();
    } finally {
      clock.mockRestore();
    }
  });

  it("keeps concurrent invocation scopes attached to their own endpoints", async () => {
    const first = await pair();
    const second = await pair();
    const firstHandler = endpoint();
    const secondHandler = endpoint();
    firstHandler.read.mockResolvedValue({ value: "first", bytes: 7, link: null });
    secondHandler.read.mockResolvedValue({ value: "second", bytes: 8, link: null });
    const serving = Promise.all([
      serveFleetReadBroker(first.broker, firstHandler),
      serveFleetReadBroker(second.broker, secondHandler)
    ]);
    const signal = new AbortController().signal;
    const operation = async () => {
      await nextTurn();
      return brokeredRepositoryRead(path, false, signal);
    };
    const outputs = await Promise.all([
      withFleetReadBroker(first.client, signal, operation),
      withFleetReadBroker(second.client, signal, operation)
    ]);
    await serving;
    expect(outputs.map((output) => output?.value)).toEqual(["first", "second"]);
    expect(firstHandler.close).toHaveBeenCalledOnce();
    expect(secondHandler.close).toHaveBeenCalledOnce();
  });

  it("checks pre-aborted and unconnected invocations before invoking their operation", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    const canceled = new AbortController();
    canceled.abort();
    const operation = vi.fn(async () => "finished");
    await expect(withFleetReadBroker(client, canceled.signal, operation)).rejects.toMatchObject({ code: "aborted" });
    await expect(withFleetReadBroker(new Socket(), new AbortController().signal, operation))
      .rejects.toMatchObject({ code: "broker-unavailable" });
    await serving;
    expect(operation).not.toHaveBeenCalled();
    expect(handler.read).not.toHaveBeenCalled();
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it.each([
    ["nested repeated field", JSON.stringify(request).replace('"kind":"repository"', '"kind":"repository","kind":"repository"') + "\n"],
    ["unknown evidence field", JSON.stringify({
      v: 1, seq: 1, op: "authorize-evidence", locator: { ...pilot, url: "https://fixture.invalid" }
    }) + "\n"],
    ["unsafe evidence repository ID", JSON.stringify({
      v: 1, seq: 1, op: "authorize-evidence", locator: { ...adr, id: Number.MAX_SAFE_INTEGER + 1 }
    }) + "\n"],
    ["unsafe evidence repository", JSON.stringify({
      v: 1, seq: 1, op: "authorize-evidence", locator: { ...adr, repository: "OMT-Global/../bootstrap" }
    }) + "\n"],
    ["wrong version", JSON.stringify({ ...request, v: 2 }) + "\n"],
    ["wrong sequence", JSON.stringify({ ...request, seq: 2 }) + "\n"],
    ["extra field", JSON.stringify({ ...request, url: "https://fixture.invalid" }) + "\n"],
    ["pipelined frames", JSON.stringify(request) + "\n" + JSON.stringify({ v: 1, seq: 2, op: "close" }) + "\n"],
    ["oversized frame", "x".repeat(16 * 1024 + 1)],
    ["invalid UTF-8", Buffer.concat([Buffer.from('{"x":"'), Buffer.from([0xc0, 0xaf]), Buffer.from('"}\n')])]
  ] as const)("rejects %s before dispatch", async (_label, frame) => {
    const { client, broker } = await pair();
    client.on("error", () => {});
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    const rejected = expect(serving).rejects.toMatchObject({ code: "broker-protocol" });
    await send(client, frame);
    await rejected;
    expect(handler.read).not.toHaveBeenCalled();
    expect(handler.bindController).not.toHaveBeenCalled();
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it("fails a truncated request on EOF without dispatching it", async () => {
    const { client, broker } = await pair();
    const handler = endpoint();
    const serving = serveFleetReadBroker(broker, handler);
    client.end(JSON.stringify(request));
    await serving;
    expect(handler.read).not.toHaveBeenCalled();
    expect(handler.close).toHaveBeenCalledOnce();
  });

  it("assembles valid Unicode across socket chunks and requires the exact close acknowledgment", async () => {
    const { client, broker } = await pair();
    const signal = new AbortController().signal;
    const incoming = once(broker, "data");
    const output = withFleetReadBroker(client, signal, async () => brokeredRepositoryRead(path, false, signal));
    const [actual] = await incoming as [Buffer];
    expect(JSON.parse(actual.toString())).toEqual(request);
    const encoded = Buffer.from(JSON.stringify({ v: 1, seq: 1, op: "read", ok: true, value: "ação", bytes: 7, link: null }) + "\n");
    const split = encoded.indexOf(Buffer.from("ç")) + 1;
    await send(broker, encoded.subarray(0, split));
    await nextTurn();
    const closeFrame = once(broker, "data");
    await send(broker, encoded.subarray(split));
    const [actualClose] = await closeFrame as [Buffer];
    expect(JSON.parse(actualClose.toString())).toEqual({ v: 1, seq: 2, op: "close" });
    await send(broker, JSON.stringify({ v: 1, seq: 2, op: "close", ok: true }) + "\n");
    await expect(output).resolves.toEqual({ value: "ação", bytes: 7, link: null });
  });

  it("rejects stale or malformed responses and fails promptly on peer EOF", async () => {
    for (const cause of ["stale ack", "truncated reply", "duplicate reply field"] as const) {
      const { client, broker } = await pair();
      const signal = new AbortController().signal;
      const incoming = once(broker, "data");
      const output = withFleetReadBroker(client, signal, async () =>
        cause === "stale ack" ? "withheld" : brokeredRepositoryRead(path, false, signal));
      const error = { "stale ack": "broker-cleanup", "truncated reply": "transport", "duplicate reply field": "broker-protocol" };
      const rejected = expect(output).rejects.toMatchObject({ code: error[cause] });
      await incoming;
      if (cause === "stale ack") await send(broker, '{"v":1,"seq":0,"op":"close","ok":true}\n');
      else if (cause === "truncated reply") broker.end('{"v":1');
      else await send(broker, '{"v":1,"seq":1,"op":"read","ok":true,"value":{"x":1,"x":2},"bytes":13,"link":null}\n');
      await rejected;
    }
  });
});
