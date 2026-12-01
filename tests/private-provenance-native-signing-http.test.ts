import { IncomingMessage, ServerResponse, type RequestListener } from "node:http";
import { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controlWire } from "../src/private-provenance-control.js";
import { MAX_NATIVE_CAPTURE_DELIVERY } from "../src/private-provenance-capture-ingress.js";
import type { PrivateNativeCaptureDelivery, PrivateRoleIdentity } from "../src/private-provenance-identity.js";
import {
  NATIVE_CAPTURE_ADMISSION_ROUTE
} from "../src/private-provenance-native-contract.js";
import {
  createPrivateNativeCaptureAdmissionRequestListener
} from "../src/private-provenance-native-signing-http.js";

const { captureFactory } = vi.hoisted(() => ({ captureFactory: vi.fn() }));
vi.mock("../src/private-provenance-identity.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/private-provenance-identity.js")>(),
  createPrivateNativeCaptureAdmissionIngress: captureFactory
}));

const NATIVE_CAPTURE_ADMISSION_CHALLENGE_ROUTE = "/native-admission/challenge";
const proof = controlWire({ scope: "fixture-proof" });
const token = "fixture.header.signature";
const grant = {
  "content-type": "application/json",
  authorization: `Bearer ${token}`,
  "x-bootstrap-workload-proof": proof.toString("base64")
};
const sockets: Socket[] = [];

function socket(tls = true) {
  const peer = tls ? new TLSSocket(new Socket(), { isServer: true }) : new Socket();
  sockets.push(peer);
  return peer;
}

type Headers = Record<string, string | string[] | undefined>;
interface Request {
  url?: string;
  method?: string;
  version?: string;
  body?: Buffer;
  headers?: Headers;
  trailers?: string[];
  beforeBody?: () => void;
  simulatedFinish?: "automatic" | "manual";
}

function dispatch(listener: RequestListener, peer: Socket, options: Request = {}) {
  const request = new IncomingMessage(peer);
  const response = new ServerResponse(request);
  const body = options.body ?? Buffer.alloc(0);
  const headers: Headers = { host: "capture.invalid", "content-length": String(body.length), ...options.headers };
  request.headersDistinct = Object.fromEntries(Object.entries(headers).flatMap(([name, value]) =>
    value === undefined ? [] : [[name, typeof value === "string" ? [value] : value]]));
  request.rawTrailers = options.trailers ?? [];
  request.url = options.url ?? "/challenge";
  request.method = options.method ?? "POST";
  request.httpVersion = options.version ?? "1.1";
  const write = vi.spyOn(response, "writeHead");
  const originalEnd = response.end.bind(response);
  let responseFinished = false;
  if (options.simulatedFinish) vi.spyOn(response, "writableFinished", "get").mockImplementation(() => responseFinished);
  const finishResponse = () => {
    responseFinished = true;
    response.emit("finish");
  };
  let finish!: (reply: { status: number; headers: object; body: Buffer }) => void;
  const reply = new Promise<Parameters<typeof finish>[0]>((resolve) => { finish = resolve; });
  const end = vi.spyOn(response, "end").mockImplementation(((chunk: Buffer) => {
    const value = originalEnd(chunk);
    if (options.simulatedFinish === "automatic") finishResponse();
    finish({ status: response.statusCode, headers: write.mock.calls[0]?.[1] as object, body: Buffer.from(chunk) });
    return value;
  }) as typeof response.end);
  listener(request, response);
  options.beforeBody?.();
  request.complete = true;
  if (body.length) request.push(body);
  request.push(null);
  return { response, end, reply, finishResponse };
}

describe("fixed native capture admission HTTPS requests", () => {
  const captureIdentity: PrivateRoleIdentity = {
    workloadId: "worker-capture", purpose: "capture", expiresAt: "2099-01-01T00:00:00Z"
  };
  const captureHost = "capture.invalid";
  const captureOrigin = "https://" + captureHost;
  const captureChallenge = { challengeId: "fixture-challenge", nonce: Buffer.alloc(32).toString("base64"), origin: captureOrigin, audience: captureOrigin + NATIVE_CAPTURE_ADMISSION_ROUTE };
  const body = controlWire({
    admission: Buffer.from("fabricated signed admission").toString("base64"),
    signedPublicEnvelope: Buffer.from("fabricated signed envelope").toString("base64")
  });
  const delivery = Object.freeze({}) as PrivateNativeCaptureDelivery;
  const acknowledgement = controlWire({
    admissionSha256: "1".repeat(64), publicEnvelopeSha256: "2".repeat(64), bodySha256: "3".repeat(64)
  });
  const issueChallenge = vi.fn();
  const receive = vi.fn();
  const acknowledge = vi.fn();
  const requireHandoff = vi.fn();
  const onDelivery = vi.fn((_verified: PrivateNativeCaptureDelivery) => undefined);
  let listener: RequestListener;

  function challengeCapture(peer: Socket, options: Request = {}) {
    return dispatch(listener, peer, { url: NATIVE_CAPTURE_ADMISSION_CHALLENGE_ROUTE, ...options,
      headers: { host: captureHost, ...options.headers } });
  }

  function deliver(peer: Socket, options: Request = {}) {
    return dispatch(listener, peer, { url: NATIVE_CAPTURE_ADMISSION_ROUTE, body, simulatedFinish: "automatic", ...options,
      headers: { ...grant, host: captureHost, ...options.headers } });
  }

  async function expectCaptureDenied(reply: ReturnType<typeof dispatch>["reply"]) {
    const denied = await reply;
    expect(denied).toMatchObject({ status: 400, headers: { connection: "close", "cache-control": "no-store" } });
    expect(denied.body).toEqual(controlWire({ error: "Native capture admission unavailable or invalid." }));
  }

  beforeEach(() => {
    issueChallenge.mockReset().mockReturnValue(captureChallenge);
    receive.mockReset().mockResolvedValue(delivery);
    acknowledge.mockReset().mockResolvedValue(acknowledgement);
    requireHandoff.mockReset();
    onDelivery.mockClear();
    captureFactory.mockReset().mockReturnValue({ origin: captureOrigin, challenge: issueChallenge, receive, acknowledge, requireHandoff });
    listener = createPrivateNativeCaptureAdmissionRequestListener(captureIdentity, onDelivery);
  });

  afterEach(() => {
    for (const peer of sockets.splice(0)) peer.destroy();
    vi.restoreAllMocks();
  });

  it("passes only the opaque delivery to the local owner after the original-socket ACK finishes", async () => {
    expect(captureFactory).toHaveBeenCalledExactlyOnceWith(captureIdentity, undefined);
    const peer = socket();
    const first = await challengeCapture(peer).reply;
    expect(first).toMatchObject({ status: 200, body: controlWire(captureChallenge) });
    expect(first.headers).not.toHaveProperty("connection");
    expect(issueChallenge).toHaveBeenCalledExactlyOnceWith(peer);
    const admitted = deliver(peer, { simulatedFinish: "manual" });
    expect(await admitted.reply).toMatchObject({ status: 200, body: acknowledgement, headers: { connection: "close" } });
    expect(receive).toHaveBeenCalledExactlyOnceWith(peer, token, proof, body, expect.any(AbortSignal));
    expect(acknowledge).toHaveBeenCalledExactlyOnceWith(peer, delivery);
    expect(onDelivery).not.toHaveBeenCalled();
    admitted.finishResponse();
    await vi.waitFor(() => expect(onDelivery).toHaveBeenCalledExactlyOnceWith(delivery));
    expect(requireHandoff).toHaveBeenCalledExactlyOnceWith(delivery);
    expect(onDelivery.mock.invocationCallOrder[0]).toBeGreaterThan(admitted.end.mock.invocationCallOrder[0]!);
    await expectCaptureDenied(deliver(peer).reply);
    expect(receive).toHaveBeenCalledTimes(1);
    expect(onDelivery).toHaveBeenCalledTimes(1);
  });

  it("refuses another socket and cannot rescue an admission after its challenge is retired", async () => {
    const peer = socket();
    await challengeCapture(peer).reply;
    await expectCaptureDenied(deliver(socket()).reply);
    await expectCaptureDenied(challengeCapture(peer).reply);
    await expectCaptureDenied(deliver(peer).reply);
    expect(receive).not.toHaveBeenCalled();
    expect(acknowledge).not.toHaveBeenCalled();
    expect(onDelivery).not.toHaveBeenCalled();
  });

  it.each(["/challenge", "/signing-intent", NATIVE_CAPTURE_ADMISSION_ROUTE + "?other", NATIVE_CAPTURE_ADMISSION_CHALLENGE_ROUTE + "?other"])(
    "denies alternate route %s before capture ingress", async (url) => {
      const peer = socket();
      await challengeCapture(peer).reply;
      await expectCaptureDenied(deliver(peer, { url }).reply);
      expect(receive).not.toHaveBeenCalled();
      expect(acknowledge).not.toHaveBeenCalled();
      expect(onDelivery).not.toHaveBeenCalled();
    }
  );

  it.each<Request>([
    { method: "GET" }, { version: "1.0" }, { url: "/challenge?extra" }, { body: Buffer.from("x") },
    { headers: { host: "capture.invalid@other.invalid" } }, { headers: { host: [captureHost, captureHost] } },
    { headers: { authorization: grant.authorization } }, { headers: { "x-bootstrap-workload-proof": grant["x-bootstrap-workload-proof"] } }
  ])("refuses malformed challenge framing %#", async (options) => {
    await expectCaptureDenied(challengeCapture(socket(), options).reply);
    expect(issueChallenge).not.toHaveBeenCalled();
  });

  it.each<Request>([
    { url: "/audit" }, { url: "/signing-intent?" }, { url: `${captureOrigin}/capture-admission` },
    { headers: { "content-length": ["1", "1"] } }, { headers: { "content-length": "001" } },
    { headers: { "content-length": undefined } }, { headers: { "content-length": String(MAX_NATIVE_CAPTURE_DELIVERY + 1) } },
    { headers: { "content-length": "1" } }, { headers: { "content-length": String(body.length + 1) } },
    { headers: { "transfer-encoding": "chunked" } }, { headers: { "content-encoding": "gzip" } },
    { headers: { trailer: "x-extra" } }, { headers: { expect: "100-continue" } },
    { headers: { upgrade: "websocket" } }, { headers: { "content-type": ["application/json", "application/json"] } },
    { headers: { "content-type": "application/json; charset=utf-8" } }, { trailers: ["x-extra", "value"] },
    { headers: { authorization: "Bearer not-a-jwt" } }, { headers: { authorization: [grant.authorization, grant.authorization] } },
    { headers: { "x-bootstrap-workload-proof": ["aA==", "aA=="] } },
    { headers: { "x-bootstrap-workload-proof": "eA" } }, { headers: { "x-bootstrap-workload-proof": "eB==" } },
    { headers: { "x-bootstrap-workload-proof": Buffer.alloc(16_385).toString("base64") } }
  ])("refuses malformed delivery framing %# before admitting a capture", async (options) => {
    const peer = socket();
    await challengeCapture(peer).reply;
    await expectCaptureDenied(deliver(peer, options).reply);
    expect(receive).not.toHaveBeenCalled();
  });

  it("rejects an unauthenticated transport before issuing a challenge", async () => {
    await expectCaptureDenied(challengeCapture(socket(false)).reply);
    expect(issueChallenge).not.toHaveBeenCalled();
    expect(onDelivery).not.toHaveBeenCalled();
  });

  it("withholds a late acknowledgement when the monotonic request deadline has elapsed", async () => {
    let now = performance.now();
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const peer = socket();
    await challengeCapture(peer).reply;
    acknowledge.mockImplementationOnce(async () => {
      now += 120_000;
      return acknowledgement;
    });
    const pending = deliver(peer);
    await vi.waitFor(() => expect(peer.destroyed).toBe(true));
    expect(pending.end).not.toHaveBeenCalled();
    expect(onDelivery).not.toHaveBeenCalled();
  });

  it("accepts the exact capture frame limit and rejects one extra byte before ingress", async () => {
    const allowed = socket();
    await challengeCapture(allowed).reply;
    const exact = Buffer.alloc(MAX_NATIVE_CAPTURE_DELIVERY, 1);
    expect((await deliver(allowed, { body: exact }).reply).status).toBe(200);
    expect(receive).toHaveBeenCalledExactlyOnceWith(allowed, token, proof, exact, expect.any(AbortSignal));
    const oversized = socket();
    await challengeCapture(oversized).reply;
    await expectCaptureDenied(deliver(oversized, { body: Buffer.alloc(MAX_NATIVE_CAPTURE_DELIVERY + 1, 1) }).reply);
    expect(receive).toHaveBeenCalledTimes(1);
    expect(onDelivery).toHaveBeenCalledTimes(1);
  });

  it.each(["receive", "acknowledge"] as const)("returns generic denial and never hands off on %s failure", async (phase) => {
    const peer = socket();
    await challengeCapture(peer).reply;
    (phase === "receive" ? receive : acknowledge).mockRejectedValueOnce(new Error("fabricated internal detail"));
    await expectCaptureDenied(deliver(peer).reply);
    await expectCaptureDenied(deliver(peer).reply);
    expect(receive).toHaveBeenCalledTimes(1);
    expect(acknowledge).toHaveBeenCalledTimes(phase === "receive" ? 0 : 1);
    expect(onDelivery).not.toHaveBeenCalled();
  });

  it.each(["response close", "response error", "socket close"] as const)(
    "withholds local delivery when %s occurs before acknowledgement finish", async (fault) => {
      const peer = socket();
      await challengeCapture(peer).reply;
      const attempted = deliver(peer, { simulatedFinish: "manual" });
      expect(await attempted.reply).toMatchObject({ status: 200, body: acknowledgement });
      expect(onDelivery).not.toHaveBeenCalled();
      if (fault === "socket close") {
        const closed = new Promise<void>((resolve) => peer.once("close", () => resolve()));
        peer.destroy();
        await closed;
      } else if (fault === "response close") attempted.response.emit("close");
      else attempted.response.emit("error", new Error("synthetic response failure"));
      attempted.finishResponse();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(onDelivery).not.toHaveBeenCalled();
    }
  );

  it.each(["authority expired", "caller aborted"] as const)(
    "withholds local handoff when %s after acknowledgement and before finish", async (failure) => {
      const owner = new AbortController();
      listener = createPrivateNativeCaptureAdmissionRequestListener(captureIdentity, onDelivery, owner.signal);
      let expired = false;
      requireHandoff.mockImplementation(() => {
        if (expired || owner.signal.aborted) throw new Error("fabricated delivery authority unavailable");
      });
      const peer = socket();
      await challengeCapture(peer).reply;
      const attempted = deliver(peer, { simulatedFinish: "manual" });
      expect(await attempted.reply).toMatchObject({ status: 200, body: acknowledgement });
      expect(onDelivery).not.toHaveBeenCalled();
      if (failure === "authority expired") expired = true;
      else owner.abort();
      attempted.finishResponse();
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(onDelivery).not.toHaveBeenCalled();
      if (failure === "authority expired") expect(requireHandoff).toHaveBeenCalledExactlyOnceWith(delivery);
    }
  );

  it("withholds a late acknowledgement and local handoff when the original socket closes", async () => {
    const peer = socket();
    await challengeCapture(peer).reply;
    let start!: () => void;
    const started = new Promise<void>((resolve) => { start = resolve; });
    let finish!: (bytes: Buffer) => void;
    acknowledge.mockImplementationOnce(() => new Promise<Buffer>((resolve) => {
      finish = resolve;
      start();
    }));
    const attempted = deliver(peer);
    await started;
    const closed = new Promise<void>((resolve) => peer.once("close", () => resolve()));
    peer.destroy();
    await closed;
    finish(acknowledgement);
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(attempted.end).not.toHaveBeenCalled();
    expect(onDelivery).not.toHaveBeenCalled();
  });
});
