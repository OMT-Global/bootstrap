import { createHash, generateKeyPairSync, type KeyObject, type X509Certificate } from "node:crypto";
import { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controlHash, controlWire } from "../src/private-provenance-control.js";
import {
  consumePrivateRequesterReadAdmission, createPrivateRequesterReadIngress, disposePrivateRoleIdentity, PrivateIdentityError
} from "../src/private-provenance-identity.js";
import { now, payloadHarness } from "./helpers/private-provenance-aws-fixture.js";

const sockets: TLSSocket[] = [];
const fields = (domain: string) => ({ domain, canonicalization: "sorted-json-v1", version: 1 });
const requestId = "request-1";
const requesterId = "requester";

function fakeTls(publicKey: KeyObject) {
  const socket = new TLSSocket(new Socket(), { isServer: true });
  sockets.push(socket);
  vi.spyOn(socket, "getProtocol").mockReturnValue("TLSv1.3");
  vi.spyOn(socket, "getX509Certificate").mockReturnValue({ publicKey } as X509Certificate);
  return socket;
}

async function setup(signal?: AbortSignal, bootstrapRootExpiry?: string) {
  const endpointKey = generateKeyPairSync("ed25519").publicKey;
  const h = await payloadHarness("read-broker", undefined, ({ binding, rootKey }) => {
    const endpoint = binding.endpoints.find((item: { purpose: string }) => item.purpose === "read");
    endpoint.tlsSpkiSha256 = createHash("sha256").update(endpointKey.export({ type: "spki", format: "der" })).digest("hex");
    if (bootstrapRootExpiry) rootKey.notAfter = bootstrapRootExpiry;
  });
  const identity = await h.start();
  const ingress = createPrivateRequesterReadIngress(identity, signal);
  const socket = fakeTls(endpointKey);
  const requester = h.installed.binding.principals.find((item) => item.id === requesterId)!;
  const codex = h.installed.binding.workloads.find((item) => item.purpose === "codex-approver")!;
  const transportKeyFingerprint = requester.transportKeyFingerprint;
  if (!transportKeyFingerprint) throw new Error("Missing fabricated requester transport key.");
  const route = controlWire({ requesterId, requestId });
  const issue = () => ingress.challenge(socket, route);

  function documents(options: {
    requestId?: string; categoryId?: string; purposeId?: string; requestSigner?: string; approvalSigner?: string;
    approvalReceipt?: string; expiresOffsetMs?: number;
  } = {}) {
    const issuedAt = new Date(now.getTime() - 10_000).toISOString();
    const expiresAt = new Date(now.getTime() + (options.expiresOffsetMs ?? 240_000)).toISOString();
    const scope = { subject: { repository: "fixture/control", commitSha: "b".repeat(40) }, runId: "gh-100-2",
      storage: h.storage, receiptSha256: "c".repeat(64), purposeId: options.purposeId ?? "provenance-verification" };
    const categoryIds = [options.categoryId ?? "validation-summary"];
    const request = h.f.signed({ ...fields("bootstrap-private-read-request"), requestId: options.requestId ?? requestId,
      requesterId, configEpoch: 4, ...scope, requestedCategoryIds: categoryIds, issuedAt, expiresAt },
    options.requestSigner ?? requester.signingKeyFingerprint);
    const approval = h.f.signed({ ...fields("bootstrap-private-read-approval"), approvalId: "approval-1", delegationId: "delegation-1",
      configEpoch: 4, approverWorkloadId: codex.id, requesterId, requestSha256: controlHash(request), ...scope,
      receiptSha256: options.approvalReceipt ?? scope.receiptSha256, categoryIds, maxUses: 1, issuedAt, notBefore: issuedAt, expiresAt },
    options.approvalSigner ?? codex.signingKeyFingerprint!);
    const delegation = h.f.signed({ ...fields("bootstrap-codex-read-delegation"), delegationId: "delegation-1",
      configEpoch: 4, approverWorkloadId: codex.id, approverKeyFingerprint: codex.signingKeyFingerprint, repositoryIds: ["123"],
      requesterIds: [requesterId], categoryIds, purposeIds: [scope.purposeId], maxApprovalSeconds: 300, maxUses: 1,
      issuedAt, notBefore: issuedAt, expiresAt });
    return { request, approval, delegation };
  }

  const proof = (challenge: Awaited<ReturnType<typeof issue>>, request: Buffer, override: Record<string, unknown> = {},
    signer: string = transportKeyFingerprint) =>
    h.f.signed({ ...fields("bootstrap-request-proof"), ...challenge, requestSha256: controlHash(request), ...override }, signer);

  const body = (signed: ReturnType<typeof documents>, transportProof: Buffer) => controlWire({
    proof: transportProof.toString("base64"), request: signed.request.toString("base64"), approval: signed.approval.toString("base64"),
    delegation: signed.delegation.toString("base64")
  });
  const observations = () => ({ fetch: h.fetchCalls.length, sts: h.stsCalls.length, s3: h.s3Calls.length });
  const configOnly = () => expect(h.s3Calls.every((call) => call.input.Bucket === "fabricated-config"
    && call.kind === "GetObjectCommand")).toBe(true);
  return { h, identity, ingress, socket, endpointKey, requester, transportKeyFingerprint, issue, documents, proof, body, observations, configOnly };
}

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(now); });
afterEach(() => {
  for (const socket of sockets.splice(0)) socket.destroy();
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); vi.useRealTimers();
});

describe("private read requester admission", () => {
  it("uses the enrolled TLS route and hands off canonical copies exactly once", async () => {
    const s = await setup();
    const challenge = await s.issue();
    expect(challenge.origin).toBe("https://read.invalid");
    const documents = s.documents();
    const body = s.body(documents, s.proof(challenge, documents.request));
    const admitted = await s.ingress.admit(s.socket, body);
    expect(Object.isFrozen(admitted)).toBe(true);
    await expect(s.ingress.admit(s.socket, body)).rejects.toBeInstanceOf(PrivateIdentityError);
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, { ...admitted })).rejects.toBeInstanceOf(PrivateIdentityError);
    body.fill(0);
    const verified = await consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted);
    expect(Buffer.from(verified.documents.request)).toEqual(documents.request);
    expect(Buffer.from(verified.documents.approval)).toEqual(documents.approval);
    expect(Buffer.from(verified.documents.delegation)).toEqual(documents.delegation);
    expect(verified.observation).toMatchObject({ requesterId, configEpoch: 4, repositoryId: "123", auditBucket: "fabricated-audit" });
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.configOnly();
  });

  it("requires the original TLS socket to consume an admission", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const documents = s.documents();
    const admitted = await s.ingress.admit(s.socket, s.body(documents, s.proof(challenge, documents.request)));
    const second = fakeTls(s.endpointKey);
    const baseline = s.observations();
    expect(second.destroyed).toBe(false);
    await expect(consumePrivateRequesterReadAdmission(s.identity, second, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(baseline);
    const verified = await consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted);
    expect(Buffer.from(verified.documents.request)).toEqual(documents.request);
    s.configOnly();
  });

  it("rejects the wrong certificate, an unknown principal and a proof replayed on another socket", async () => {
    const s = await setup();
    await expect(Promise.resolve().then(() => s.ingress.challenge(fakeTls(generateKeyPairSync("ed25519").publicKey),
      controlWire({ requesterId, requestId })))).rejects.toBeInstanceOf(PrivateIdentityError);
    const unknown = fakeTls(s.endpointKey);
    const documents = s.documents();
    const beforeUnknown = s.observations();
    const unknownChallenge = await s.ingress.challenge(unknown, controlWire({ requesterId: "producer", requestId }));
    expect(unknownChallenge.origin).toBe("https://read.invalid");
    await expect(s.ingress.admit(unknown, s.body(documents, s.proof(unknownChallenge, documents.request))))
      .rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(beforeUnknown);
    const challenge = await s.issue();
    const body = s.body(documents, s.proof(challenge, documents.request));
    const afterChallenge = s.observations();
    await expect(s.ingress.admit(fakeTls(s.endpointKey), body)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(afterChallenge);
    await expect(s.ingress.admit(s.socket, body)).resolves.toBeDefined();
  });

  it.each(["origin", "nonce", "malformed nonce", "request hash", "semantic key", "noncanonical wire"] as const)(
    "burns a challenge on bad %s before any provider call", async (fault) => {
      const s = await setup();
      const challenge = await s.issue();
      const doc = s.documents();
      const valid = s.body(doc, s.proof(challenge, doc.request));
      const override = fault === "origin" ? { origin: "https://other.invalid" } : fault === "nonce" ?
        { nonce: Buffer.alloc(32).toString("base64") } : fault === "malformed nonce" ? { nonce: challenge.nonce.slice(0, -1) }
          : fault === "request hash" ? { requestSha256: "d".repeat(64) } : {};
      const invalid = fault === "noncanonical wire" ? Buffer.concat([Buffer.from(" "), valid]) :
        s.body(doc, s.proof(challenge, doc.request, override, fault === "semantic key" ? s.requester.signingKeyFingerprint : undefined));
      const baseline = s.observations();
      await expect(s.ingress.admit(s.socket, invalid)).rejects.toBeInstanceOf(PrivateIdentityError);
      await expect(s.ingress.admit(s.socket, valid)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(s.observations()).toEqual(baseline);
    }
  );

  it.each(["request ID", "category", "purpose", "request signer", "approval signer", "receipt binding"] as const)(
    "denies valid transport with disallowed %s", async (fault) => {
      const s = await setup();
      const doc = s.documents(fault === "request ID" ? { requestId: "request-2" }
        : fault === "category" ? { categoryId: "decision-summary" }
        : fault === "purpose" ? { purposeId: "incident-recovery" }
        : fault === "request signer" ? { requestSigner: s.transportKeyFingerprint }
        : fault === "approval signer" ? { approvalSigner: s.requester.signingKeyFingerprint }
        : { approvalReceipt: "e".repeat(64) });
      const challenge = await s.issue();
      await expect(s.ingress.admit(s.socket, s.body(doc, s.proof(challenge, doc.request)))).rejects.toBeInstanceOf(PrivateIdentityError);
      s.configOnly();
    }
  );

  it("rejects an expired challenge before any provider call", async () => {
    const s = await setup();
    const document = s.documents();
    const challenge = await s.issue();
    const baseline = s.observations();
    vi.setSystemTime(now.getTime() + 300_000);
    await expect(s.ingress.admit(s.socket, s.body(document, s.proof(challenge, document.request)))).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(baseline);
  });

  it("rejects an admission when its signed scope expires", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const short = s.documents({ expiresOffsetMs: 2_000 });
    const admitted = await s.ingress.admit(s.socket, s.body(short, s.proof(challenge, short.request)));
    vi.setSystemTime(now.getTime() + 2_000);
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.configOnly();
  });

  it("does not admit two submissions on the same challenge", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const documents = s.documents();
    const body = s.body(documents, s.proof(challenge, documents.request));
    const first = s.ingress.admit(s.socket, body);
    const second = s.ingress.admit(s.socket, body);
    const results = await Promise.allSettled([first, second]);
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    const denied = results.find((result) => result.status === "rejected");
    expect(denied?.reason).toBeInstanceOf(PrivateIdentityError);
    s.configOnly();
  });

  it("denies a valid admission after the requesting TLS socket closes", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const documents = s.documents();
    const admitted = await s.ingress.admit(s.socket, s.body(documents, s.proof(challenge, documents.request)));
    const baseline = s.observations();
    s.socket.destroy();
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(baseline);
  });

  it("denies consumption after the originating request is cancelled on a live TLS socket", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const documents = s.documents();
    const abort = new AbortController();
    const admitted = await s.ingress.admit(s.socket, s.body(documents, s.proof(challenge, documents.request)), abort.signal);
    const baseline = s.observations();
    abort.abort();
    expect(s.socket.destroyed).toBe(false);
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(baseline);
  });

  it("revalidates config before consuming an admission and spends stale attempts", async () => {
    const s = await setup();
    const challenge = await s.issue();
    const documents = s.documents();
    const admitted = await s.ingress.admit(s.socket, s.body(documents, s.proof(challenge, documents.request)));
    s.h.setPointer({ ...s.h.f.pointer(), bindingSha256: "e".repeat(64) });
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.h.setPointer(s.h.f.pointer());
    await expect(consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.configOnly();
  });

  it.each([
    ["admit", "request cancellation"], ["consume", "request cancellation"], ["consume", "caller cancellation"],
    ["admit", "ingress cancellation"], ["consume", "ingress cancellation"],
    ["admit", "socket closure"], ["consume", "socket closure"],
    ["admit", "session disposal"], ["consume", "session disposal"],
    ["admit", "pointer expiry"], ["consume", "pointer expiry"],
    ["admit", "signed expiry"], ["consume", "signed expiry"],
    ["admit", "monotonic signed expiry"], ["consume", "monotonic signed expiry"],
    ["admit", "bootstrap root expiry"], ["consume", "monotonic bootstrap root expiry"]
  ] as const)("withholds %s on %s as the provider checks settle", async (operation, fault) => {
    const request = new AbortController();
    const ingress = new AbortController();
    const caller = new AbortController();
    const expires = new Date(now.getTime() + 2_000);
    const rootExpiry = fault === "bootstrap root expiry" || fault === "monotonic bootstrap root expiry";
    const s = await setup(ingress.signal, rootExpiry ? expires.toISOString() : undefined);
    const challenge = await s.issue();
    if (rootExpiry) {
      const registryRoot = s.h.installed.keys.find((key) => key.purpose === "deployment-root");
      expect(Date.parse(registryRoot!.notAfter)).toBeGreaterThan(expires.getTime());
    }
    const short = fault === "signed expiry" || fault === "monotonic signed expiry";
    const docs = s.documents(short ? { expiresOffsetMs: 2_000 } : {});
    const body = s.body(docs, s.proof(challenge, docs.request));
    const admitted = operation === "consume" ? await s.ingress.admit(s.socket, body, request.signal) : undefined;
    if (fault === "pointer expiry") s.h.setPointer({ ...s.h.f.pointer(), validUntil: expires.toISOString() });
    const before = s.observations();
    const elapsed = performance.now.bind(performance);
    let monotonicOffset = 0;
    vi.spyOn(performance, "now").mockImplementation(() => elapsed() + monotonicOffset);
    const onSettlement = vi.fn(() => {
      if (fault === "request cancellation") request.abort();
      if (fault === "caller cancellation") caller.abort();
      if (fault === "ingress cancellation") ingress.abort();
      if (fault === "socket closure") s.socket.destroy();
      if (fault === "session disposal") disposePrivateRoleIdentity(s.identity);
      if (fault === "pointer expiry" || fault === "signed expiry" || fault === "bootstrap root expiry") vi.setSystemTime(expires);
      if (fault === "monotonic signed expiry" || fault === "monotonic bootstrap root expiry") monotonicOffset = 2_001;
      return s.observations();
    });
    let watched = false;
    s.h.setHook((phase) => {
      if (watched || phase !== "repository") return;
      const fetch = s.h.fetchCalls[before.fetch];
      expect(fetch.url).toBe("https://api.github.com/repos/fixture/control");
      fetch.init.signal.addEventListener("abort", onSettlement, { once: true });
      watched = true;
    });
    const use = () => admitted ? consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted, caller.signal)
      : s.ingress.admit(s.socket, body, request.signal);
    const result = await use().then(() => "returned authenticated requester evidence", (error: unknown) => error);
    expect(onSettlement).toHaveBeenCalledOnce();
    expect(onSettlement).toHaveReturnedWith({ fetch: before.fetch + 4, sts: before.sts, s3: before.s3 + 1 });
    expect(result).toBeInstanceOf(PrivateIdentityError);
    vi.setSystemTime(now);
    monotonicOffset = 0;
    s.h.setPointer(s.h.f.pointer());
    const after = s.observations();
    const retry = admitted ? consumePrivateRequesterReadAdmission(s.identity, s.socket, admitted)
      : s.ingress.admit(s.socket, body);
    await expect(retry).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.observations()).toEqual(after);
    s.configOnly();
  });
});
