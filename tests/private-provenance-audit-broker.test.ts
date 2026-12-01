import { NATIVE_REVIEW_MARKER } from "../src/private-provenance-native-contract.js";
import { createHash, createPrivateKey, generateKeyPairSync, type KeyObject, type X509Certificate } from "node:crypto";
import { EventEmitter } from "node:events";
import { IncomingMessage, ServerResponse, type RequestListener } from "node:http";
import { Socket } from "node:net";
import { Readable } from "node:stream";
import { TLSSocket } from "node:tls";
import { KMSClient } from "@aws-sdk/client-kms";
import { S3Client } from "@aws-sdk/client-s3";
import { decodeJwt } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as codec from "../src/private-provenance-codec.js";
import { controlHash, controlWire, verifyPrivateControl, type PrivateControlKey } from "../src/private-provenance-control.js";
import type { DeploymentBinding } from "../src/private-provenance-deployment.js";
import { createPrivateReadAuditRequestListener } from "../src/private-provenance-audit-http.js";
import * as readProtocol from "../src/private-provenance-read.js";
import { createPublicProvenance, signPublicProvenance } from "../src/provenance.js";
import * as identity from "../src/private-provenance-identity.js";
import { capturedAt, now, payloadHarness, retainUntil } from "./helpers/private-provenance-aws-fixture.js";

const https = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("node:https", async (original) => {
  const actual = await original<typeof import("node:https")>();
  return { ...actual, request: https.request };
});

const origin = "https://audit.invalid";
const audience = origin + "/audit";
const fields = (domain: string) => ({ domain, canonicalization: "sorted-json-v1", version: 1 });
const checksum = (value: Buffer) => createHash("sha256").update(value).digest("base64");
const sockets: TLSSocket[] = [];
const { privateApprovalStateKey, privateAuditAckSchema } = readProtocol;

function fakeTls(publicKey: KeyObject, server = false) {
  const socket = new TLSSocket(new Socket(), { isServer: server });
  sockets.push(socket);
  Object.defineProperty(socket, "authorized", { value: true });
  vi.spyOn(socket, "getProtocol").mockReturnValue("TLSv1.3");
  vi.spyOn(socket, "getX509Certificate").mockReturnValue({ publicKey } as X509Certificate);
  vi.spyOn(socket, "getPeerX509Certificate").mockReturnValue({ publicKey } as X509Certificate);
  return socket;
}

type Headers = Record<string, string>;
function attachHeaders(message: IncomingMessage, headers: Headers, duplicateType = false) {
  message.headersDistinct = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), [value]]));
  message.rawHeaders = Object.entries(headers).flat();
  if (duplicateType) {
    message.headersDistinct["content-type"]?.push("application/json");
    message.rawHeaders.push("Content-Type", "application/json");
  }
}

type Reply = { status: number; headers: Headers; body: Buffer };
function serve(listener: RequestListener, socket: TLSSocket, route: string, headers: Headers, body: Buffer): Promise<Reply> {
  return new Promise((resolve) => {
    const incoming = new IncomingMessage(socket);
    incoming.httpVersion = "1.1";
    incoming.method = "POST";
    incoming.url = route;
    attachHeaders(incoming, headers);
    const response = new ServerResponse(incoming);
    const write = vi.spyOn(response, "writeHead");
    const end = response.end.bind(response);
    vi.spyOn(response, "end").mockImplementation(((chunk: Buffer) => {
      const result = end(chunk);
      const outputHeaders = write.mock.calls[0]?.[1] as Record<string, string | number>;
      resolve({ status: response.statusCode, headers: Object.fromEntries(Object.entries(outputHeaders)
        .map(([name, value]) => [name, String(value)])), body: Buffer.from(chunk) });
      return result;
    }) as typeof response.end);
    listener(incoming, response);
    incoming.complete = true;
    if (body.length) incoming.push(body);
    incoming.push(null);
  });
}

type Fault = "replacement TLS" | "late audit socket" | "expired config on audit socket" | "wrong SPKI" | "wrong challenge origin" | "stale challenge" | "duplicate response type" |
  "wrong acknowledgment socket" | "short response" | "wrong signed acknowledgment" | "lost acknowledgment";
type ReadFault = "none" | "attempt ACK" | "completion ACK" | "payload version" | "payload checksum" | "payload hash" | "payload retention"
  | "receipt locator" | "wrong KMS key" | "changed reserved version" | "revoked during payload inspection"
  | "revoked during payload lease" | "late KMS response" | "maximum payload version";
type RequestOptions = { hostname?: string; protocol?: string; method?: string; path: string; headers?: Headers;
  rejectUnauthorized?: boolean; signal?: AbortSignal; agent?: object };
function wire(listener: RequestListener, publicKey: KeyObject, fault: Fault | undefined,
  signWrongAck: (bytes: Buffer) => Buffer, readFault?: ReadFault, trace: string[] = []) {
  const connections = new WeakMap<object, { client: TLSSocket; server: TLSSocket }>();
  const requests: RequestOptions[] = [];
  const sends: { path: string; headers: Headers; body: Buffer }[] = [];
  const setHeaders: { path: string; name: string }[] = [];
  https.request.mockImplementation((options: RequestOptions, onResponse: (response: IncomingMessage) => void) => {
    if (!options.agent) throw new Error("Expected a fabricated audit connection to have a dedicated agent");
    let connection = connections.get(options.agent);
    if (!connection) {
      connection = { client: fakeTls(fault === "wrong SPKI" ? generateKeyPairSync("ed25519").publicKey : publicKey),
        server: fakeTls(publicKey, true) };
      connections.set(options.agent, connection);
    }
    const { client, server } = connection;
    requests.push(options);
    const request = new EventEmitter();
    const headers = { ...options.headers };
    if (onResponse) request.once("response", onResponse);
    const socket = fault === "replacement TLS" && options.path === "/audit" ? fakeTls(publicKey) : client;
    let destroyed = false;
    const handle = Object.assign(request, {
      destroy(error?: Error) {
        destroyed = true;
        if (error) queueMicrotask(() => request.emit("error", error));
        return handle;
      },
      setHeader(name: string, value: string | number) {
        setHeaders.push({ path: options.path, name: name.toLowerCase() });
        headers[name.toLowerCase()] = String(value);
        return handle;
      },
      end(value?: Uint8Array) {
        const bytes = value ? Buffer.from(value) : Buffer.alloc(0);
        const normalized = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), String(value)]));
        normalized.host ??= options.hostname ?? "";
        sends.push({ path: options.path, headers: normalized, body: bytes });
        void serve(listener, server, options.path, normalized, bytes).then((reply) => {
          if (destroyed) return;
          const phase = options.path === "/audit"
            ? (JSON.parse(Buffer.from(JSON.parse(bytes.toString()).event, "base64").toString()) as { phase: string }).phase
            : undefined;
          if (phase && (fault === "lost acknowledgment" || readFault === "attempt ACK" && phase === "attempt"
            || readFault === "completion ACK" && phase === "complete")) {
            request.emit("error", new Error("fabricated lost audit response"));
            return;
          }
          if (fault === "wrong challenge origin" && options.path === "/challenge") {
            reply.body = controlWire({ ...JSON.parse(reply.body.toString()), origin: "https://unregistered.invalid" });
          }
          if (fault === "stale challenge" && options.path === "/challenge") vi.setSystemTime(now.getTime() + 3_000);
          if (fault === "wrong signed acknowledgment" && options.path === "/audit") reply.body = signWrongAck(reply.body);
          reply.headers["content-length"] = String(reply.body.length);
          const response = new IncomingMessage(fault === "wrong acknowledgment socket" && options.path === "/audit"
            ? fakeTls(publicKey) : socket);
          response.httpVersion = "1.1";
          response.statusCode = reply.status;
          attachHeaders(response, reply.headers, fault === "duplicate response type" && options.path === "/challenge");
          response.complete = fault !== "short response" || options.path !== "/audit";
          if (phase && reply.status === 200) trace.push(`ack:${phase}`);
          request.emit("response", response);
          response.push(response.complete ? reply.body : reply.body.subarray(0, reply.body.length - 1));
          response.push(null);
        }).catch((error: unknown) => request.emit("error", error));
        return handle;
      }
    });
    Object.defineProperty(handle, "destroyed", { get: () => destroyed });
    queueMicrotask(() => {
      if (destroyed) return;
      if ((fault === "late audit socket" || fault === "expired config on audit socket") && options.path === "/audit") {
        vi.setSystemTime(now.getTime() + 3_000);
      }
      request.emit("socket", socket);
    });
    return handle;
  });
  return { requests, sends, setHeaders };
}

type HistoricalStage = { signer: "native" | "github"; manifest: "native" | "github" };
async function fixture(fault?: Fault, readFault?: ReadFault, bootstrapRootExpiry?: string, stage?: HistoricalStage) {
  let historicalNativeKey: string | undefined;
  const { publicKey } = generateKeyPairSync("ed25519");
  const pin = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const wrapped = { transport: Buffer.alloc(48, 0x4a), ack: Buffer.alloc(48, 0x4b) };
  const versions = { transport: "fabricated-transport-version", ack: "fabricated-ack-version" };
  let storedEvent: Buffer | undefined;
  let metadata: object | undefined;
  let storedState: { bytes: Buffer; versionId: string; etag: string } | undefined;
  const trace: string[] = [];
  function revokeReservation() {
    const reserved = JSON.parse(storedState!.bytes.toString()) as { state: string; revision: number };
    if (reserved.state !== "reserved") throw new Error("Expected a reserved fabricated approval");
    const revision = reserved.revision + 1;
    storedState = stateVersion(controlWire({ ...reserved, state: "revoked", revision, revocationSha256: "f".repeat(64) }), revision);
    trace.push("state:revoked");
  }
  const h = await payloadHarness("audit", (phase, value, command) => {
    if (phase === "sts" && readFault === "revoked during payload lease" && command.input.Policy.includes("fabricated-payload")) {
      trace.push("payload:lease");
      revokeReservation();
    }
    if (command?.input.Bucket === "fabricated-custody") {
      const transport = command.input.Key.startsWith("keys/transport/");
      const object = transport ? wrapped.transport : wrapped.ack;
      return { ...value, VersionId: transport ? versions.transport : versions.ack,
        ContentLength: object.length, Body: Readable.from([object]), ChecksumSHA256: checksum(object) };
    }
    if (command?.input.Bucket === "fabricated-state" && readFault) {
      if (phase === "put") {
        if (command.input.IfNoneMatch === "*" ? storedState : command.input.IfMatch !== storedState?.etag) {
          throw Object.assign(new Error("Fabricated state precondition failed"), {
            name: "PreconditionFailed", $metadata: { httpStatusCode: 412 }
          });
        }
        const bytes = Buffer.from(command.input.Body);
        const record = JSON.parse(bytes.toString()) as { state: string; revision: number };
        storedState = stateVersion(bytes, record.revision);
        trace.push(`state:${record.state}`);
      }
      if (!storedState) {
        throw Object.assign(new Error("Fabricated state missing"), { name: "NoSuchKey", $metadata: { httpStatusCode: 404 } });
      }
      const { bytes, etag, versionId } = storedState;
      const returnedVersion = phase === "get" && readFault === "changed reserved version" && trace.includes("ack:attempt")
        ? "different-reserved-version" : versionId;
      return { ...value, VersionId: returnedVersion, ETag: etag, ChecksumSHA256: checksum(bytes),
        ContentLength: bytes.length, Body: Readable.from([bytes]) };
    }
    if (command?.input.Bucket === "fabricated-payload" && readFault) {
      trace.push(`payload:${phase}`);
      if (readFault === "payload version" && phase === "get") return { ...value, VersionId: "another-payload-version" };
      if (readFault === "payload checksum" && phase === "get") return { ...value, ChecksumSHA256: checksum(Buffer.from("wrong")) };
      if (readFault === "payload retention" && phase === "retention") {
        return { ...value, Retention: { Mode: "GOVERNANCE", RetainUntilDate: new Date(Date.parse(retainUntil) - 1_000) } };
      }
      if (readFault === "revoked during payload inspection" && phase === "retention") revokeReservation();
      return value;
    }
    if (command?.input.Bucket !== "fabricated-audit") return value;
    if (phase === "put") { storedEvent = Buffer.from(command.input.Body); metadata = structuredClone(command.input.Metadata); }
    if (phase === "put" || phase === "get") {
      return { ...value, VersionId: "audit-object-v1", ETag: '"fabricated-audit-etag"', ChecksumSHA256: checksum(storedEvent!),
        Metadata: metadata, ContentLength: storedEvent!.length, Body: Readable.from([storedEvent!]) };
    }
    return value;
  }, ({ binding, rootKey, key }: { binding: DeploymentBinding; rootKey: PrivateControlKey; key: (purpose: string) => string }) => {
    if (stage) {
      historicalNativeKey = key("public-manifest");
      binding.keys.find((item) => item.fingerprint === historicalNativeKey)!.nativeStage = true;
    }
    binding.endpoints.find((endpoint) => endpoint.purpose === "audit")!.tlsSpkiSha256 = pin;
    binding.endpoints.find((endpoint) => endpoint.purpose === "read")!.tlsSpkiSha256 = pin;
    if (bootstrapRootExpiry) rootKey.notAfter = bootstrapRootExpiry;
    if (fault === "stale challenge" || fault === "late audit socket") binding.policy.challengeMaxSeconds = 2;
    const broker = binding.workloads.find((item) => item.purpose === "read-broker")!;
    binding.keys.find((item) => item.fingerprint === broker.transportKeyFingerprint)!.custody = {
      versionId: versions.transport, ciphertextSha256: controlHash(wrapped.transport)
    };
    binding.keys.find((item) => item.purpose === "audit-ack")!.custody = {
      versionId: versions.ack, ciphertextSha256: controlHash(wrapped.ack)
    };
  });
  if (fault === "expired config on audit socket") {
    h.setPointer({ ...h.f.pointer(), validUntil: new Date(now.getTime() + 2_000).toISOString() });
  }
  if (readFault === "maximum payload version") h.storage.versionId = "v".repeat(1024);
  const auditor = await h.start();
  const brokerIdentity = await h.startBroker();
  const broker = h.installed.binding.workloads.find((item) => item.purpose === "read-broker")!;
  const auditKey = h.installed.keys.find((item) => item.purpose === "audit-ack")!;
  const kmsCalls: { key: string; owner: string; purpose: string; bytes: Buffer }[] = [];
  const clientKeyArn = h.installed.binding.aws.keys.clientArn;
  const dataKey = Buffer.alloc(32, 0x7a);
  const clientWrappedKey = Buffer.alloc(48, 0x5a);
  const approvalExpiresAt = new Date(now.getTime() + (readFault === "late KMS response" ? 2_000 : 240_000)).toISOString();
  type ClientDecryptInput = { KeyId: string; CiphertextBlob: Uint8Array; EncryptionContext: Record<string, string>; EncryptionAlgorithm?: string };
  const clientKmsCalls: { request: ClientDecryptInput; returnedKey: Buffer }[] = [];
  vi.spyOn(KMSClient.prototype, "send").mockImplementation((async (command: {
    input: ClientDecryptInput
  }) => {
    if (command.input.KeyId === clientKeyArn) {
      const returnedKey = Buffer.from(dataKey);
      clientKmsCalls.push({ request: structuredClone(command.input), returnedKey });
      trace.push("client:decrypt");
      if (readFault === "late KMS response") vi.setSystemTime(new Date(approvalExpiresAt));
      return { $metadata: { httpStatusCode: 200 }, KeyId: readFault === "wrong KMS key" ? h.installed.binding.aws.keys.serviceArn : clientKeyArn,
        EncryptionAlgorithm: "SYMMETRIC_DEFAULT", Plaintext: returnedKey };
    }
    const { fingerprint, purpose, ownerId } = command.input.EncryptionContext;
    const expectedFingerprint = purpose === "workload-transport" ? broker.transportKeyFingerprint : auditKey.fingerprint;
    const expectedBytes = purpose === "workload-transport" ? wrapped.transport : wrapped.ack;
    if (expectedFingerprint !== fingerprint || !Buffer.from(command.input.CiphertextBlob).equals(expectedBytes)
      || ownerId !== (purpose === "workload-transport" ? broker.id : auditKey.ownerId)) throw new Error("Unexpected fabricated custody scope");
    const pair = h.f.testKeyPair(fingerprint!);
    const bytes = createPrivateKey({ key: pair.privateKey, format: "jwk" }).export({ format: "der", type: "pkcs8" });
    kmsCalls.push({ key: command.input.KeyId, purpose: purpose!, owner: ownerId!, bytes });
    return { $metadata: { httpStatusCode: 200 }, KeyId: h.installed.binding.aws.keys.custodyArn,
      EncryptionAlgorithm: "SYMMETRIC_DEFAULT", Plaintext: bytes };
  }) as typeof KMSClient.prototype.send);
  const transport = wire(createPrivateReadAuditRequestListener(auditor), publicKey, fault, (reply) =>
    h.f.signed({ ...JSON.parse(reply.toString()).payload, operationId: "other-operation" }, auditKey.fingerprint), readFault, trace);
  const requester = h.installed.binding.principals.find((item) => item.kind === "requester")!;
  const codex = h.installed.binding.workloads.find((item) => item.purpose === "codex-approver")!;
  const issuedAt = new Date(now.getTime() - 10_000).toISOString();
  const expiresAt = new Date(now.getTime() + 240_000).toISOString();
  const subject = { repository: "fixture/control", commitSha: "b".repeat(40) };
  const runId = "gh-100-2";
  const publicSigner = stage?.signer === "native"
    ? h.installed.binding.keys.find((item) => item.fingerprint === historicalNativeKey)!
    : h.installed.keys.find((item) => item.purpose === "public-manifest")!;
  const manifest = createPublicProvenance({ runId, subject: { ...subject, ref: "refs/heads/main" },
    execution: { workflow: stage?.manifest === "native" ? NATIVE_REVIEW_MARKER : "Fabricated evidence", createdAt: capturedAt }, reviewers: [{ login: "fabricated-reviewer", state: "approved" }] });
  const signedPublicEnvelope = controlWire(signPublicProvenance(manifest,
    { privateKey: h.f.testKeyPair(publicSigner.fingerprint).privateKey, signedAt: capturedAt }));
  const base = codec.privateProvenanceBinding({ signedPublicEnvelope, expected: { ...subject, runId }, trustedPublicKeys: [publicSigner.publicJwk] });
  const summary = controlWire({ checkId: "fabricated-check", result: "pass", passed: 3, failed: 0, revision: subject.commitSha });
  const plaintext = controlWire({ schemaVersion: 1, evidence: [{ category: "validation-summary", text: summary.toString() }] });
  const ciphertext = codec.encryptPrivateEnvelope(base, clientKeyArn, dataKey, clientWrappedKey, plaintext);
  if (readFault === "payload hash") {
    h.setBytes(codec.encryptPrivateEnvelope(base, clientKeyArn, dataKey, clientWrappedKey, Buffer.from("different fabricated data")));
  } else if (readFault) h.setBytes(ciphertext);
  const receiptKey = h.installed.keys.find((item) => item.purpose === "capture-receipt")!;
  const receipt = codec.signPrivateReceipt({
    domain: "bootstrap-private-capture-receipt", receiptVersion: 1, canonicalization: "sorted-json-v1", algorithm: "ed25519",
    subject, runId, publicEnvelopeSha256: base.publicEnvelopeSha256, ciphertextEnvelopeSha256: controlHash(ciphertext),
    storage: readFault === "receipt locator" ? { ...h.storage, versionId: "another-payload-version" } : h.storage,
    capturedAt, signedAt: capturedAt, retention: { policyId: h.installed.binding.policy.retentionPolicyId, mode: "GOVERNANCE", retainUntil }
  }, createPrivateKey({ key: h.f.testKeyPair(receiptKey.fingerprint).privateKey, format: "jwk" }));
  const scope = { subject: { repository: "fixture/control", commitSha: "b".repeat(40) }, runId: "gh-100-2",
    storage: h.storage, receiptSha256: readFault ? controlHash(receipt) : "c".repeat(64), purposeId: "provenance-verification" };
  const categoryIds = ["validation-summary"];
  const request = h.f.signed({ ...fields("bootstrap-private-read-request"), requestId: "request-1",
    requesterId: requester.id, configEpoch: 4, ...scope, requestedCategoryIds: categoryIds, issuedAt, expiresAt }, requester.signingKeyFingerprint);
  const approval = h.f.signed({ ...fields("bootstrap-private-read-approval"), approvalId: "approval-1", delegationId: "delegation-1",
    configEpoch: 4, approverWorkloadId: codex.id, requesterId: requester.id, requestSha256: controlHash(request), ...scope, categoryIds,
    maxUses: 1, issuedAt, notBefore: issuedAt, expiresAt: approvalExpiresAt }, codex.signingKeyFingerprint!);
  const delegation = h.f.signed({ ...fields("bootstrap-codex-read-delegation"), delegationId: "delegation-1",
    configEpoch: 4, approverWorkloadId: codex.id, approverKeyFingerprint: codex.signingKeyFingerprint, repositoryIds: ["123"],
    requesterIds: [requester.id], categoryIds, purposeIds: [scope.purposeId], maxApprovalSeconds: 300, maxUses: 1,
    issuedAt, notBefore: issuedAt, expiresAt });
  const state = { key: privateApprovalStateKey("delegation-1", "approval-1"), versionId: "state-v3",
    bytes: controlWire({ approvalId: "approval-1", delegationId: "delegation-1", approvalSha256: controlHash(approval),
      configEpoch: 4, revision: 2, state: "spent", requestId: "request-1", operationId: "operation-1",
      revocationSha256: null, updatedAt: now.toISOString() }) };
  const event = controlWire({ ...fields("bootstrap-private-audit-event"), ...scope, eventId: "event-1", operationId: "operation-1",
    phase: "complete", at: now.toISOString(), configEpoch: 4, actorId: requester.id, workloadId: broker.id,
    requestSha256: controlHash(request), approvalSha256: controlHash(approval), delegationId: "delegation-1", stateRevision: 2,
    resultCode: "OK", previousEventSha256: "d".repeat(64) });
  async function prepareRead() {
    const requesterSocket = fakeTls(publicKey, true);
    const ingress = identity.createPrivateRequesterReadIngress(brokerIdentity);
    const challenge = ingress.challenge(requesterSocket, controlWire({ requesterId: requester.id, requestId: "request-1" }));
    const proof = h.f.signed({ ...fields("bootstrap-request-proof"), ...challenge, requestSha256: controlHash(request) },
      requester.transportKeyFingerprint!);
    const admission = await ingress.admit(requesterSocket, controlWire(Object.fromEntries(
      Object.entries({ proof, request, approval, delegation }).map(([name, value]) => [name, value.toString("base64")]))));
    return { requesterSocket, admission, record: { signedPublicEnvelope, receipt } };
  }
  return { h, auditor, brokerIdentity, broker, auditKey, event, evidence: { approval, delegation, request, state },
    prepareRead, trace, clientKmsCalls, clientKeyArn, clientWrappedKey, base, plaintext,
    kmsCalls, transport, writes: () => h.s3Calls.filter((call) => call.kind === "PutObjectCommand" && call.input.Bucket === "fabricated-audit") };
}

function stateVersion(bytes: Buffer, revision: number) {
  return { bytes, versionId: `state-v${revision}`, etag: `"state-etag-${revision}"` };
}

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(now); https.request.mockReset(); });
afterEach(() => {
  for (const socket of sockets.splice(0)) socket.destroy();
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); vi.useRealTimers();
});

describe("broker audit delivery using the actual protected listener", () => {
  it.each([
    ["native", "github"], ["github", "native"]
  ] as const)("rejects a %s public key on a %s record before fetching its payload", async (signer, manifest) => {
    const f = await fixture(undefined, "none", undefined, { signer, manifest });
    const { requesterSocket, admission, record } = await f.prepareRead();
    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);
    expect(f.h.payloadCalls()).toHaveLength(0);
    expect(f.clientKmsCalls).toHaveLength(0);
  });

  it("reads retained native evidence with its enrolled historical native key", async () => {
    const f = await fixture(undefined, "none", undefined, { signer: "native", manifest: "native" });
    const { requesterSocket, admission, record } = await f.prepareRead();
    expect(await identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record)).toEqual(f.plaintext);
  });

  it("sends one authenticated audit body on the challenged TLS socket, then verifies its exact acknowledgment", async () => {
    const f = await fixture();
    const send = identity.createPrivateRoleReadBrokerAudit(f.brokerIdentity);
    const bytes = await send(f.event, f.evidence);
    expect(f.transport.requests.map(({ path }) => path)).toEqual(["/challenge", "/audit"]);
    expect(f.transport.requests.every(({ hostname, protocol, method, rejectUnauthorized }) =>
      hostname === "audit.invalid" && protocol === "https:" && method === "POST" && rejectUnauthorized === true)).toBe(true);
    expect(f.transport.requests[1]!.agent).toBe(f.transport.requests[0]!.agent);
    expect(f.transport.sends[0]!.headers.authorization).toBeUndefined();
    expect(f.transport.sends[0]!.body).toHaveLength(0);
    const sent = f.transport.sends[1]!;
    const token = sent.headers.authorization?.slice("Bearer ".length);
    expect(token ? decodeJwt(token).aud : undefined).toBe(audience);
    expect(f.h.fetchCalls.some((call) => new URL(call.url).searchParams.get("audience") === audience)).toBe(true);
    const { ownerId, publicJwk, notBefore, notAfter, revoked } = f.auditKey;
    const verified = verifyPrivateControl(bytes, privateAuditAckSchema, "audit-ack",
      [{ ownerId, publicKey: publicJwk, purpose: "audit-ack", notBefore, notAfter, revoked }], now);
    expect(verified.payload).toMatchObject({ eventId: "event-1", operationId: "operation-1", phase: "complete",
      eventSha256: controlHash(f.event), retainUntil, storage: { bucket: "fabricated-audit", key: "events/event-1.json",
        versionId: "audit-object-v1" } });
    expect(f.writes()).toHaveLength(1);
    expect(f.writes()[0].input.Body).toEqual(f.event);
    expect(f.kmsCalls.map(({ owner, purpose }) => [owner, purpose])).toEqual([
      [f.broker.id, "workload-transport"], [ownerId, "audit-ack"]
    ]);
    const brokerCustody = f.h.stsCalls.filter((call) => call.input.RoleArn.endsWith("/read-broker")).at(-1)!;
    expect(brokerCustody.input.Policy).toContain(`keys/transport/v1/4/${f.broker.transportKeyFingerprint}.pkcs8.kms`);
    expect(brokerCustody.input.Policy).not.toMatch(/fabricated-(?:audit|payload|state)|keys\/semantic\/|ListBucket|kms:Sign/);
    expect(f.kmsCalls.every(({ bytes }) => bytes.every((byte) => byte === 0))).toBe(true);
  });

  it.each(["replacement TLS", "late audit socket", "expired config on audit socket", "wrong SPKI", "wrong challenge origin", "stale challenge", "duplicate response type"] as const)(
    "blocks %s before audit token, proof or body delivery", async (fault) => {
      const f = await fixture(fault);
      await expect(identity.createPrivateRoleReadBrokerAudit(f.brokerIdentity)(f.event, f.evidence)).rejects.toBeInstanceOf(identity.PrivateIdentityError);
      expect(f.transport.sends.every(({ path, headers }) => path === "/challenge" && !headers.authorization
        && !headers["x-bootstrap-workload-proof"])).toBe(true);
      expect(f.transport.setHeaders.some(({ name }) => name === "authorization" || name === "x-bootstrap-workload-proof")).toBe(false);
      expect(f.transport.requests.every(({ headers }) => !Object.keys(headers ?? {})
        .some((name) => ["authorization", "x-bootstrap-workload-proof"].includes(name.toLowerCase())))).toBe(true);
      const submitted = fault === "replacement TLS" || fault === "late audit socket" || fault === "expired config on audit socket";
      expect(f.transport.requests.map(({ path }) => path)).toEqual(submitted ? ["/challenge", "/audit"] : ["/challenge"]);
      if (!submitted) {
        expect(f.h.fetchCalls.some((call) => new URL(call.url).searchParams.get("audience") === audience)).toBe(false);
        expect(f.kmsCalls).toHaveLength(0);
      }
      expect(f.writes()).toHaveLength(0);
    });

  it.each(["wrong signed acknowledgment", "wrong acknowledgment socket", "short response", "lost acknowledgment"] as const)(
    "rejects %s after one write and never retries delivery", async (fault) => {
      const f = await fixture(fault);
      await expect(identity.createPrivateRoleReadBrokerAudit(f.brokerIdentity)(f.event, f.evidence)).rejects.toBeInstanceOf(identity.PrivateIdentityError);
      expect(f.transport.requests.map(({ path }) => path)).toEqual(["/challenge", "/audit"]);
      expect(f.writes()).toHaveLength(1);
    });
});

describe("broker exact private read through the protected state and audit composition", () => {
  it.each([
    "none", "maximum payload version"
  ] as const)("releases once after exact reads, scoped client decrypt and durable acknowledgments (%s)", async (fault) => {
    const f = await fixture(undefined, fault);
    const { requesterSocket, admission, record } = await f.prepareRead();
    const decrypt = vi.spyOn(codec, "decryptPrivateEnvelope");

    const released = await identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record);

    expect(f.trace).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:get", "payload:retention",
      "client:decrypt", "state:spent", "ack:complete"]);
    expect(released).toEqual(f.plaintext);
    expect(decrypt).toHaveBeenCalledTimes(1);
    expect(f.h.payloadCalls().map((call) => ({ kind: call.kind, input: call.input }))).toEqual([
      { kind: "GetObjectCommand", input: { Bucket: f.h.storage.bucket, Key: f.h.storage.key, VersionId: f.h.storage.versionId,
        ExpectedBucketOwner: f.h.installed.binding.aws.accountId, ChecksumMode: "ENABLED" } },
      { kind: "GetObjectRetentionCommand", input: { Bucket: f.h.storage.bucket, Key: f.h.storage.key, VersionId: f.h.storage.versionId,
        ExpectedBucketOwner: f.h.installed.binding.aws.accountId } }
    ]);
    expect(f.clientKmsCalls).toHaveLength(1);
    const { request: { CiphertextBlob, ...unwrap }, returnedKey } = f.clientKmsCalls[0]!;
    const context = codec.privateProvenanceKeyContext(f.base);
    expect(Buffer.from(CiphertextBlob)).toEqual(f.clientWrappedKey);
    expect(unwrap).toEqual({ KeyId: f.clientKeyArn, EncryptionAlgorithm: "SYMMETRIC_DEFAULT", EncryptionContext: context });
    expect(returnedKey).toEqual(Buffer.alloc(32));
    const payloadLeases = f.h.stsCalls.filter((call) => call.input.Policy.includes(f.h.storage.key));
    expect(payloadLeases.length).toBeGreaterThan(0);
    expect(payloadLeases.every((call) => call.input.RoleArn.endsWith("/read-broker")
      && !/ListBucket|PutObject|DeleteObject|fabricated-(?:audit|state|custody|config)/.test(call.input.Policy)
      && !call.input.Policy.includes(f.clientKeyArn))).toBe(true);
    for (const { input } of payloadLeases) {
      expect(Buffer.byteLength(input.Policy)).toBeLessThanOrEqual(2048);
      expect(JSON.parse(input.Policy).Statement).toContainEqual({
        Effect: "Allow", Action: "s3:GetObjectVersion", Resource: `arn:aws:s3:::${f.h.storage.bucket}/${f.h.storage.key}`,
        Condition: { StringEquals: { "s3:VersionId": f.h.storage.versionId } }
      });
    }
    const clientLeases = f.h.stsCalls.filter((call) => call.input.Policy.includes(f.clientKeyArn));
    expect(clientLeases).toHaveLength(1);
    expect(clientLeases[0]!.input.RoleArn).toMatch(/\/read-broker$/);
    expect(JSON.parse(clientLeases[0]!.input.Policy).Statement).toEqual([
      { Effect: "Allow", Action: "kms:Decrypt", Resource: f.clientKeyArn, Condition: {
        StringEquals: { "kms:EncryptionAlgorithm": "SYMMETRIC_DEFAULT", ...Object.fromEntries(
          Object.entries(context).map(([name, value]) => [`kms:EncryptionContext:${name}`, value])) },
        "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": Object.keys(context) }
      } }
    ]);

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);
    expect(f.clientKmsCalls).toHaveLength(1);
    expect(f.writes()).toHaveLength(2);
  });

  it.each(["attempt ACK", "changed reserved version"] as const)("denies %s before the first payload read or unwrap", async (fault) => {
    const f = await fixture(undefined, fault);
    const { requesterSocket, admission, record } = await f.prepareRead();

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace).toContain("state:reserved");
    expect(f.h.payloadCalls()).toHaveLength(0);
    expect(f.clientKmsCalls).toHaveLength(0);
    expect(f.trace).not.toContain("ack:complete");
  });

  it.each(["caller cancellation", "session disposal", "socket closure", "activation expiry", "monotonic timeout",
    "cancellation during stalled refresh", "bootstrap root expiry", "monotonic bootstrap root expiry"] as const)(
    "clears plaintext on late %s after verified spend and completion", async (fault) => {
      const settlementExpiry = new Date(now.getTime() + 1_000);
      const rootExpiry = fault === "bootstrap root expiry" || fault === "monotonic bootstrap root expiry";
      const f = await fixture(undefined, "none", rootExpiry ? settlementExpiry.toISOString() : undefined);
      if (rootExpiry) {
        const registryRoot = f.h.installed.keys.find((key) => key.purpose === "deployment-root");
        expect(Date.parse(registryRoot!.notAfter)).toBeGreaterThan(settlementExpiry.getTime());
      }
      const { requesterSocket, admission, record } = await f.prepareRead();
      const caller = new AbortController();
      const elapsed = performance.now.bind(performance);
      let monotonicOffset = 0;
      vi.spyOn(performance, "now").mockImplementation(() => elapsed() + monotonicOffset);

      let ownedPlaintext: Buffer | undefined;
      const createCoordinator = readProtocol.createPrivateReadCoordinator;
      const coordinatorSpy = vi.spyOn(readProtocol, "createPrivateReadCoordinator").mockImplementation((ports) => {
        const coordinator = createCoordinator(ports);
        return { ...coordinator, async read(documents) {
          ownedPlaintext = await coordinator.read(documents);
          return ownedPlaintext;
        } };
      });

      const onSettlement = vi.fn(() => {
        if (fault === "caller cancellation") caller.abort();
        if (fault === "session disposal") identity.disposePrivateRoleIdentity(f.brokerIdentity);
        if (fault === "socket closure") requesterSocket.destroy();
        if (fault === "activation expiry" || fault === "bootstrap root expiry") vi.setSystemTime(settlementExpiry);
        if (fault === "monotonic timeout") monotonicOffset = 121_000;
        if (fault === "monotonic bootstrap root expiry") monotonicOffset = 1_001;
        return ownedPlaintext?.equals(f.plaintext);
      });
      const fetch = vi.mocked(globalThis.fetch);
      const mockFetch = fetch.getMockImplementation()!;
      let refreshStarted: () => void;
      const refreshObserved = new Promise<void>((resolve) => { refreshStarted = resolve; });
      let closeRefresh: (() => void) | undefined;
      let stalledRefresh: Promise<Response> | undefined;
      let refreshClosed = false;
      let watched = false;
      fetch.mockImplementation((input, init) => {
        if (ownedPlaintext && !watched) {
          expect(String(input)).toBe("https://api.github.com/repos/fixture/control");
          expect(init?.signal?.aborted).toBe(false);
          init?.signal?.addEventListener("abort", onSettlement, { once: true });
          if (fault === "activation expiry") {
            f.h.setPointer({ ...f.h.f.pointer(), validUntil: settlementExpiry.toISOString() });
          }
          watched = true;
          if (fault === "cancellation during stalled refresh") {
            stalledRefresh = new Promise((_resolve, reject) => {
              closeRefresh = () => { refreshClosed = true; reject(new Error("Fabricated refresh closed")); };
            });
            refreshStarted();
            return stalledRefresh;
          }
        }
        return mockFetch(input, init);
      });

      const reading = identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record, caller.signal)
        .then(() => "returned plaintext", (error: unknown) => error);
      try {
        if (fault === "cancellation during stalled refresh") {
          await Promise.race([refreshObserved, reading]);
          expect(stalledRefresh).toBeDefined();
          caller.abort();
        }
        const result = await reading;
        expect(f.trace).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:get", "payload:retention",
          "client:decrypt", "state:spent", "ack:complete"]);
        expect(coordinatorSpy).toHaveBeenCalledOnce();
        expect(watched).toBe(true);
        expect(onSettlement).toHaveBeenCalledOnce();
        expect(onSettlement).toHaveReturnedWith(true);
        expect(f.clientKmsCalls).toHaveLength(1);
        expect(f.writes()).toHaveLength(2);
        expect(result).toBeInstanceOf(identity.PrivateIdentityError);
        expect(refreshClosed).toBe(false);
        expect(ownedPlaintext).toEqual(Buffer.alloc(f.plaintext.byteLength));
      } finally {
        closeRefresh?.();
        await stalledRefresh?.catch(() => undefined);
      }
    });

  it("requires the signed receipt locator to match the read before reserving or accessing payload", async () => {
    const f = await fixture(undefined, "receipt locator");
    const { requesterSocket, admission, record } = await f.prepareRead();

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace).toEqual([]);
    expect(f.h.payloadCalls()).toHaveLength(0);
    expect(f.clientKmsCalls).toHaveLength(0);
  });

  it.each(["payload version", "payload checksum", "payload hash", "payload retention"] as const)(
    "rejects wrong %s before asking KMS to decrypt", async (fault) => {
      const f = await fixture(undefined, fault);
      const { requesterSocket, admission, record } = await f.prepareRead();

      await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
        .rejects.toBeInstanceOf(identity.PrivateIdentityError);

      expect(f.trace.slice(0, 4)).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:get"]);
      expect(f.clientKmsCalls).toHaveLength(0);
      expect(f.trace).not.toContain("state:spent");
    });

  it("rechecks the reservation after payload inspection and denies a concurrent revocation before KMS", async () => {
    const f = await fixture(undefined, "revoked during payload inspection");
    const { requesterSocket, admission, record } = await f.prepareRead();

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace.slice(0, 6)).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:get",
      "payload:retention", "state:revoked"]);
    expect(f.clientKmsCalls).toHaveLength(0);
    expect(f.trace).not.toContain("state:spent");
  });

  it("denies the first payload Get when the reservation is revoked during payload lease setup", async () => {
    const f = await fixture(undefined, "revoked during payload lease");
    const { requesterSocket, admission, record } = await f.prepareRead();

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace.slice(0, 5)).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:lease", "state:revoked"]);
    expect(f.h.payloadCalls()).toHaveLength(0);
    expect(f.clientKmsCalls).toHaveLength(0);
    expect(f.trace).not.toContain("state:spent");
  });

  it("clears the KMS response at approval expiry before any plaintext authentication", async () => {
    const f = await fixture(undefined, "late KMS response");
    const { requesterSocket, admission, record } = await f.prepareRead();
    const decrypt = vi.spyOn(codec, "decryptPrivateEnvelope");

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace).toContain("client:decrypt");
    expect(f.clientKmsCalls).toHaveLength(1);
    expect(f.clientKmsCalls[0]!.returnedKey).toEqual(Buffer.alloc(32));
    expect(decrypt).not.toHaveBeenCalled();
    expect(f.trace).not.toContain("state:spent");
    expect(f.trace).not.toContain("ack:complete");
  });

  it("clears decrypted plaintext when closing the exact decrypt lease fails", async () => {
    const f = await fixture(undefined, "none");
    const { requesterSocket, admission, record } = await f.prepareRead();
    let scopedKms: KMSClient | undefined;
    let plaintext: Buffer | undefined;
    let createdPristinePlaintext = false;
    const decrypt = codec.decryptPrivateEnvelope;
    vi.spyOn(codec, "decryptPrivateEnvelope").mockImplementation((...args) => {
      const client = vi.mocked(KMSClient.prototype.send).mock.contexts.at(-1);
      if (client instanceof KMSClient) scopedKms = client;
      plaintext = decrypt(...args);
      createdPristinePlaintext = plaintext.equals(f.plaintext);
      return plaintext;
    });
    const destroyKms = KMSClient.prototype.destroy;
    const kmsClosed = vi.spyOn(KMSClient.prototype, "destroy").mockImplementation(function (this: KMSClient) {
      destroyKms.call(this);
      if (this === scopedKms) throw new Error("Fabricated decrypt lease cleanup failure");
    });
    const s3Closed = vi.spyOn(S3Client.prototype, "destroy");

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);
    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.trace).toEqual(["state:available", "state:reserved", "ack:attempt", "payload:get", "payload:retention",
      "client:decrypt", "state:failed", "ack:failed"]);
    expect(f.writes()).toHaveLength(2);
    expect(f.clientKmsCalls).toHaveLength(1);
    expect(f.clientKmsCalls[0]!.request).toMatchObject({ KeyId: f.clientKeyArn,
      EncryptionAlgorithm: "SYMMETRIC_DEFAULT", EncryptionContext: codec.privateProvenanceKeyContext(f.base) });
    expect(f.clientKmsCalls[0]!.returnedKey).toEqual(Buffer.alloc(32));
    expect(createdPristinePlaintext).toBe(true);
    expect(scopedKms).toBeInstanceOf(KMSClient);
    const { accessKeyId } = await scopedKms!.config.credentials();
    // The fabricated STS session has a unique access ID shared by the two scoped clients.
    const sameLease = await Promise.all(s3Closed.mock.contexts.map(async (client) =>
      client instanceof S3Client && (await client.config.credentials()).accessKeyId === accessKeyId));
    expect({
      plaintextCleared: plaintext?.equals(Buffer.alloc(f.plaintext.byteLength)),
      kmsCloses: kmsClosed.mock.contexts.filter((client) => client === scopedKms).length,
      s3Closes: sameLease.filter(Boolean).length
    }).toEqual({ plaintextCleared: true, kmsCloses: 1, s3Closes: 1 });
  });

  it.each(["wrong KMS key", "completion ACK"] as const)("discards protected data after %s", async (fault) => {
    const f = await fixture(undefined, fault);
    const { requesterSocket, admission, record } = await f.prepareRead();

    await expect(identity.readPrivateRoleBundle(f.brokerIdentity, requesterSocket, admission, record))
      .rejects.toBeInstanceOf(identity.PrivateIdentityError);

    expect(f.clientKmsCalls).toHaveLength(1);
    expect(f.clientKmsCalls[0]!.returnedKey).toEqual(Buffer.alloc(32));
    expect(f.trace).not.toContain("ack:complete");
    expect(f.trace.includes("state:spent")).toBe(fault === "completion ACK");
  });
});
