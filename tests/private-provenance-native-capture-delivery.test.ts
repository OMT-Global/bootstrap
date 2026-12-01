import { generateKeyPairSync, type KeyObject, type X509Certificate } from "node:crypto";
import { Socket } from "node:net";
import { Readable } from "node:stream";
import { TLSSocket } from "node:tls";
import { KMSClient } from "@aws-sdk/client-kms";
import { S3Client } from "@aws-sdk/client-s3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controlHash, controlWire } from "../src/private-provenance-control.js";
import {
  createPrivateNativeCaptureAdmissionIngress, createPrivateNativeCaptureIngress, createPrivateNativeCaptureIngressFromDelivery,
  disposePrivateRoleIdentity, PrivateIdentityError
} from "../src/private-provenance-identity.js";
import {
  NATIVE_ADMISSION, NATIVE_CAPTURE_ADMISSION_ROUTE, NATIVE_REVIEW_MARKER, NATIVE_SIGNING_ROUTE, NATIVE_STAGE,
  nativeCaptureAdmissionSchema, nativeDomains
} from "../src/private-provenance-native-contract.js";
import { createPublicProvenance, signPublicProvenance } from "../src/provenance.js";
import { now, payloadHarness, type Hook } from "./helpers/private-provenance-aws-fixture.js";

const replayClient = vi.hoisted(() => ({ initialize: undefined as ((client: S3Client) => void) | undefined }));
vi.mock("@aws-sdk/client-s3", async (importOriginal) => {
  const sdk = await importOriginal<typeof import("@aws-sdk/client-s3")>();
  return { ...sdk, S3Client: class extends sdk.S3Client {
    constructor(...args: ConstructorParameters<typeof sdk.S3Client>) {
      super(...args);
      replayClient.initialize?.(this);
    }
  } };
});

const origin = "https://capture.invalid";
const audience = origin + NATIVE_CAPTURE_ADMISSION_ROUTE;
const fields = (domain: string) => ({ domain, version: 1, canonicalization: "sorted-json-v1" });
const at = (seconds: number) => new Date(now.getTime() + seconds * 1_000).toISOString();
const cleanups: (() => void)[] = [];

function fakeSocket(key: KeyObject, protocol: ReturnType<TLSSocket["getProtocol"]> = "TLSv1.3") {
  const socket = new TLSSocket(new Socket(), { isServer: true });
  cleanups.push(() => socket.destroy());
  vi.spyOn(socket, "getProtocol").mockReturnValue(protocol);
  vi.spyOn(socket, "getX509Certificate").mockReturnValue({ publicKey: key } as X509Certificate);
  return socket;
}

async function setup(options?: { fault?: Hook; role?: "capture" | "read-broker"; signal?: AbortSignal; rootExpiry?: string }) {
  const endpointKey = generateKeyPairSync("ed25519").publicKey;
  const targetPolicy = {
    ref: "refs/tags/v1.0.0", commit: "2".repeat(40), sha256: "3".repeat(64), canonicalization: "legacy" as const
  };
  const reviewer = { principal: "native-reviewer", login: "fixture-review" };
  let controllerWorkflow = "";
  let fault = options?.fault;
  const kms = vi.spyOn(KMSClient.prototype, "send").mockImplementation(() => {
    throw new Error("Unexpected fabricated KMS operation during admission delivery");
  });
  const h = await payloadHarness(options?.role ?? "capture", async (phase, value, command) => {
    // This capture receiver must observe the enrolled controller and its exact check-run.
    if (phase === "peer-attempt" || phase === "peer-current") {
      value.referenced_workflows = [{ path: controllerWorkflow, sha: "a".repeat(40) }];
    }
    value = await fault?.(phase, value, command) ?? value;
    if (phase === "repository" || /^(?:peer-)?(?:attempt|current|jobs)$/.test(phase)) {
      return value instanceof Response ? value : new Response(JSON.stringify(value), { headers: { date: now.toUTCString() } });
    }
    return value;
  }, (f) => {
    if (options?.rootExpiry) f.bootstrap.rootKeys = f.bootstrap.rootKeys.map((root) => ({ ...root, notAfter: options.rootExpiry! }));
    const controller = f.binding.workloads.find((worker: { purpose: string }) => worker.purpose === "controller");
    controller.runnerClass = "self-hosted";
    controllerWorkflow = controller.workflowRef;
    const signer = { ...controller, id: "worker-native-public-signer", purpose: "native-public-signer",
      workflowRef: controller.workflowRef.replace("controller.yml", "native-signing.yml"),
      signingKeyFingerprint: f.key("public-manifest"), transportKeyFingerprint: f.key("workload-transport") };
    f.binding.keys.find((entry: { fingerprint: string }) => entry.fingerprint === signer.signingKeyFingerprint).nativeStage = true;
    f.binding.workloads.push(signer);
    f.binding.aws.roles.push({ purpose: signer.purpose, arn: "arn:aws:iam::123456789012:role/provenance/native-public-signer",
      sessionSeconds: 900, oidcSubject: "repo:fixture/control:environment:production:job_workflow_ref:" + signer.workflowRef });
    f.binding.endpoints.push({ purpose: "native-public-signing", origin: "https://native-signing.invalid",
      tlsSpkiSha256: "e".repeat(64), route: NATIVE_SIGNING_ROUTE });
    f.binding.endpoints.find((endpoint: { purpose: string }) => endpoint.purpose === "capture").tlsSpkiSha256 =
      controlHash(endpointKey.export({ type: "spki", format: "der" }));
    f.binding.nativeStage = { contract: NATIVE_STAGE, capture: "required", controllerId: controller.id,
      signerId: signer.id, controllerDomains: [...nativeDomains], reviewer, targets: [{ repositoryId: "123", targetPolicy,
        captureProducerId: "producer", publisher: { workloadId: "worker-check-publisher", appId: "11", installationId: "22",
          actorId: "44", workflowId: "55", workflowSha: "a".repeat(40) } }] };
  });
  const identity = await h.start();
  cleanups.push(() => disposePrivateRoleIdentity(identity));
  const factory = () => createPrivateNativeCaptureAdmissionIngress(identity, options?.signal);
  const socket = () => fakeSocket(endpointKey);
  const binding = h.installed.binding;
  const controller = binding.workloads.find((worker) => worker.purpose === "controller")!;
  const producer = binding.principals.find((principal) => principal.id === "producer")!;
  const capture = binding.workloads.find((worker) => worker.purpose === "capture")!;
  const nativeSigner = binding.workloads.find((worker) => worker.purpose === "native-public-signer")!;
  const prSigner = binding.workloads.find((worker) => worker.purpose === "public-signer")!;
  const branch = "refs/heads/codex/native-capture";
  const subject = { repository: "fixture/control", commitSha: "8".repeat(40) };
  const runId = "gh-101-2";
  const manifest = createPublicProvenance({ runId, subject: { ...subject, ref: branch },
    execution: { workflow: NATIVE_REVIEW_MARKER, createdAt: at(-10) },
    reviewers: [{ login: reviewer.login, state: "approved" }], metadata: { policy: targetPolicy.sha256 } });
  const envelopeFor = (signer = nativeSigner.signingKeyFingerprint!) => controlWire(signPublicProvenance(manifest, {
    signedAt: at(-5), privateKey: h.f.testKeyPair(signer).privateKey
  }));
  const envelope = envelopeFor();
  const admission = nativeCaptureAdmissionSchema.parse({ ...fields(NATIVE_ADMISSION), configEpoch: 4,
    nativeStageContractId: NATIVE_STAGE, controllerId: controller.id, operationId: "6".repeat(64), operationContextSha256: "7".repeat(64),
    repositoryId: "123", subject, baseSha: "9".repeat(40), branch, controllerCommit: "1".repeat(40),
    controllerProjectionDigest: "1".repeat(64), targetPolicy, nativeCompletionSha256: "2".repeat(64),
    controllerRun: { id: "101", attempt: 2, workflowSha: controller.workflowSha }, runId, issuedAt: at(0), expiresAt: at(120),
    admissionId: "admission-1", recipientCaptureId: capture.id, producerId: "producer", categoryPolicyId: "summary-v1",
    generator: { commit: "1".repeat(40), sourceSha256: "1".repeat(64) }, governingIssue: { repositoryId: "123", number: 161 },
    nativeReview: { ...reviewer, helperSha256: "c".repeat(64), model: "gpt-6.1-sol", profile: "fleet-native-sol-high-v1",
      reportSha256: "d".repeat(64), statusSha256: "e".repeat(64), execution: "distinct", githubApproval: "not-issued" },
    publicEnvelopeSha256: controlHash(envelope) });
  const signAdmission = (payload = admission, key = controller.signingKeyFingerprint!) => h.f.signed(payload, key);
  const admissionBytes = signAdmission();
  const frame = (source = admissionBytes, publicEnvelope = envelope) => controlWire({
    admission: source.toString("base64"), signedPublicEnvelope: publicEnvelope.toString("base64")
  });
  const body = frame();
  type Challenge = ReturnType<ReturnType<typeof factory>["challenge"]>;
  const proof = (challenge: Challenge, bytes = body, edits: Partial<Challenge> = {}, key = controller.transportKeyFingerprint!) =>
    h.f.signed({ ...fields("bootstrap-workload-proof"), ...challenge, ...edits, workloadId: controller.id,
      bodySha256: controlHash(bytes) }, key);
  const token = (...[requested, role, claims]: Parameters<typeof h.peerToken>) =>
    h.peerToken(requested, role ?? "controller", claims);
  type ProducerChallenge = ReturnType<ReturnType<typeof createPrivateNativeCaptureIngressFromDelivery>["challenge"]>;
  const producerRequest = (challenge: ProducerChallenge, key = producer.transportKeyFingerprint!,
    { admissionId = admission.admissionId, requestId = "submission-1", passed = 1, revisions = [subject.commitSha] } = {}) => {
    const evidence = controlWire({ schemaVersion: 1, evidence: revisions.map((revision) => ({
      category: "validation-summary", text: controlWire({ checkId: "fixture-check", result: "pass", passed, failed: 0, revision }).toString("utf8")
    })) });
    const submission = h.f.signed({ ...fields("bootstrap-private-submission"), admissionId, configEpoch: 4,
      subject, runId, evidenceSha256: controlHash(evidence), requestId, issuedAt: at(0), expiresAt: at(45) },
      producer.signingKeyFingerprint);
    const proof = h.f.signed({ domain: "bootstrap-request-proof", version: 1, ...challenge, requestSha256: controlHash(submission) }, key);
    return { proof, submission, evidence };
  };
  const assertConfigOnly = () => {
    expect(kms).not.toHaveBeenCalled();
    expect(h.stsCalls).toHaveLength(1);
    expect(h.s3Calls.every(({ kind, input }) => kind === "GetObjectCommand" && input.Bucket === "fabricated-config")).toBe(true);
  };
  const setFault = (next: Hook) => { fault = next; };
  return { h, identity, factory, socket, endpointKey, token, proof, frame, admission, signAdmission, admissionBytes, envelopeFor, envelope,
    controller, prSigner, body, producerRequest, assertConfigOnly, setFault };
}

async function hostedProducerIntake() {
  const s = await setup();
  const receiver = s.factory();
  const controller = s.socket();
  const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
  await receiver.acknowledge(controller, delivery);
  controller.destroy();
  const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
  const producer = s.socket();
  const request = new AbortController();
  const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
  const intake = await ingress.admit(producer, s.producerRequest(challenge), request.signal);
  s.assertConfigOnly();
  return { s, ingress, producer, intake, request };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(now);
});

afterEach(() => {
  replayClient.initialize = undefined;
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("fixed native capture admission delivery", () => {
  it("returns only an opaque delivery and acknowledges only its exact signed bytes", async () => {
    const s = await setup();
    const ingress = s.factory();
    const socket = s.socket();
    const challenge = ingress.challenge(socket);
    expect(ingress.origin).toBe(origin);
    expect(challenge).toMatchObject({ origin, audience });
    const proof = s.proof(challenge);
    const token = await s.token(audience);
    const delivery = await ingress.receive(socket, token, proof, s.body);
    expect(Object.isFrozen(delivery)).toBe(true);
    expect(Reflect.ownKeys(delivery)).toEqual([]);
    await expect(ingress.acknowledge(socket, delivery)).resolves.toEqual(controlWire({
      admissionSha256: controlHash(s.admissionBytes), publicEnvelopeSha256: controlHash(s.envelope),
      bodySha256: controlHash(s.body)
    }));
    await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
    await expect(ingress.receive(socket, token, proof, s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    const peerChecks = s.h.fetchCalls.filter(({ url }) => url.includes("/actions/runs/101"));
    expect(peerChecks.map(({ url }) => new URL(url).pathname)).toEqual(expect.arrayContaining([
      "/repos/fixture/control/actions/runs/101",
      "/repos/fixture/control/actions/runs/101/attempts/2",
      "/repos/fixture/control/actions/runs/101/attempts/2/jobs"
    ]));
    expect(peerChecks.every(({ init }) => init.headers.authorization === "Bearer fabricated-github-token")).toBe(true);
    s.assertConfigOnly();
  });

  it("rejects a copied delivery or a different TLS socket", async () => {
    const s = await setup();
    const ingress = s.factory();
    const socket = s.socket();
    const delivery = await ingress.receive(socket, await s.token(audience), s.proof(ingress.challenge(socket)), s.body);
    await expect(ingress.acknowledge(socket, { ...delivery })).rejects.toBeInstanceOf(PrivateIdentityError);
    await expect(ingress.acknowledge(s.socket(), delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it.each(["endpoint cancellation", "protected root expiry"] as const)(
    "withholds delivery on %s during receive cleanup", async (failure) => {
      const endpoint = new AbortController();
      const s = await setup({ signal: endpoint.signal, ...(failure === "protected root expiry" ? { rootExpiry: at(4) } : {}) });
      const ingress = s.factory();
      const socket = s.socket();
      const proof = s.proof(ingress.challenge(socket));
      const token = await s.token(audience);
      const remove = endpoint.signal.removeEventListener.bind(endpoint.signal);
      let pointerReads = 0;
      let triggered = false;
      s.setFault((phase) => {
        if (phase === "config" && ++pointerReads === 2) {
          vi.spyOn(endpoint.signal, "removeEventListener").mockImplementation((...args) => {
            remove(...args);
            if (args[0] === "abort" && !triggered) {
              triggered = true;
              if (failure === "endpoint cancellation") endpoint.abort();
              else vi.setSystemTime(at(4));
            }
          });
        }
      });
      await expect(ingress.receive(socket, token, proof, s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(triggered).toBe(true);
      await expect(ingress.receive(socket, token, proof, s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it.each(["endpoint cancellation", "protected root expiry"] as const)(
    "withholds acknowledgement on %s during acknowledgement cleanup", async (failure) => {
      const endpoint = new AbortController();
      const s = await setup({ signal: endpoint.signal, ...(failure === "protected root expiry" ? { rootExpiry: at(4) } : {}) });
      const ingress = s.factory();
      const socket = s.socket();
      const delivery = await ingress.receive(socket, await s.token(audience), s.proof(ingress.challenge(socket)), s.body);
      const remove = endpoint.signal.removeEventListener.bind(endpoint.signal);
      let triggered = false;
      s.setFault((phase) => {
        if (phase === "config") {
          vi.spyOn(endpoint.signal, "removeEventListener").mockImplementation((...args) => {
            remove(...args);
            if (args[0] === "abort" && !triggered) {
              triggered = true;
              if (failure === "endpoint cancellation") endpoint.abort();
              else vi.setSystemTime(at(4));
            }
          });
        }
      });
      await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(triggered).toBe(true);
      await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(() => createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery)).toThrow(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it("rejects a substituted challenge connection before provider reads", async () => {
    const s = await setup();
    const ingress = s.factory();
    const original = s.socket();
    const different = s.socket();
    const proof = s.proof(ingress.challenge(original));
    ingress.challenge(different);
    const baseline = s.h.fetchCalls.length;
    await expect(ingress.receive(different, await s.token(audience), proof, s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.h.fetchCalls).toHaveLength(baseline);
    s.assertConfigOnly();
  });

  it("requires the enrolled SPKI and an allowed TLS protocol for either route", async () => {
    const s = await setup();
    const ingress = s.factory();
    const baseline = s.h.fetchCalls.length;
    expect(() => ingress.challenge(fakeSocket(generateKeyPairSync("ed25519").publicKey))).toThrow(PrivateIdentityError);
    expect(() => ingress.challenge(fakeSocket(s.endpointKey, "TLSv1.1"))).toThrow(PrivateIdentityError);
    const socket = fakeSocket(s.endpointKey, "TLSv1.2");
    const proof = s.proof(ingress.challenge(socket));
    vi.spyOn(socket, "getProtocol").mockReturnValue("TLSv1.1");
    await expect(ingress.receive(socket, await s.token(audience), proof, s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.h.fetchCalls).toHaveLength(baseline);
    s.assertConfigOnly();
  });

  it.each(["wrong proof audience", "wrong proof origin", "proof for other bytes", "wrong proof purpose"] as const)(
    "denies %s before provider inspection", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const socket = s.socket();
      const challenge = ingress.challenge(socket);
      const edits = fault === "wrong proof audience" ? { audience: origin + NATIVE_SIGNING_ROUTE }
        : fault === "wrong proof origin" ? { origin: "https://other.invalid" } : {};
      const proofKey = fault === "wrong proof purpose" ? s.prSigner.signingKeyFingerprint! : undefined;
      const proofBytes = fault === "proof for other bytes" ? Buffer.from("different fabricated bytes") : s.body;
      const baseline = s.h.fetchCalls.length;
      await expect(ingress.receive(socket, await s.token(audience), s.proof(challenge, proofBytes, edits, proofKey), s.body))
        .rejects.toBeInstanceOf(PrivateIdentityError);
      expect(s.h.fetchCalls).toHaveLength(baseline);
      s.assertConfigOnly();
    }
  );

  it.each(["audience", "workload", "run", "attempt", "check-run"] as const)("denies mismatched controller JWT %s", async (field) => {
    const s = await setup();
    const ingress = s.factory();
    const socket = s.socket();
    const challenge = ingress.challenge(socket);
    const edits = field === "run" ? { run_id: "100" } : field === "attempt" ? { run_attempt: "1" }
      : field === "check-run" ? { check_run_id: "300" } : undefined;
    const token = await s.token(field === "audience" ? origin + NATIVE_SIGNING_ROUTE : audience,
      field === "workload" ? "read-broker" : "controller", edits);
    await expect(ingress.receive(socket, token, s.proof(challenge), s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it.each(["producer evidence", "noncanonical component", "wrong semantic signer", "different public envelope", "PR signer"] as const)(
    "denies %s even with an exact controller transport proof", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const socket = s.socket();
      const challenge = ingress.challenge(socket);
      const otherEnvelope = s.envelopeFor(s.prSigner.signingKeyFingerprint!);
      let body: Buffer;
      switch (fault) {
        case "producer evidence":
          body = controlWire({ admission: s.admissionBytes.toString("base64"),
            signedPublicEnvelope: s.envelope.toString("base64"), evidence: "fabricated summary" });
          break;
        case "noncanonical component":
          body = controlWire({ admission: s.admissionBytes.toString("base64") + "\n",
            signedPublicEnvelope: s.envelope.toString("base64") });
          break;
        case "wrong semantic signer":
          body = s.frame(s.signAdmission(s.admission, s.prSigner.signingKeyFingerprint!));
          break;
        case "different public envelope":
          body = s.frame(s.admissionBytes, otherEnvelope);
          break;
        case "PR signer":
          body = s.frame(s.signAdmission({ ...s.admission, publicEnvelopeSha256: controlHash(otherEnvelope) }), otherEnvelope);
          break;
      }
      await expect(ingress.receive(socket, await s.token(audience), s.proof(challenge, body), body))
        .rejects.toBeInstanceOf(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it("consumes an authenticated challenge before awaiting provider verification", async () => {
    const s = await setup();
    const ingress = s.factory();
    const socket = s.socket();
    const proof = s.proof(ingress.challenge(socket));
    const token = await s.token(audience);
    const results = await Promise.allSettled([
      ingress.receive(socket, token, proof, s.body), ingress.receive(socket, token, proof, s.body)
    ]);
    expect(results.map(({ status }) => status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(results.find((result) => result.status === "rejected")?.reason).toBeInstanceOf(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it("denies already delivered admission IDs on independently challenged sockets", async () => {
    const s = await setup();
    const ingress = s.factory();
    const first = s.socket();
    const token = await s.token(audience);
    const accepted = await ingress.receive(first, token, s.proof(ingress.challenge(first)), s.body);
    await ingress.acknowledge(first, accepted);
    const second = s.socket();
    const separate = s.factory();
    await expect(separate.receive(second, token, s.proof(separate.challenge(second)), s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it.each(["stale configuration", "controller completion"] as const)("fails closed on %s during verification", async (fault) => {
    const s = await setup({ fault(phase, value) {
      if (fault === "controller completion" && phase === "peer-current") return { ...value, status: "completed", conclusion: "success" };
      return undefined;
    } });
    const ingress = s.factory();
    const socket = s.socket();
    const challenge = ingress.challenge(socket);
    if (fault === "stale configuration") s.h.setPointer({ ...s.h.f.pointer(), epoch: 5 });
    await expect(ingress.receive(socket, await s.token(audience), s.proof(challenge), s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it.each(["request cancellation", "endpoint cancellation", "admission expiry"] as const)(
    "withholds the acknowledgement after %s", async (fault) => {
      const endpoint = new AbortController();
      const request = new AbortController();
      const s = await setup({ signal: endpoint.signal });
      const ingress = s.factory();
      const socket = s.socket();
      const delivery = await ingress.receive(socket, await s.token(audience), s.proof(ingress.challenge(socket)), s.body, request.signal);
      if (fault === "request cancellation") request.abort();
      if (fault === "endpoint cancellation") endpoint.abort();
      if (fault === "admission expiry") vi.setSystemTime(at(120));
      await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it.each(["controller completion", "capture completion", "changed pointer"] as const)(
    "rechecks %s before the one-use acknowledgement", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const socket = s.socket();
      const delivery = await ingress.receive(socket, await s.token(audience), s.proof(ingress.challenge(socket)), s.body);
      const changedPhase = fault === "changed pointer" ? "config" : fault === "controller completion" ? "peer-current" : "current";
      let observedChange = false;
      if (fault === "changed pointer") s.h.setPointer({ ...s.h.f.pointer(), validUntil: at(180) });
      s.setFault((phase, value) => {
        if (phase !== changedPhase) return;
        observedChange = true;
        if (fault !== "changed pointer") return { ...value, status: "completed", conclusion: "success" };
      });
      await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(observedChange).toBe(true);
      const fetchCount = s.h.fetchCalls.length;
      await expect(ingress.acknowledge(socket, delivery)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(s.h.fetchCalls).toHaveLength(fetchCount);
      expect(() => createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery)).toThrow(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it("requires every signed validation summary to name the commit admitted by the controller", async () => {
    const s = await setup();
    const receiver = s.factory();
    const controller = s.socket();
    const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivery);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
    const challengeBody = controlWire({ producerId: "producer", requestId: "submission-1" });
    const revision = s.admission.subject.commitSha;
    const producer = s.socket();
    const mismatched = s.producerRequest(ingress.challenge(producer, challengeBody), undefined, { revisions: [revision, s.admission.baseSha] });
    await expect(ingress.admit(producer, mismatched)).rejects.toBeInstanceOf(PrivateIdentityError);
    const retry = s.socket();
    const matching = s.producerRequest(ingress.challenge(retry, challengeBody), undefined, { revisions: [revision, revision] });
    const intake = await ingress.admit(retry, matching);
    expect(ingress.readReplayIntent(retry, intake).submission.digest).toBe(controlHash(matching.submission));
    ingress.discard(retry, intake);
    s.assertConfigOnly();
  });

  it("hands a verified delivery to a separate, still independently authenticated producer", async () => {
    const s = await setup();
    const receiver = s.factory();
    const controllerSocket = s.socket();
    const delivery = await receiver.receive(controllerSocket, await s.token(audience), s.proof(receiver.challenge(controllerSocket)), s.body);
    expect(() => createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery)).toThrow(PrivateIdentityError);
    await receiver.acknowledge(controllerSocket, delivery);
    controllerSocket.destroy();
    expect(() => createPrivateNativeCaptureIngressFromDelivery(s.identity, { ...delivery })).toThrow(PrivateIdentityError);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
    expect(() => createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery)).toThrow(PrivateIdentityError);
    const challengeBody = controlWire({ producerId: "producer", requestId: "submission-1" });
    const unauthorized = s.socket();
    const wrongProof = s.producerRequest(ingress.challenge(unauthorized, challengeBody), s.controller.transportKeyFingerprint!);
    await expect(ingress.admit(unauthorized, wrongProof)).rejects.toBeInstanceOf(PrivateIdentityError);
    const producer = s.socket();
    const request = s.producerRequest(ingress.challenge(producer, challengeBody));
    const handle = await ingress.admit(producer, request);
    expect(Reflect.ownKeys(handle)).toEqual([]);
    const replay = ingress.readReplayIntent(producer, handle);
    expect(replay).toEqual({ domain: NATIVE_ADMISSION, operationId: s.admission.operationId,
      operationContextSha256: s.admission.operationContextSha256, configEpoch: s.admission.configEpoch,
      categoryPolicyId: s.admission.categoryPolicyId, publicEnvelopeSha256: controlHash(s.envelope),
      admission: { id: s.admission.admissionId, digest: controlHash(s.admissionBytes), expiresAt: s.admission.expiresAt,
        replaySha256: controlHash(controlWire({ domain: NATIVE_ADMISSION, admissionId: s.admission.admissionId })) },
      submission: { producerId: "producer", requestId: "submission-1", digest: controlHash(request.submission), expiresAt: at(45),
        replaySha256: controlHash(controlWire({ domain: NATIVE_ADMISSION, producerId: "producer", requestId: "submission-1" })) } });
    expect([replay, replay.admission, replay.submission].every(Object.isFrozen)).toBe(true);
    request.submission.fill(0);
    expect(ingress.readReplayIntent(producer, handle)).toBe(replay);
    expect(() => ingress.readReplayIntent(producer, { ...handle })).toThrow(PrivateIdentityError);
    expect(() => ingress.readReplayIntent(s.socket(), handle)).toThrow(PrivateIdentityError);
    ingress.discard(producer, handle);
    expect(() => ingress.readReplayIntent(producer, handle)).toThrow(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it.each(["live", "request cancelled", "reservation cancelled", "producer socket closed", "changed pointer",
    "controller completed", "capture completed", "uncertain first write", "aborted first write"] as const)(
    "keeps the original hosted reservation one use when %s", async (outcome) => {
      const { s, ingress, producer, intake, request } = await hostedProducerIntake();
      const reservation = new AbortController();
      const replay = ingress.readReplayIntent(producer, intake);
      const { accountId, region, buckets, keys, roles } = s.h.installed.binding.aws;
      const admissionKey = `capture-replay/v1/native/admission/${replay.admission.replaySha256}.json`;
      const submissionKey = `capture-replay/v1/native/submission/${replay.submission.replaySha256}.json`;
      const stored = new Map<string, { bytes: Buffer; version: string }>();
      const stateCalls = () => s.h.s3Calls.filter(({ input }) => input.Bucket === buckets.state);
      const observations = () => [s.h.fetchCalls.length, s.h.stsCalls.length, s.h.s3Calls.length];

      let enterFirstWrite!: () => void;
      const firstWrite = new Promise<void>((resolve) => { enterFirstWrite = resolve; });
      let releaseFirstWrite!: () => void;
      const continueWriting = new Promise<void>((resolve) => { releaseFirstWrite = resolve; });
      let firstWriteLeaseClosed = false;
      let firstWriteReturned = false;
      let firstReadbackClosed = false;
      const changedPhase = outcome === "controller completed" ? "peer-current"
        : outcome === "capture completed" ? "current" : outcome === "changed pointer" ? "config" : undefined;
      let observedChange = false;
      s.setFault(async (phase, value, command) => {
        if (firstReadbackClosed && phase === changedPhase) {
          observedChange = true;
          if (phase !== "config") return { ...value, status: "completed", conclusion: "success" };
        }
        if (phase !== "put" && phase !== "get") return;
        const { Bucket, Key, Body, IfNoneMatch, VersionId, ExpectedBucketOwner } = command.input;
        expect(Bucket).toBe(buckets.state);
        expect(ExpectedBucketOwner).toBe(accountId);
        const lease = vi.mocked(S3Client.prototype.send).mock.contexts.at(-1);
        if (!(lease instanceof S3Client)) throw new Error("Missing fabricated S3 lease.");
        if (phase === "put") {
          expect(IfNoneMatch).toBe("*");
          expect(stored.has(Key)).toBe(false);
          stored.set(Key, { bytes: Buffer.from(Body), version: `marker-${stored.size + 1}` });
          if (Key === admissionKey) {
            if (outcome === "aborted first write") {
              const destroy = lease.destroy.bind(lease);
              vi.spyOn(lease, "destroy").mockImplementationOnce(() => {
                firstWriteLeaseClosed = true;
                destroy();
              });
            }
            enterFirstWrite();
            await continueWriting;
            firstWriteReturned = true;
            if (outcome === "uncertain first write") throw new Error("Fabricated lost write response.");
          }
        }
        const marker = stored.get(Key);
        if (!marker) throw new Error("Missing fabricated marker.");
        const metadata = { ...s.h.common(marker.bytes), VersionId: marker.version };
        if (phase === "put") return metadata;
        expect(VersionId).toBe(marker.version);
        if (Key === admissionKey) {
          const destroy = lease.destroy.bind(lease);
          vi.spyOn(lease, "destroy").mockImplementationOnce(() => {
            destroy();
            firstReadbackClosed = true;
            if (outcome === "request cancelled") request.abort();
            if (outcome === "reservation cancelled") reservation.abort();
            if (outcome === "producer socket closed") producer.destroy();
            if (outcome === "changed pointer") s.h.setPointer({ ...s.h.f.pointer(), validUntil: at(180) });
          });
        }
        return { ...metadata, ContentType: "application/json", ContentLength: marker.bytes.length, Body: Readable.from([marker.bytes]) };
      });

      const before = observations();
      await expect(ingress.reserveReplay(s.socket(), intake)).rejects.toBeInstanceOf(PrivateIdentityError);
      await expect(ingress.reserveReplay(producer, { ...intake })).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(observations()).toEqual(before);

      const attempt = ingress.reserveReplay(producer, intake, reservation.signal);
      // Surface a premature failure if the first reservation never reaches the paused write.
      const firstEvent = await Promise.race([firstWrite.then(() => "write"), attempt.then(() => "returned", () => "denied")]);
      try {
        expect(firstEvent).toBe("write");
        const inFlight = observations();
        await expect(ingress.reserveReplay(producer, intake)).rejects.toBeInstanceOf(PrivateIdentityError);
        expect(observations()).toEqual(inFlight);
        if (outcome === "aborted first write") {
          reservation.abort();
          await expect(attempt).rejects.toBeInstanceOf(PrivateIdentityError);
          expect(firstWriteLeaseClosed).toBe(true);
          expect(firstWriteReturned).toBe(false);
          expect([...stored.keys()]).toEqual([admissionKey]);
        }
      } finally {
        releaseFirstWrite();
      }

      const effects = [["PutObjectCommand", admissionKey, undefined]];
      const readbackExpected = outcome !== "uncertain first write" && outcome !== "aborted first write";
      if (readbackExpected) effects.push(["GetObjectCommand", admissionKey, "marker-1"]);
      if (outcome === "live") {
        const receipt = await attempt;
        expect(Reflect.ownKeys(receipt)).toEqual([]);
        expect(Object.isFrozen(receipt)).toBe(true);
        effects.push(["PutObjectCommand", submissionKey, undefined], ["GetObjectCommand", submissionKey, "marker-2"]);
        expect([...stored.keys()]).toEqual([admissionKey, submissionKey]);
        expect(stored.get(admissionKey)?.bytes).toEqual(stored.get(submissionKey)?.bytes);
      } else {
        await expect(attempt).rejects.toBeInstanceOf(PrivateIdentityError);
        expect([...stored.keys()]).toEqual([admissionKey]);
      }
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(firstWriteReturned).toBe(true);
      expect(firstReadbackClosed).toBe(readbackExpected);
      expect(observedChange).toBe(changedPhase !== undefined);
      const after = observations();
      await expect(ingress.reserveReplay(producer, intake)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(observations()).toEqual(after);

      const calls = stateCalls();
      expect(calls.map(({ kind, input }) => [kind, input.Key, input.VersionId])).toEqual(effects);
      const stateLeases = s.h.stsCalls.slice(1);
      expect(stateLeases).toHaveLength(calls.length);
      expect(s.h.s3Calls.every(({ kind, input }) => input.Bucket === buckets.state
        || (kind === "GetObjectCommand" && input.Bucket === buckets.config))).toBe(true);
      expect(KMSClient.prototype.send).not.toHaveBeenCalled();
      for (const [index, { input, config }] of calls.entries()) {
        const lease = stateLeases[index];
        expect(lease.input.RoleArn).toBe(roles.find(({ purpose }) => purpose === "capture")?.arn);
        expect(await lease.config.maxAttempts()).toBe(1);
        expect(await lease.config.region()).toBe(region);
        expect(await config.maxAttempts()).toBe(1);
        expect(await config.region()).toBe(region);
        expect(config.followRegionRedirects).toBe(false);
        expect((await config.credentials()).accessKeyId).toBe(`fabricated-access-${index + 2}`);
        const objectArn = `arn:aws:s3:::${buckets.state}/${input.Key}`;
        const objectGrant = input.VersionId === undefined ? { Action: "s3:PutObject", Condition: { StringEquals: {
          "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms",
          "s3:x-amz-server-side-encryption-aws-kms-key-id": keys.serviceArn
        } } } : { Action: "s3:GetObjectVersion", Condition: { StringEquals: { "s3:VersionId": input.VersionId } } };
        expect(JSON.parse(lease.input.Policy)).toEqual({ Version: "2012-10-17", Statement: [
          { Effect: "Allow", Resource: objectArn, ...objectGrant },
          { Effect: "Allow", Action: input.VersionId === undefined ? "kms:GenerateDataKey" : "kms:Decrypt",
            Resource: keys.serviceArn, Condition: { StringEquals: { "kms:ViaService": `s3.${region}.amazonaws.com`,
              "kms:CallerAccount": accountId, "kms:EncryptionContext:aws:s3:arn": objectArn } } }
        ] });
      }
    }
  );

  it("spends the replay attempt even if the original connection fails its first liveness check", async () => {
    const { s, ingress, producer, intake } = await hostedProducerIntake();
    const protocol = vi.spyOn(producer, "getProtocol").mockReturnValueOnce("TLSv1.1");
    try {
      await expect(ingress.reserveReplay(producer, intake)).rejects.toThrow(PrivateIdentityError);
    } finally { protocol.mockRestore(); }
    await expect(ingress.reserveReplay(producer, intake)).rejects.toThrow(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it("rechecks the original pointer after SDK configuration resolves before the first replay write", async () => {
    const { s, ingress, producer, intake } = await hostedProducerIntake();
    let sdkRead = false;
    let observedChange = false;
    s.setFault((phase) => {
      if (sdkRead && phase === "config") observedChange = true;
    });
    replayClient.initialize = (client) => {
      const maxAttempts = client.config.maxAttempts;
      vi.spyOn(client.config, "maxAttempts").mockImplementationOnce(async () => {
        const value = await maxAttempts();
        s.h.setPointer({ ...s.h.f.pointer(), validUntil: at(180) });
        sdkRead = true;
        return value;
      });
    };

    await expect(ingress.reserveReplay(producer, intake)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(sdkRead).toBe(true);
    expect(observedChange).toBe(true);
    expect(s.h.stsCalls).toHaveLength(2);
    expect(s.h.s3Calls.every(({ kind, input }) => kind === "GetObjectCommand" && input.Bucket === "fabricated-config")).toBe(true);
    expect(KMSClient.prototype.send).not.toHaveBeenCalled();
  });

  it.each(["discarded intake", "changed pointer"] as const)(
    "denies the first replay lease after %s while STS is pending", async (outcome) => {
      const { s, ingress, producer, intake } = await hostedProducerIntake();
      let enterLease!: () => void;
      const leaseEntered = new Promise<void>((resolve) => { enterLease = resolve; });
      let releaseLease!: () => void;
      const lateLease = new Promise<void>((resolve) => { releaseLease = resolve; });
      let changed = false;
      let observedChange = false;
      s.setFault(async (phase, value) => {
        if (changed && phase === "config") observedChange = true;
        if (phase === "sts") {
          enterLease();
          await lateLease;
          return value;
        }
      });

      const attempt = ingress.reserveReplay(producer, intake);
      try {
        const firstEvent = await Promise.race([leaseEntered.then(() => "entered"), attempt.then(() => "returned", () => "denied")]);
        expect(firstEvent).toBe("entered");
        if (outcome === "discarded intake") ingress.discard(producer, intake);
        else {
          s.h.setPointer({ ...s.h.f.pointer(), validUntil: at(180) });
          changed = true;
        }
      } finally {
        releaseLease();
      }
      await expect(attempt).rejects.toBeInstanceOf(PrivateIdentityError);
      // Drain the fabricated late lease completion before checking it caused no storage effects.
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(observedChange).toBe(changed);
      const beforeRetry = [s.h.fetchCalls.length, s.h.stsCalls.length, s.h.s3Calls.length];
      await expect(ingress.reserveReplay(producer, intake)).rejects.toBeInstanceOf(PrivateIdentityError);
      expect([s.h.fetchCalls.length, s.h.stsCalls.length, s.h.s3Calls.length]).toEqual(beforeRetry);
      expect(s.h.stsCalls).toHaveLength(2);
      expect(s.h.s3Calls.every(({ kind, input }) => kind === "GetObjectCommand" && input.Bucket === "fabricated-config")).toBe(true);
      expect(KMSClient.prototype.send).not.toHaveBeenCalled();
    }
  );

  it("keeps the two verified replay identities independent of changed content or the other identity", async () => {
    const replay = async (admissionId: string, requestId: string, passed: number) => {
      const s = await setup();
      const receiver = s.factory();
      const controller = s.socket();
      const body = s.frame(s.signAdmission({ ...s.admission, admissionId }));
      const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller), body), body);
      await receiver.acknowledge(controller, delivery);
      const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
      const producer = s.socket();
      const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId }));
      const intake = await ingress.admit(producer, s.producerRequest(challenge, undefined, { admissionId, requestId, passed }));
      const intent = ingress.readReplayIntent(producer, intake);
      ingress.discard(producer, intake);
      s.assertConfigOnly();
      return intent;
    };
    const original = await replay("admission-1", "submission-1", 1);
    const changedContent = await replay("admission-1", "submission-1", 2);
    const anotherAdmission = await replay("admission-2", "submission-1", 1);
    const anotherSubmission = await replay("admission-1", "submission-2", 1);
    expect(changedContent.submission.digest).not.toBe(original.submission.digest);
    expect(changedContent.admission.replaySha256).toBe(original.admission.replaySha256);
    expect(changedContent.submission.replaySha256).toBe(original.submission.replaySha256);
    expect(anotherAdmission.admission.replaySha256).not.toBe(original.admission.replaySha256);
    expect(anotherAdmission.submission.replaySha256).toBe(original.submission.replaySha256);
    expect(anotherSubmission.admission.replaySha256).toBe(original.admission.replaySha256);
    expect(anotherSubmission.submission.replaySha256).not.toBe(original.submission.replaySha256);
  });

  it.each(["producer socket closed", "request cancellation", "wall expiry", "elapsed expiry", "protected root expiry"] as const)(
    "withholds replay intent after %s", async (failure) => {
      const s = await setup(failure === "protected root expiry" ? { rootExpiry: at(4) } : undefined);
      const receiver = s.factory();
      const controller = s.socket();
      const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
      await receiver.acknowledge(controller, delivery);
      const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
      const producer = s.socket();
      const request = new AbortController();
      const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
      const intake = await ingress.admit(producer, s.producerRequest(challenge), request.signal);
      expect(ingress.readReplayIntent(producer, intake).admission.id).toBe(s.admission.admissionId);
      if (failure === "producer socket closed") producer.destroy();
      if (failure === "request cancellation") request.abort();
      if (failure === "wall expiry") vi.setSystemTime(at(46));
      if (failure === "elapsed expiry") vi.spyOn(performance, "now").mockReturnValue(performance.now() + 60_000);
      if (failure === "protected root expiry") vi.setSystemTime(at(4));
      expect(() => ingress.readReplayIntent(producer, intake)).toThrow(PrivateIdentityError);
      s.assertConfigOnly();
    }
  );

  it("does not expose hosted replay authority through diagnostic intake", async () => {
    const s = await setup();
    const ingress = createPrivateNativeCaptureIngress(s.identity, {
      admission: s.admissionBytes, signedPublicEnvelope: s.envelope
    });
    const producer = s.socket();
    const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
    const intake = await ingress.admit(producer, s.producerRequest(challenge));
    expect(() => ingress.readReplayIntent(producer, intake)).toThrow(PrivateIdentityError);
    expect("reserveReplay" in ingress).toBe(false);
    ingress.discard(producer, intake);
    s.assertConfigOnly();
  });

  it("withholds producer intake when the controller job completes after acknowledgement", async () => {
    const s = await setup();
    const receiver = s.factory();
    const controller = s.socket();
    const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivery);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
    const producer = s.socket();
    const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
    let observedCompletion = false;
    s.setFault((phase, value) => {
      if (phase !== "peer-current") return;
      observedCompletion = true;
      return { ...value, status: "completed", conclusion: "success" };
    });
    await expect(ingress.admit(producer, s.producerRequest(challenge))).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(observedCompletion).toBe(true);
    s.assertConfigOnly();
  });

  it.each(["shorter delivery expiry", "owner cancellation"] as const)(
    "withholds hosted intake when %s occurs at the final socket check", async (fault) => {
      const owner = new AbortController();
      const s = await setup({ signal: owner.signal });
      const receiver = s.factory();
      const controller = s.socket();
      const token = await s.token(audience, "controller", { exp: now.getTime() / 1_000 + 20 });
      const admitted = await receiver.receive(controller, token, s.proof(receiver.challenge(controller)), s.body);
      await receiver.acknowledge(controller, admitted);
      const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, admitted);
      const producer = s.socket();
      const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
      let observedRefresh = false;
      let interrupted = false;
      s.setFault((phase) => { if (phase === "config") observedRefresh = true; });
      vi.spyOn(producer, "getProtocol").mockImplementation(() => {
        if (observedRefresh && !interrupted) {
          interrupted = true;
          if (fault === "owner cancellation") owner.abort();
          else vi.setSystemTime(at(21));
        }
        return "TLSv1.3";
      });
      await expect(ingress.admit(producer, s.producerRequest(challenge))).rejects.toBeInstanceOf(PrivateIdentityError);
      expect(interrupted).toBe(true);
      s.assertConfigOnly();
    }
  );

  it("discards an owned hosted intake when its delivery owner cancels", async () => {
    const owner = new AbortController();
    const s = await setup({ signal: owner.signal });
    const receiver = s.factory();
    const controller = s.socket();
    const delivered = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivered);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivered);
    const producer = s.socket();
    const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
    const intake = await ingress.admit(producer, s.producerRequest(challenge));
    owner.abort();
    expect(() => ingress.readReplayIntent(producer, intake)).toThrow(PrivateIdentityError);
    expect(() => ingress.discard(producer, intake)).toThrow(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it("withholds replay intent if the producer request cancels during the socket check", async () => {
    const s = await setup();
    const receiver = s.factory();
    const controller = s.socket();
    const delivered = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivered);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivered);
    const producer = s.socket();
    const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
    const request = new AbortController();
    const intake = await ingress.admit(producer, s.producerRequest(challenge), request.signal);
    vi.spyOn(producer, "getProtocol").mockImplementationOnce(() => { request.abort(); return "TLSv1.3"; });
    expect(() => ingress.readReplayIntent(producer, intake)).toThrow(PrivateIdentityError);
    expect(request.signal.aborted).toBe(true);
    s.assertConfigOnly();
  });

  it("discards an owned hosted intake at the shorter delivery deadline", async () => {
    vi.useRealTimers();
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(now);
    const s = await setup();
    const receiver = s.factory();
    const controller = s.socket();
    const token = await s.token(audience, "controller", { exp: now.getTime() / 1_000 + 20 });
    const delivered = await receiver.receive(controller, token, s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivered);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivered);
    const producer = s.socket();
    const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
    const intake = await ingress.admit(producer, s.producerRequest(challenge));
    await vi.advanceTimersByTimeAsync(21_000);
    expect(() => ingress.readReplayIntent(producer, intake)).toThrow(PrivateIdentityError);
    expect(() => ingress.discard(producer, intake)).toThrow(PrivateIdentityError);
    s.assertConfigOnly();
  });

  it("rejects a hosted producer on a legacy TLS protocol or its controller connection", async () => {
    const s = await setup();
    const receiver = s.factory();
    const controller = s.socket();
    const delivered = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivered);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivered);
    const challengeBody = controlWire({ producerId: "producer", requestId: "submission-1" });
    const observations = s.h.fetchCalls.length;
    expect(() => ingress.challenge(controller, challengeBody)).toThrow(PrivateIdentityError);
    expect(() => ingress.challenge(fakeSocket(s.endpointKey, "TLSv1.1"), challengeBody)).toThrow(PrivateIdentityError);
    const producer = fakeSocket(s.endpointKey, "TLSv1.2");
    const challenge = ingress.challenge(producer, challengeBody);
    vi.spyOn(producer, "getProtocol").mockReturnValue("TLSv1.1");
    await expect(ingress.admit(producer, s.producerRequest(challenge))).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(s.h.fetchCalls).toHaveLength(observations);
    s.assertConfigOnly();
  });

  it("rejects a cached controller job observation even when the run is currently live", async () => {
    let observedCachedJobs = false;
    const s = await setup({ fault(phase, value) {
      if (phase !== "peer-jobs") return;
      observedCachedJobs = true;
      return new Response(JSON.stringify(value), { headers: { date: now.toUTCString(), age: "1" } });
    } });
    const receiver = s.factory();
    const controller = s.socket();
    const challenge = receiver.challenge(controller);
    await expect(receiver.receive(controller, await s.token(audience), s.proof(challenge), s.body)).rejects.toBeInstanceOf(PrivateIdentityError);
    expect(observedCachedJobs).toBe(true);
    s.assertConfigOnly();
  });

  it("refuses an otherwise valid identity enrolled for the wrong local role", async () => {
    const s = await setup({ role: "read-broker" });
    expect(s.factory).toThrow(PrivateIdentityError);
    s.assertConfigOnly();
  });
});

import { IncomingMessage, ServerResponse, type RequestListener } from "node:http";
import { createPrivateNativeCaptureAdmissionRequestListener } from "../src/private-provenance-native-signing-http.js";
const NATIVE_CAPTURE_ADMISSION_CHALLENGE_ROUTE = "/native-admission/challenge";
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



it("reserves both replay markers only after an acknowledged controller handoff and independent producer admission", async () => {
  const fixture = await setup();
  const controllerSocket = fixture.socket();
  const onDelivery = vi.fn((_handle: import("../src/private-provenance-identity.js").PrivateNativeCaptureDelivery) => undefined);
  const listener = createPrivateNativeCaptureAdmissionRequestListener(fixture.identity, onDelivery);
  const { accountId, buckets, keys } = fixture.h.installed.binding.aws;
  const stateCalls = () => fixture.h.s3Calls.filter(({ input }) => input.Bucket === buckets.state);
  const challenge = await dispatch(listener, controllerSocket, { url: NATIVE_CAPTURE_ADMISSION_CHALLENGE_ROUTE }).reply;
  expect(challenge.status).toBe(200);
  const controllerProof = fixture.proof(JSON.parse(challenge.body.toString()));
  const requested = dispatch(listener, controllerSocket, { url: NATIVE_CAPTURE_ADMISSION_ROUTE, body: fixture.body, simulatedFinish: "manual",
    headers: { authorization: "Bearer " + await fixture.token(audience),
      "x-bootstrap-workload-proof": controllerProof.toString("base64"), "content-type": "application/json" } });
  expect(await requested.reply).toMatchObject({ status: 200, body: controlWire({
    admissionSha256: controlHash(fixture.admissionBytes), publicEnvelopeSha256: controlHash(fixture.envelope), bodySha256: controlHash(fixture.body)
  }) });
  expect(onDelivery).not.toHaveBeenCalled();
  expect(stateCalls()).toEqual([]);
  requested.finishResponse();
  await new Promise<void>((resolve) => setImmediate(resolve));
  expect(onDelivery).toHaveBeenCalledTimes(1);
  const delivery = onDelivery.mock.calls[0]![0];
  expect(Reflect.ownKeys(delivery)).toEqual([]);
  const producerIngress = createPrivateNativeCaptureIngressFromDelivery(fixture.identity, delivery);
  controllerSocket.destroy();

  const ids = { producerId: "producer", requestId: "submission-1" };
  const badSocket = fixture.socket();
  const wrong = fixture.producerRequest(producerIngress.challenge(badSocket, controlWire(ids)), fixture.controller.transportKeyFingerprint!);
  await expect(producerIngress.admit(badSocket, wrong)).rejects.toBeInstanceOf(PrivateIdentityError);

  const producerSocket = fixture.socket();
  expect(producerSocket).not.toBe(controllerSocket);
  const signed = fixture.producerRequest(producerIngress.challenge(producerSocket, controlWire(ids)));
  const intake = await producerIngress.admit(producerSocket, signed);
  expect(stateCalls()).toEqual([]);

  const stored = new Map<string, { version: string; bytes: Buffer }>();
  fixture.setFault((phase, _value, command) => {
    if (phase !== "put" && phase !== "get") return;
    const { Bucket, Key, Body, IfNoneMatch, VersionId, ExpectedBucketOwner } = command.input;
    expect(Bucket).toBe(buckets.state);
    expect(ExpectedBucketOwner).toBe(accountId);
    if (phase === "put") {
      expect(IfNoneMatch).toBe("*");
      expect(stored.has(Key)).toBe(false);
      expect(command.input.ServerSideEncryption).toBe("aws:kms");
      expect(command.input.SSEKMSKeyId).toBe(keys.serviceArn);
      const bytes = Buffer.from(Body);
      const version = "joined-marker-" + (stored.size + 1);
      stored.set(Key, { version, bytes });
      return { ...fixture.h.common(bytes), VersionId: version };
    }
    const marker = stored.get(Key);
    if (!marker) throw new Error("Requested fabricated marker is missing");
    expect(VersionId).toBe(marker.version);
    return { ...fixture.h.common(marker.bytes), VersionId: marker.version,
      ContentType: "application/json", ContentLength: marker.bytes.length, Body: Readable.from([marker.bytes]) };
  });

  const reservation = await producerIngress.reserveReplay(producerSocket, intake);
  expect(Object.isFrozen(reservation)).toBe(true);
  expect(Reflect.ownKeys(reservation)).toEqual([]);
  const admissionHash = controlHash(controlWire({ domain: NATIVE_ADMISSION, admissionId: fixture.admission.admissionId }));
  const submissionHash = controlHash(controlWire({ domain: NATIVE_ADMISSION, ...ids }));
  const admissionKey = "capture-replay/v1/native/admission/" + admissionHash + ".json";
  const submissionKey = "capture-replay/v1/native/submission/" + submissionHash + ".json";
  expect([...stored.keys()]).toEqual([admissionKey, submissionKey]);
  expect(stateCalls().map(({ kind, input }) => [kind, input.Key, input.IfNoneMatch, input.VersionId])).toEqual([
    ["PutObjectCommand", admissionKey, "*", undefined], ["GetObjectCommand", admissionKey, undefined, "joined-marker-1"],
    ["PutObjectCommand", submissionKey, "*", undefined], ["GetObjectCommand", submissionKey, undefined, "joined-marker-2"]
  ]);
  const first = stored.get(admissionKey)!.bytes;
  expect(first).toEqual(stored.get(submissionKey)!.bytes);
  expect(JSON.parse(first.toString())).toMatchObject({ admissionReplaySha256: admissionHash, submissionReplaySha256: submissionHash,
    admissionSha256: controlHash(fixture.admissionBytes), submissionSha256: controlHash(signed.submission) });
  await expect(producerIngress.reserveReplay(producerSocket, intake)).rejects.toBeInstanceOf(PrivateIdentityError);
  expect(stateCalls()).toHaveLength(4);
});
