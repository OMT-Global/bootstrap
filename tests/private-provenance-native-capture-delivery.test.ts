import { generateKeyPairSync, type KeyObject, type X509Certificate } from "node:crypto";
import { Socket } from "node:net";
import { Readable } from "node:stream";
import { TLSSocket } from "node:tls";
import { GenerateDataKeyCommand, KMSClient } from "@aws-sdk/client-kms";
import { S3Client } from "@aws-sdk/client-s3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptPrivateEnvelope, privateProvenanceKeyContext, RETENTION_MS } from "../src/private-provenance-codec.js";
import { nativeCaptureEnvelopeBinding } from "../src/private-provenance-native-receipt.js";
import { retainedCaptureFixture } from "./helpers/private-provenance-retained-capture-fixture.js";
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

const summaryCategories = ["decision-summary", "review-summary", "validation-summary"] as const;

async function setup(options?: { fault?: Hook; role?: "capture" | "read-broker"; signal?: AbortSignal; rootExpiry?: string;
  categoryPolicyId?: string; reviewerOwner?: "producer" | "other" }) {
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
    if (options?.categoryPolicyId) {
      f.binding.policy.categoryPolicyId = options.categoryPolicyId;
      f.binding.principals.find((p: { id: string }) => p.id === "producer").categoryIds = [...summaryCategories];
    }
    if (options?.reviewerOwner) {
      const producer = f.binding.principals.find((entry: { id: string }) => entry.id === "producer");
      const other = { ...producer, id: "fixture-other-producer",
        signingKeyFingerprint: f.key("producer-submission"), transportKeyFingerprint: f.key("producer-transport") };
      f.binding.principals.push(other);
      const reviewer = options.reviewerOwner === "producer" ? producer : other;
      reviewer.reviewerId = "fixture-review";
    }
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
    admissionId: "admission-1", recipientCaptureId: capture.id, producerId: "producer", categoryPolicyId: binding.policy.categoryPolicyId,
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
    { admissionId = admission.admissionId, requestId = "submission-1", passed = 1, revisions = [subject.commitSha] } = {},
    suppliedEvidence?: Buffer) => {
    const evidence = suppliedEvidence ?? controlWire({ schemaVersion: 1, evidence: revisions.map((revision) => ({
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

async function hostedProducerIntake(options?: Parameters<typeof setup>[0], evidence?: Buffer) {
  const s = await setup(options);
  const receiver = s.factory();
  const controller = s.socket();
  const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
  await receiver.acknowledge(controller, delivery);
  controller.destroy();
  const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
  const producer = s.socket();
  const request = new AbortController();
  const challenge = ingress.challenge(producer, controlWire({ producerId: "producer", requestId: "submission-1" }));
  const intake = await ingress.admit(producer, s.producerRequest(challenge, undefined, undefined, evidence), request.signal);
  s.assertConfigOnly();
  return { s, ingress, producer, intake, request };
}

function installReplayMarkerStore(fixture: Awaited<ReturnType<typeof setup>>, replayFault?: Hook) {
  const { accountId, buckets, keys } = fixture.h.installed.binding.aws;
  const stored = new Map<string, { version: string; bytes: Buffer }>();
  fixture.setFault(async (phase, value, command) => {
    const override = await replayFault?.(phase, value, command);
    if (override !== undefined) return override;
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
  return stored;
}

const categoryIssue = "fixture/control#161";
const categoryGrant = { repositoryId: "123", producerId: "producer", categoryIds: [...summaryCategories],
  issueRefs: [categoryIssue], reviewerIds: ["fixture-review"], checkIds: ["fixture-check"] };
const enrolledCategoryPolicy = (grant = categoryGrant) =>
  controlWire({ ...fields("bootstrap-private-capture-category-policy"), grants: [grant] });
const summaryEntry = (category: typeof summaryCategories[number], value: object) =>
  ({ category, text: controlWire(value).toString("utf8") });
const categoryDecision = summaryEntry("decision-summary", { issue: categoryIssue,
  decision: "Use the tested target.", alternatives: [], reason: "Both fabricated checks passed." });
const categoryValidation = summaryEntry("validation-summary", {
  checkId: "fixture-check", result: "pass", passed: 2, failed: 0, revision: "8".repeat(40)
});
const submittedSummaries = (...entries: ReturnType<typeof summaryEntry>[]) => controlWire({ schemaVersion: 1, evidence: entries });

async function reservedCategoryIntake({ policyBytes = enrolledCategoryPolicy(), policyId = "sha256-" + controlHash(policyBytes),
  evidence = submittedSummaries(categoryValidation, categoryDecision), replayFault, reviewerOwner }: {
    policyBytes?: Buffer; policyId?: string; evidence?: Buffer; replayFault?: Hook; reviewerOwner?: "producer" | "other";
  } = {}) {
  const options = { categoryPolicyId: policyId, ...(reviewerOwner && { reviewerOwner }) };
  const { s, producer: producerSocket, ingress, intake, request } = await hostedProducerIntake(options, evidence);
  installReplayMarkerStore(s, replayFault);
  const reservation = await ingress.reserveReplay(producerSocket, intake);
  return { s, producerSocket, ingress, intake, reservation, policyBytes, evidence, request };
}

const providerCalls = (s: Awaited<ReturnType<typeof setup>>) =>
  [s.h.fetchCalls.length, s.h.stsCalls.length, s.h.s3Calls.length, vi.mocked(KMSClient.prototype.send).mock.calls.length];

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
    expect("checkCategoryPolicy" in ingress).toBe(false);
    expect("storeReservedEvidence" in ingress).toBe(false);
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
  const { buckets } = fixture.h.installed.binding.aws;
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

  const stored = installReplayMarkerStore(fixture);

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

describe("hosted category policy", () => {
  it("checks the original signed decision and validation after replay reservation without exposing either summary", async () => {
    const f = await reservedCategoryIntake();
    const evidenceSha256 = controlHash(f.evidence);
    f.evidence.fill(0);
    const baseline = providerCalls(f.s);
    const result = f.ingress.checkCategoryPolicy(f.producerSocket, f.intake, f.reservation, f.policyBytes);
    expect(result).toEqual({ categoryPolicySha256: controlHash(f.policyBytes), evidenceSha256,
      categories: ["decision-summary", "validation-summary"] });
    expect(Object.isFrozen(result)).toBe(true);
    expect(Object.isFrozen(result.categories)).toBe(true);
    expect(providerCalls(f.s)).toEqual(baseline);
  });

  it.each([
    ["malformed pinned registry", { policyBytes: controlWire({ grants: [categoryGrant] }) }],
    ["substituted registry", { policyId: "sha256-" + controlHash(enrolledCategoryPolicy({ ...categoryGrant, checkIds: [] })) }],
    ["unpinned registry", { policyId: "summary-v1" }],
    ["other repository", { policyBytes: enrolledCategoryPolicy({ ...categoryGrant, repositoryId: "124" }) }],
    ["other producer", { policyBytes: enrolledCategoryPolicy({ ...categoryGrant, producerId: "producer-other" }) }],
    ["unlisted issue", { policyBytes: enrolledCategoryPolicy({ ...categoryGrant, issueRefs: ["fixture/control#162"] }) }],
    ["unlisted check", { policyBytes: enrolledCategoryPolicy({ ...categoryGrant, checkIds: ["fixture-other"] }) }],
    ["reviewer outside the pinned policy", {
      reviewerOwner: "producer", policyBytes: enrolledCategoryPolicy({ ...categoryGrant, reviewerIds: ["fixture-other-review"] }),
      evidence: submittedSummaries(categoryDecision, summaryEntry("review-summary", {
        issue: categoryIssue, reviewerId: "fixture-review", result: "approved", findings: []
      }))
    }]
  ] as const)("refuses %s even with a genuine replay reservation", async (_label, options) => {
    const f = await reservedCategoryIntake(options);
    const baseline = providerCalls(f.s);
    expect(() => f.ingress.checkCategoryPolicy(f.producerSocket, f.intake, f.reservation, f.policyBytes)).toThrow(PrivateIdentityError);
    expect(providerCalls(f.s)).toEqual(baseline);
  });

  it("refuses a missing reservation before any replay write", async () => {
    const policy = enrolledCategoryPolicy();
    const f = await hostedProducerIntake({ categoryPolicyId: "sha256-" + controlHash(policy) },
      submittedSummaries(categoryValidation, categoryDecision));
    const baseline = providerCalls(f.s);
    expect(() => Reflect.apply(f.ingress.checkCategoryPolicy, f.ingress,
      [f.producer, f.intake, undefined, policy])).toThrow(PrivateIdentityError);
    expect(providerCalls(f.s)).toEqual(baseline);
    f.s.assertConfigOnly();
  });

  it("requires the original socket, intake and reservation even when another admission has reserved the same summaries", async () => {
    const first = await reservedCategoryIntake();
    const other = await reservedCategoryIntake();
    const baseline = providerCalls(first.s);
    const check = first.ingress.checkCategoryPolicy;
    expect(() => check(first.s.socket(), first.intake, first.reservation, first.policyBytes)).toThrow(PrivateIdentityError);
    expect(() => check(first.producerSocket, { ...first.intake }, first.reservation, first.policyBytes)).toThrow(PrivateIdentityError);
    expect(() => check(first.producerSocket, first.intake, { ...first.reservation }, first.policyBytes)).toThrow(PrivateIdentityError);
    expect(() => check(first.producerSocket, other.intake, first.reservation, first.policyBytes)).toThrow(PrivateIdentityError);
    expect(() => check(first.producerSocket, first.intake, other.reservation, first.policyBytes)).toThrow(PrivateIdentityError);
    expect(providerCalls(first.s)).toEqual(baseline);
  });

  it.each(["cancel", "discard"] as const)("rejects the original reservation after %s", async (action) => {
    const f = await reservedCategoryIntake();
    const baseline = providerCalls(f.s);
    if (action === "cancel") f.request.abort();
    else f.ingress.discard(f.producerSocket, f.intake);
    expect(() => f.ingress.checkCategoryPolicy(f.producerSocket, f.intake, f.reservation, f.policyBytes)).toThrow(PrivateIdentityError);
    expect(providerCalls(f.s)).toEqual(baseline);
  });
});

function fabricatedCaptureDataKey(f: Awaited<ReturnType<typeof reservedCategoryIntake>>, onReply?: () => void) {
  const { accountId, keys, roles } = f.s.h.installed.binding.aws;
  const key = Buffer.alloc(32, 0xab);
  const response = { $metadata: { httpStatusCode: 200, attempts: 1 }, KeyId: keys.clientArn,
    Plaintext: Buffer.from(key), CiphertextBlob: Buffer.alloc(48, 0xcd) };
  const base = nativeCaptureEnvelopeBinding(f.s.admission);
  const context = privateProvenanceKeyContext(base);
  const kms = vi.mocked(KMSClient.prototype.send).mockImplementation(async function (this: KMSClient, command) {
    expect(command).toBeInstanceOf(GenerateDataKeyCommand);
    expect(command.input).toEqual({ KeyId: keys.clientArn, KeySpec: "AES_256", EncryptionContext: context });
    expect(await this.config.maxAttempts()).toBe(1);
    const session = f.s.h.stsCalls.at(-1)!.input;
    expect(session.RoleArn).toBe(roles.find((role) => role.purpose === "capture")!.arn);
    expect(JSON.parse(session.Policy).Statement).toEqual([{ Effect: "Allow", Action: "kms:GenerateDataKey", Resource: keys.clientArn,
      Condition: { StringEquals: { "kms:CallerAccount": accountId,
        ...Object.fromEntries(Object.entries(context).map(([name, value]) => ["kms:EncryptionContext:" + name, value])) },
        "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": Object.keys(context) } } }]);
    onReply?.();
    return response;
  });
  return { key, response, kms, base };
}

describe("hosted retained evidence storage", () => {
  it("seals the original signed summaries, uploads once, and independently verifies their exact stored version", async () => {
    const f = await reservedCategoryIntake();
    const retained = retainedCaptureFixture("confirmed");
    f.s.setFault(retained.captureHook);
    const original = Buffer.from(f.evidence);
    f.evidence.fill(0);
    const { key, response, kms, base } = fabricatedCaptureDataKey(f);
    try {
      const store = () => f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes);
      const upload = await store();
      expect(retained.writes).toBe(1);
      expect(kms).toHaveBeenCalledTimes(1);
      expect(response.Plaintext).toEqual(Buffer.alloc(32));
      expect(response.CiphertextBlob).toEqual(Buffer.alloc(48));

      const sealed = retained.copyStoredCiphertext();
      const put = f.s.h.payloadCalls()[0]!.input;
      expect(put.Body).toEqual(Buffer.alloc(sealed.length));
      const writePolicy = JSON.parse(f.s.h.stsCalls.at(-1)!.input.Policy);
      expect(writePolicy.Statement.map((entry: { Action: string }) => entry.Action).sort())
        .toEqual(["kms:GenerateDataKey", "s3:PutObject", "s3:PutObjectRetention"]);
      expect(upload).toEqual({ storage: { region: f.s.h.installed.binding.aws.region, bucket: put.Bucket,
        key: put.Key, versionId: f.s.h.storage.versionId }, capturedAt: now.toISOString(),
        ciphertextEnvelopeSha256: controlHash(sealed), contentLength: sealed.length });
      expect(Object.isFrozen(upload)).toBe(true);
      expect(Object.isFrozen(upload.storage)).toBe(true);
      const plaintext = decryptPrivateEnvelope(sealed, { base, kmsKeyArn: f.s.h.installed.binding.aws.keys.clientArn,
        ciphertextEnvelopeSha256: upload.ciphertextEnvelopeSha256 }, key);
      try { expect(plaintext).toEqual(original); }
      finally { plaintext.fill(0); }
      await expect(store()).rejects.toThrow(PrivateIdentityError);
      expect(retained.writes).toBe(1);
      expect(kms).toHaveBeenCalledTimes(1);

      const checked = await retained.verify(f.s.h, { admission: f.s.admissionBytes, signedPublicEnvelope: f.s.envelope }, upload);
      expect(checked).toMatchObject({ ...upload, retention: { mode: "GOVERNANCE",
        policyId: f.s.h.installed.binding.policy.retentionPolicyId, retainUntil: new Date(now.getTime() + RETENTION_MS).toISOString() } });
      expect(retained.verifierReads).toBe(2);
    } finally { key.fill(0); original.fill(0); }
  });

  it("consumes the reservation after a stored object loses its acknowledgement", async () => {
    const f = await reservedCategoryIntake();
    const retained = retainedCaptureFixture("uncertain");
    f.s.setFault(retained.captureHook);
    const { key, kms } = fabricatedCaptureDataKey(f);
    try {
      const store = () => f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes);
      await expect(store()).rejects.toEqual(new PrivateIdentityError());
      const stored = retained.copyStoredCiphertext();
      expect(stored.length).toBeGreaterThan(0);
      expect(f.s.h.payloadCalls()[0]!.input.Body).toEqual(Buffer.alloc(stored.length));
      await expect(store()).rejects.toEqual(new PrivateIdentityError());
      expect(kms).toHaveBeenCalledTimes(1);
      expect(retained.writes).toBe(1);
      expect(retained.verifierReads).toBe(0);
    } finally { key.fill(0); }
  });

  it.each(["substituted registry", "review outside pinned registry", "copied reservation", "other socket", "aborted operation"] as const)(
    "refuses %s before a data key or payload write", async (reason) => {
      const evidence = reason === "review outside pinned registry" ? submittedSummaries(categoryDecision, summaryEntry("review-summary", {
        issue: categoryIssue, reviewerId: "fixture-review", result: "approved", findings: []
      })) : undefined;
      const f = await reservedCategoryIntake(evidence ? { reviewerOwner: "producer", evidence,
        policyBytes: enrolledCategoryPolicy({ ...categoryGrant, reviewerIds: ["fixture-other-review"] }) } : {});
      const policy = reason === "substituted registry" ? enrolledCategoryPolicy({ ...categoryGrant, checkIds: [] }) : f.policyBytes;
      const reservation = reason === "copied reservation" ? { ...f.reservation } : f.reservation;
      const socket = reason === "other socket" ? f.s.socket() : f.producerSocket;
      const signal = reason === "aborted operation" ? AbortSignal.abort() : undefined;
      await expect(f.ingress.storeReservedEvidence(socket, f.intake, reservation, policy, signal)).rejects.toEqual(new PrivateIdentityError());
      expect(KMSClient.prototype.send).not.toHaveBeenCalled();
      expect(f.s.h.payloadCalls()).toEqual([]);
    });

  it("holds a single storage attempt while a concurrent call uses the same reservation", async () => {
    const f = await reservedCategoryIntake();
    const retained = retainedCaptureFixture("confirmed");
    f.s.setFault(retained.captureHook);
    const { key, kms } = fabricatedCaptureDataKey(f);
    try {
      const store = () => f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes);
      const [first, duplicate] = await Promise.allSettled([store(), store()]);
      expect(first.status).toBe("fulfilled");
      expect(duplicate).toEqual({ status: "rejected", reason: new PrivateIdentityError() });
      expect(kms).toHaveBeenCalledTimes(1);
      expect(retained.writes).toBe(1);
    } finally { key.fill(0); }
  });

  it("wipes both KMS buffers immediately on cancellation during the post-key configuration read", async () => {
    const f = await reservedCategoryIntake();
    const operation = new AbortController();
    let enterRead!: () => void;
    const readStarted = new Promise<void>((resolve) => { enterRead = resolve; });
    let releaseRead!: () => void;
    const readBlocked = new Promise<void>((resolve) => { releaseRead = resolve; });
    const { key, response, kms } = fabricatedCaptureDataKey(f, () => {
      f.s.setFault((phase) => {
        if (phase === "config") { enterRead(); return readBlocked; }
      });
    });
    const store = (signal?: AbortSignal) => f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes, signal);
    const outcome = store(operation.signal).then(() => "stored", (error: unknown) => error);
    try {
      await Promise.race([readStarted, outcome.then(() => { throw new Error("Capture ended before configuration read"); })]);
      expect(response.Plaintext).toEqual(key);
      expect(response.CiphertextBlob).toEqual(Buffer.alloc(48, 0xcd));
      operation.abort();
      expect(response.Plaintext).toEqual(Buffer.alloc(32));
      expect(response.CiphertextBlob).toEqual(Buffer.alloc(48));
    } finally {
      releaseRead();
      key.fill(0);
    }
    expect(await outcome).toEqual(new PrivateIdentityError());
    await expect(store()).rejects.toEqual(new PrivateIdentityError());
    expect(kms).toHaveBeenCalledTimes(1);
    expect(f.s.h.payloadCalls()).toHaveLength(0);
  });

  it.each(["cancellation", "unavailable deployment verification"] as const)(
    "scrubs a key on %s after KMS responds and never uploads or retries", async (failure) => {
      const f = await reservedCategoryIntake();
      const operation = new AbortController();
      const { key, response, kms } = fabricatedCaptureDataKey(f, () => {
        if (failure === "cancellation") operation.abort();
        else f.s.setFault((phase) => {
          if (phase === "config") throw new Error("Fabricated verification outage");
        });
      });
      try {
        await expect(f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes, operation.signal))
          .rejects.toEqual(new PrivateIdentityError());
        expect(response.Plaintext).toEqual(Buffer.alloc(32));
        expect(response.CiphertextBlob).toEqual(Buffer.alloc(48));
        await expect(f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes)).rejects.toThrow(PrivateIdentityError);
        expect(kms).toHaveBeenCalledTimes(1);
        expect(f.s.h.payloadCalls()).toEqual([]);
      } finally { key.fill(0); }
    });
});

describe("direct signed review summaries", () => {
  const review = (reviewerId = "fixture-review", findings: string[] = []) => submittedSummaries(
    summaryEntry("review-summary", { issue: categoryIssue, reviewerId, result: "approved", findings }));
  async function directReviewChannel(reviewerOwner?: "producer" | "other") {
    const s = await setup({ categoryPolicyId: "sha256-" + controlHash(enrolledCategoryPolicy()), ...(reviewerOwner && { reviewerOwner }) });
    const receiver = s.factory();
    const controller = s.socket();
    const delivery = await receiver.receive(controller, await s.token(audience), s.proof(receiver.challenge(controller)), s.body);
    await receiver.acknowledge(controller, delivery);
    const ingress = createPrivateNativeCaptureIngressFromDelivery(s.identity, delivery);
    const socket = s.socket();
    const challenge = ingress.challenge(socket, controlWire({ producerId: "producer", requestId: "submission-1" }));
    return { s, ingress, socket, challenge };
  }
  function expectNoPrivateWrites(s: Awaited<ReturnType<typeof setup>>) {
    expect(s.h.s3Calls.filter(({ kind }) => kind === "PutObjectCommand")).toHaveLength(0);
    expect(KMSClient.prototype.send).not.toHaveBeenCalled();
    expect(s.h.payloadCalls()).toHaveLength(0);
  }

  it("retains the exact signed review once and verifies the independently observed ciphertext", async () => {
    const evidence = review();
    const f = await reservedCategoryIntake({ reviewerOwner: "producer", evidence });
    expect(f.ingress.checkCategoryPolicy(f.producerSocket, f.intake, f.reservation, f.policyBytes).categories)
      .toEqual(["review-summary"]);
    const baseline = providerCalls(f.s);
    await expect(f.ingress.reserveReplay(f.producerSocket, f.intake)).rejects.toThrow(PrivateIdentityError);
    expect(providerCalls(f.s)).toEqual(baseline);
    const retained = retainedCaptureFixture("confirmed");
    f.s.setFault(retained.captureHook);
    const { key, kms, base } = fabricatedCaptureDataKey(f);
    try {
      const upload = await f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, f.policyBytes);
      const checked = await retained.verify(f.s.h, { admission: f.s.admissionBytes, signedPublicEnvelope: f.s.envelope }, upload);
      expect(checked.storage).toEqual(upload.storage);
      expect(checked.ciphertextEnvelopeSha256).toBe(upload.ciphertextEnvelopeSha256);
      expect([kms.mock.calls.length, retained.writes, retained.verifierReads]).toEqual([1, 1, 2]);
      const plaintext = decryptPrivateEnvelope(retained.copyStoredCiphertext(), { base, kmsKeyArn: f.s.h.installed.binding.aws.keys.clientArn,
        ciphertextEnvelopeSha256: checked.ciphertextEnvelopeSha256 }, key);
      try { expect(plaintext).toEqual(evidence); }
      finally { plaintext.fill(0); }
    } finally { key.fill(0); }
  });

  it.each(["unregistered", "another producer", "different reviewer ID"] as const)(
    "rejects the review at intake for %s before either replay marker", async (variation) => {
      const owner = variation === "unregistered" ? undefined : variation === "another producer" ? "other" : "producer";
      const { s, ingress, socket, challenge } = await directReviewChannel(owner);
      const evidence = review(variation === "different reviewer ID" ? "fixture-other-review" : "fixture-review");
      await expect(ingress.admit(socket, s.producerRequest(challenge, undefined, undefined, evidence))).rejects.toThrow(PrivateIdentityError);
      expectNoPrivateWrites(s);
    });

  it("rejects a genuine signer outside the pinned reviewer registry after replay reservation", async () => {
    const policyBytes = enrolledCategoryPolicy({ ...categoryGrant, reviewerIds: ["fixture-other-review"] });
    const f = await reservedCategoryIntake({ reviewerOwner: "producer", policyBytes, evidence: review() });
    expect(f.s.h.s3Calls.filter(({ kind, input }) => kind === "PutObjectCommand" && input.Bucket === f.s.h.installed.binding.aws.buckets.state))
      .toHaveLength(2);
    await expect(f.ingress.storeReservedEvidence(f.producerSocket, f.intake, f.reservation, policyBytes)).rejects.toThrow(PrivateIdentityError);
    expect(KMSClient.prototype.send).not.toHaveBeenCalled();
    expect(f.s.h.payloadCalls()).toHaveLength(0);
  });

  it.each(["other signing key", "other transport key", "amended findings", "wrong subject", "wrong run"] as const)(
    "rejects %s before reserving, generating a key or writing a payload", async (variation) => {
      const { s, ingress, socket, challenge } = await directReviewChannel("producer");
      const evidence = review();
      const principals = s.h.installed.binding.principals;
      const producer = principals.find(({ id }) => id === "producer")!;
      const other = principals.find(({ id }) => id === "fixture-other-producer")!;
      const subject = variation === "wrong subject" ? { ...s.admission.subject, commitSha: s.admission.baseSha } : s.admission.subject;
      const runId = variation === "wrong run" ? "gh-999-2" : s.admission.runId;
      const submission = s.h.f.signed({ ...fields("bootstrap-private-submission"), admissionId: s.admission.admissionId,
        configEpoch: s.admission.configEpoch, subject, runId, evidenceSha256: controlHash(evidence), requestId: "submission-1",
        issuedAt: at(0), expiresAt: at(45) }, (variation === "other signing key" ? other : producer).signingKeyFingerprint);
      const proof = s.h.f.signed({ domain: "bootstrap-request-proof", version: 1, ...challenge, requestSha256: controlHash(submission) },
        (variation === "other transport key" ? other : producer).transportKeyFingerprint!);
      const submitted = variation === "amended findings" ? review("fixture-review", ["Changed after signing."]) : evidence;
      await expect(ingress.admit(socket, { submission, proof, evidence: submitted })).rejects.toThrow(PrivateIdentityError);
      expectNoPrivateWrites(s);
    });
});
