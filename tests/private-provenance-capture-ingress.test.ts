import { createHash, generateKeyPairSync, type KeyObject, type X509Certificate } from "node:crypto";
import { once } from "node:events";
import { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { verifyNativeCaptureScope } from "../src/private-provenance-capture-ingress.js";
import { controlHash, controlWire } from "../src/private-provenance-control.js";
import { createPrivateNativeCaptureIngress, disposePrivateRoleIdentity, refreshPrivateRoleIdentity, PrivateIdentityError } from "../src/private-provenance-identity.js";
import {
  NATIVE_ADMISSION, NATIVE_REVIEW_MARKER, NATIVE_SIGNING_ROUTE, NATIVE_STAGE, nativeDomains, nativeCaptureAdmissionSchema
} from "../src/private-provenance-native-contract.js";
import { createPublicProvenance, signPublicProvenance } from "../src/provenance.js";
import { now, payloadHarness } from "./helpers/private-provenance-aws-fixture.js";

const sockets: TLSSocket[] = [];
const identities: Parameters<typeof disposePrivateRoleIdentity>[0][] = [];
const fields = (domain: string) => ({ domain, canonicalization: "sorted-json-v1", version: 1 });
const at = (seconds: number) => new Date(now.getTime() + 1_000 * seconds).toISOString();
const producerId = "producer";
const requestId = "submission-1";
const scope = controlWire({ producerId, requestId });
const denied = (value: unknown) => expect(Promise.resolve(value)).rejects.toBeInstanceOf(PrivateIdentityError);

function fakeTls(publicKey: KeyObject) {
  const socket = new TLSSocket(new Socket(), { isServer: true });
  sockets.push(socket);
  vi.spyOn(socket, "getProtocol").mockReturnValue("TLSv1.3");
  vi.spyOn(socket, "getX509Certificate").mockReturnValue({ publicKey } as X509Certificate);
  return socket;
}

async function setup(role: "capture" | "read-broker" = "capture", captureProducerId?: string, reviewerIds?: [string, string]) {
  const endpointKey = generateKeyPairSync("ed25519").publicKey;
  const policy = { ref: "refs/tags/v1.0.0", commit: "2".repeat(40), sha256: "3".repeat(64), canonicalization: "legacy" as const };
  const reviewer = { principal: "native-reviewer", login: "fixture-review" };
  const h = await payloadHarness(role, undefined, (f) => {
    const controller = f.binding.workloads.find((worker: { purpose: string }) => worker.purpose === "controller");
    controller.runnerClass = "self-hosted";
    const signer = { ...controller, purpose: "native-public-signer", id: "worker-native-public-signer",
      workflowRef: controller.workflowRef.replace("controller.yml", "native-signing.yml"),
      signingKeyFingerprint: f.key("public-manifest"), transportKeyFingerprint: f.key("workload-transport") };
    f.binding.keys.find((entry: { fingerprint: string }) => entry.fingerprint === signer.signingKeyFingerprint).nativeStage = true;
    f.binding.workloads.push(signer);
    f.binding.aws.roles.push({ purpose: signer.purpose, arn: "arn:aws:iam::123456789012:role/provenance/native-public-signer",
      sessionSeconds: 900, oidcSubject: `repo:fixture/control:environment:production:job_workflow_ref:${signer.workflowRef}` });
    f.binding.endpoints.push({ purpose: "native-public-signing", origin: "https://native-signing.invalid",
      tlsSpkiSha256: "e".repeat(64), route: NATIVE_SIGNING_ROUTE });
    const capture = f.binding.endpoints.find((endpoint: { purpose: string }) => endpoint.purpose === "capture");
    capture.tlsSpkiSha256 = createHash("sha256").update(endpointKey.export({ type: "spki", format: "der" })).digest("hex");
    f.binding.nativeStage = { contract: NATIVE_STAGE, capture: "required", controllerId: controller.id,
      signerId: signer.id, controllerDomains: [...nativeDomains], reviewer, targets: [{ repositoryId: "123", targetPolicy: policy,
        ...(captureProducerId === undefined ? {} : { captureProducerId }), publisher: { workloadId: "worker-check-publisher", appId: "11", installationId: "22",
          actorId: "44", workflowId: "55", workflowSha: "a".repeat(40) } }] };
    const producer = f.binding.principals.find((principal: { id: string }) => principal.id === producerId);
    producer.categoryIds = ["decision-summary", "validation-summary"];
    const other = { ...producer, id: "other-producer",
      signingKeyFingerprint: f.key("producer-submission"), transportKeyFingerprint: f.key("producer-transport") };
    if (reviewerIds) {
      producer.categoryIds = [...producer.categoryIds, "review-summary"];
      other.categoryIds = [...other.categoryIds, "review-summary"];
      [producer.reviewerId, other.reviewerId] = reviewerIds;
    }
    f.binding.principals.push(other);
  });
  const identity = await h.start();
  identities.push(identity);
  const socket = fakeTls(endpointKey);
  const capture = h.installed.binding.workloads.find((worker) => worker.purpose === "capture")!;
  const controller = h.installed.binding.workloads.find((worker) => worker.purpose === "controller")!;
  const nativeSigner = h.installed.binding.workloads.find((worker) => worker.purpose === "native-public-signer")!;
  const prSigner = h.installed.binding.workloads.find((worker) => worker.purpose === "public-signer")!;
  const producer = h.installed.binding.principals.find((principal) => principal.id === producerId)!;
  const other = h.installed.binding.principals.find((principal) => principal.id === "other-producer")!;
  const subject = { repository: "fixture/control", commitSha: "8".repeat(40) };
  const branch = "refs/heads/codex/native-capture";
  const runId = "gh-100-2";
  const manifest = createPublicProvenance({ runId, subject: { ...subject, ref: branch },
    execution: { workflow: NATIVE_REVIEW_MARKER, createdAt: at(-10) }, reviewers: [{ login: reviewer.login, state: "approved" }],
    metadata: { policy: policy.sha256 } });
  const envelope = (key = nativeSigner.signingKeyFingerprint!) => controlWire(signPublicProvenance(manifest, {
    signedAt: at(-5), privateKey: h.f.testKeyPair(key).privateKey
  }));
  const signedPublicEnvelope = envelope();
  const admission = nativeCaptureAdmissionSchema.parse({ ...fields(NATIVE_ADMISSION), configEpoch: 4,
    nativeStageContractId: NATIVE_STAGE, controllerId: controller.id, operationId: "6".repeat(64), operationContextSha256: "7".repeat(64),
    repositoryId: "123", subject, baseSha: "9".repeat(40), branch, controllerCommit: "1".repeat(40),
    controllerProjectionDigest: "1".repeat(64), targetPolicy: policy, nativeCompletionSha256: "2".repeat(64),
    controllerRun: { id: "100", attempt: 2, workflowSha: controller.workflowSha }, runId, issuedAt: at(0), expiresAt: at(120),
    admissionId: "admission-1", recipientCaptureId: capture.id, producerId, categoryPolicyId: "summary-v1",
    generator: { commit: "1".repeat(40), sourceSha256: "1".repeat(64) }, governingIssue: { repositoryId: "123", number: 161 },
    nativeReview: { ...reviewer, helperSha256: "c".repeat(64), model: "gpt-6.1-sol", profile: "fleet-native-sol-high-v1",
      reportSha256: "d".repeat(64), statusSha256: "e".repeat(64), execution: "distinct", githubApproval: "not-issued" },
    publicEnvelopeSha256: controlHash(signedPublicEnvelope) });
  const signAdmission = (data: unknown) => h.f.signed(data, controller.signingKeyFingerprint!);
  const record = { admission: signAdmission(admission), signedPublicEnvelope };
  const factory = (input = record) => createPrivateNativeCaptureIngress(identity, input);
  const evidence = controlWire({ schemaVersion: 1, evidence: [{ category: "decision-summary", text: controlWire({
    issue: "fixture/control#161", decision: "Use a fabricated summary.", alternatives: [], reason: "Exercise the signed intake."
  }).toString("utf8") }] });
  function submission(bytes = evidence, edit: Record<string, unknown> = {}, signer = producer.signingKeyFingerprint) {
    return h.f.signed({ ...fields("bootstrap-private-submission"), admissionId: admission.admissionId, configEpoch: 4,
      subject, runId, evidenceSha256: controlHash(bytes), requestId, issuedAt: at(0), expiresAt: at(45), ...edit }, signer);
  }
  type Challenge = Awaited<ReturnType<ReturnType<typeof factory>["challenge"]>>;
  function proof(challenge: Challenge, signed: Buffer, edit: Record<string, unknown> = {}, signer = producer.transportKeyFingerprint!) {
    return h.f.signed({ domain: "bootstrap-request-proof", version: 1, ...challenge, requestSha256: controlHash(signed), ...edit },
      signer);
  }
  const document = (challenge: Challenge, bytes = evidence, signed = submission(bytes), transport = proof(challenge, signed)) =>
    ({ evidence: bytes, submission: signed, proof: transport });
  const observations = () => ({ fetch: h.fetchCalls.length, sts: h.stsCalls.length, s3: h.s3Calls.length });
  const configOnly = () => {
    expect(h.stsCalls).toHaveLength(1);
    expect(h.s3Calls.every((call) => call.kind === "GetObjectCommand" && call.input.Bucket === "fabricated-config")).toBe(true);
  };
  return { h, identity, socket, endpointKey, producer, other, prSigner, evidence, envelope, admission, signAdmission,
    factory, submission, proof, document, observations, configOnly, signedPublicEnvelope };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(now);
});
afterEach(() => {
  for (const identity of identities.splice(0)) disposePrivateRoleIdentity(identity);
  for (const socket of sockets.splice(0)) socket.destroy();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe("authenticated native capture producer intake", () => {
  it("refuses a signed admission for a repository producer when the target enrolls a different producer", async () => {
    const s = await setup("capture", "other-producer");
    const ingress = s.factory();
    const challenge = ingress.challenge(s.socket, controlWire({ producerId, requestId }));
    await expect(ingress.admit(s.socket, s.document(challenge))).rejects.toBeInstanceOf(PrivateIdentityError);
    s.configOnly();
  });

  it("withholds replay intent if any review names a different independently enrolled signer", async () => {
    const s = await setup("capture", producerId, ["reviewer-one", "reviewer-two"]);
    const current = await refreshPrivateRoleIdentity(s.identity);
    const source = { admission: s.signAdmission(s.admission), signedPublicEnvelope: s.signedPublicEnvelope };
    const challenge = s.factory().challenge(s.socket, scope);
    const requested = { ...challenge, producerId, requestId };
    const reviews = (...ids: string[]) => controlWire({ schemaVersion: 1, evidence: ids.map((reviewerId) => ({
      category: "review-summary", text: controlWire({ issue: "fixture/control#161", reviewerId,
        result: "approved", findings: [] }).toString("utf8")
    })) });
    const own = s.document(challenge, reviews("reviewer-one"));
    expect(verifyNativeCaptureScope(current, source, requested, own, now).replay.submission.digest).toBe(controlHash(own.submission));
    const mixed = s.document(challenge, reviews("reviewer-one", "reviewer-two"));
    expect(() => verifyNativeCaptureScope(current, source, requested, mixed, now)).toThrow();
    s.configOnly();
  });

  it("derives independent replay identities from the verified admission and signed submission", async () => {
    const s = await setup();
    const current = await refreshPrivateRoleIdentity(s.identity);
    const replay = (admissionId: string, selectedRequestId: string, expiresAt: string) => {
      const challenge = s.factory().challenge(fakeTls(s.endpointKey), controlWire({ producerId, requestId: selectedRequestId }));
      const submission = s.submission(s.evidence, { admissionId, requestId: selectedRequestId, expiresAt });
      const admission = s.signAdmission({ ...s.admission, admissionId });
      const body = s.document(challenge, s.evidence, submission);
      const { replay: intent } = verifyNativeCaptureScope(current, { admission, signedPublicEnvelope: s.signedPublicEnvelope },
        { ...challenge, producerId, requestId: selectedRequestId }, body, now);
      expect(intent.admission.digest).toBe(controlHash(admission));
      expect(intent.submission.digest).toBe(controlHash(submission));
      expect(intent.admission.replaySha256).toBe(controlHash(controlWire({ domain: s.admission.domain, admissionId })));
      expect(intent.submission.replaySha256).toBe(controlHash(controlWire({ domain: s.admission.domain, producerId, requestId: selectedRequestId })));
      expect([intent, intent.admission, intent.submission].every(Object.isFrozen)).toBe(true);
      return intent;
    };
    const original = replay("admission-1", requestId, at(45));
    const changedContent = replay("admission-1", requestId, at(40));
    const anotherAdmission = replay("admission-2", requestId, at(45));
    const anotherSubmission = replay("admission-1", "submission-2", at(45));
    expect(changedContent.submission.digest).not.toBe(original.submission.digest);
    expect(changedContent.admission.replaySha256).toBe(original.admission.replaySha256);
    expect(changedContent.submission.replaySha256).toBe(original.submission.replaySha256);
    expect(anotherAdmission.admission.replaySha256).not.toBe(original.admission.replaySha256);
    expect(anotherAdmission.submission.replaySha256).toBe(original.submission.replaySha256);
    expect(anotherSubmission.admission.replaySha256).toBe(original.admission.replaySha256);
    expect(anotherSubmission.submission.replaySha256).not.toBe(original.submission.replaySha256);
    s.configOnly();
  });

  it("returns an opaque one-use handle only on the original pinned TLS connection", async () => {
    const s = await setup();
    const ingress = s.factory();
    const challenge = await ingress.challenge(s.socket, scope);
    expect(challenge.origin).toBe("https://capture.invalid");
    const request = s.document(challenge);
    const handle = await ingress.admit(s.socket, request);
    expect(Object.isFrozen(handle)).toBe(true);
    expect(Reflect.ownKeys(handle)).toEqual([]);
    await denied(ingress.admit(s.socket, request));
    expect(() => ingress.discard(fakeTls(s.endpointKey), handle)).toThrow(PrivateIdentityError);
    expect(() => ingress.discard(s.socket, { ...handle })).toThrow(PrivateIdentityError);
    expect(() => ingress.discard(s.socket, handle)).not.toThrow();
    expect(() => ingress.discard(s.socket, handle)).toThrow(PrivateIdentityError);
    s.configOnly();
  });

  it("binds the challenge to its original TLS socket and configured SPKI", async () => {
    const s = await setup();
    const ingress = s.factory();
    const baseline = s.observations();
    expect(() => ingress.challenge(fakeTls(generateKeyPairSync("ed25519").publicKey), scope)).toThrow(PrivateIdentityError);
    const challenge = await ingress.challenge(s.socket, scope);
    const replacement = fakeTls(s.endpointKey);
    await ingress.challenge(replacement, scope);
    const request = s.document(challenge);
    await denied(ingress.admit(replacement, request));
    expect(s.observations()).toEqual(baseline);
    const handle = await ingress.admit(s.socket, request);
    ingress.discard(s.socket, handle);
    s.configOnly();
  });

  it("redacts malformed socket rejection without invoking caller cleanup", async () => {
    const s = await setup();
    const ingress = s.factory();
    const challenge = await ingress.challenge(s.socket, scope);
    const request = s.document(challenge);
    const removeListener = vi.fn(() => { throw new Error("untrusted socket cleanup detail"); });
    const malformedSocket = { removeListener } as unknown as TLSSocket;
    const baseline = s.observations();
    const rejection = ingress.admit(malformedSocket, request);
    await denied(rejection);
    await expect(rejection).rejects.toThrow(new PrivateIdentityError());
    expect(removeListener).not.toHaveBeenCalled();
    expect(s.observations()).toEqual(baseline);
    s.configOnly();
  });

  it("admits only one of two simultaneous submissions using the same challenge", async () => {
    const s = await setup();
    const ingress = s.factory();
    const challenge = await ingress.challenge(s.socket, scope);
    const request = s.document(challenge);
    const results = await Promise.allSettled([
      ingress.admit(s.socket, request),
      ingress.admit(s.socket, request)
    ]);
    const accepted = results.filter((result) => result.status === "fulfilled");
    expect(accepted).toHaveLength(1);
    expect(results.find((result) => result.status === "rejected")?.reason).toBeInstanceOf(PrivateIdentityError);
    ingress.discard(s.socket, accepted[0]!.value);
    s.configOnly();
  });

  it("accepts only one authenticated submission for the prepared source across two sockets", async () => {
    const s = await setup();
    const ingress = s.factory();
    const sockets = [s.socket, fakeTls(s.endpointKey)];
    const requests = sockets.map((socket) => s.document(ingress.challenge(socket, scope)));
    const results = await Promise.allSettled(sockets.map((socket, index) => ingress.admit(socket, requests[index]!)));
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(results.find((result) => result.status === "rejected")?.reason).toBeInstanceOf(PrivateIdentityError);
    for (const [index, result] of results.entries()) {
      if (result.status === "fulfilled") ingress.discard(sockets[index]!, result.value);
    }
    s.configOnly();
  });

  it.each(["wrong proof key purpose", "other producer", "wrong evidence digest", "wrong admission", "wrong request ID"] as const)(
    "spends the challenge and denies %s", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const challenge = await ingress.challenge(s.socket, scope);
      const valid = s.document(challenge);
      const signed = fault === "other producer" ? s.submission(s.evidence, {}, s.other.signingKeyFingerprint)
        : fault === "wrong admission" ? s.submission(s.evidence, { admissionId: "other-admission" })
        : fault === "wrong request ID" ? s.submission(s.evidence, { requestId: "other-submission" }) : valid.submission;
      const proofKey = fault === "wrong proof key purpose" ? s.producer.signingKeyFingerprint
        : fault === "other producer" ? s.other.transportKeyFingerprint! : undefined;
      const bytes = fault === "wrong evidence digest" ? Buffer.concat([s.evidence, Buffer.from(" ")]) : s.evidence;
      await denied(ingress.admit(s.socket, s.document(challenge, bytes, signed, s.proof(challenge, signed, {}, proofKey))));
      await denied(ingress.admit(s.socket, valid));
      s.configOnly();
    }
  );

  it.each(["unenrolled category", "raw text", "credential-shaped field"] as const)(
    "refuses explicitly signed %s without storage or KMS", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const challenge = await ingress.challenge(s.socket, scope);
      const evidence = controlWire({ schemaVersion: 1, evidence: [{
        category: fault === "unenrolled category" ? "review-summary" : "decision-summary",
        text: fault === "raw text" ? "A raw transcript is not an authored summary." :
          fault === "credential-shaped field" ? controlWire({ issue: "fixture/control#161", decision: "Fabricated decision.",
            alternatives: [], reason: ["ghp", "a".repeat(36)].join("_") }).toString("utf8")
            : controlWire({ issue: "fixture/control#161", reviewerId: "fixture-review", result: "approved", findings: [] }).toString("utf8")
      }] });
      await denied(ingress.admit(s.socket, s.document(challenge, evidence)));
      s.configOnly();
    }
  );

  it("denies an enrolled PR signer even when the controller signed the matching envelope digest", async () => {
    const s = await setup();
    const signedPublicEnvelope = s.envelope(s.prSigner.signingKeyFingerprint!);
    const ingress = s.factory({ admission: s.signAdmission({ ...s.admission, publicEnvelopeSha256: controlHash(signedPublicEnvelope) }),
      signedPublicEnvelope });
    const challenge = await ingress.challenge(s.socket, scope);
    await denied(ingress.admit(s.socket, s.document(challenge)));
    s.configOnly();
  });

  it.each(["expired submission", "stale deployment"] as const)("denies %s before returning ownership", async (fault) => {
    const s = await setup();
    const ingress = s.factory();
    const challenge = await ingress.challenge(s.socket, scope);
    if (fault === "expired submission") vi.setSystemTime(at(45));
    else s.h.setPointer({ ...s.h.f.pointer(), epoch: 5 });
    await denied(ingress.admit(s.socket, s.document(challenge)));
    s.configOnly();
  });

  it("denies an admission cancelled during the current deployment refresh", async () => {
    const s = await setup();
    const ingress = s.factory();
    const challenge = await ingress.challenge(s.socket, scope);
    const abort = new AbortController();
    s.h.setHook((phase) => {
      if (phase === "config") abort.abort();
    });
    await denied(ingress.admit(s.socket, s.document(challenge), abort.signal));
    expect(abort.signal.aborted).toBe(true);
    s.configOnly();
  });

  it.each(["originating cancellation", "original connection closure"] as const)(
    "retires and drops intake ownership on %s", async (fault) => {
      const s = await setup();
      const ingress = s.factory();
      const challenge = await ingress.challenge(s.socket, scope);
      const abort = new AbortController();
      const handle = await ingress.admit(s.socket, s.document(challenge), abort.signal);
      if (fault === "originating cancellation") abort.abort();
      else {
        const closed = once(s.socket, "close");
        s.socket.destroy();
        await closed;
      }
      const baseline = s.observations();
      expect(() => ingress.discard(s.socket, handle)).toThrow(PrivateIdentityError);
      expect(s.observations()).toEqual(baseline);
      s.configOnly();
    }
  );

  it("rejects a capture call from an otherwise established read-broker identity", async () => {
    const s = await setup("read-broker");
    const baseline = s.observations();
    expect(() => s.factory()).toThrow(PrivateIdentityError);
    expect(s.observations()).toEqual(baseline);
  });
});
