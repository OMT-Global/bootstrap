import { randomBytes } from "node:crypto";
import { Readable } from "node:stream";
import { GenerateDataKeyCommand, KMSClient, type GenerateDataKeyCommandOutput } from "@aws-sdk/client-kms";
import { describe, expect, it, vi } from "vitest";
import {
  BUNDLE_DOMAIN, CANON, decryptPrivateEnvelope, parsePrivateEnvelope, PRIVATE_PROVENANCE_LIMITS,
  type PrivateProvenanceBinding
} from "../src/private-provenance-codec.js";
import { controlHash, controlWire } from "../src/private-provenance-control.js";
import * as storageApi from "../src/private-provenance-storage.js";
import { verifyNativeCaptureCiphertext } from "../src/private-provenance-native-receipt.js";
import { disposePrivateRoleIdentity, inspectPrivateRoleCiphertext, putPrivateRoleCiphertext, type PrivateRoleIdentity } from "../src/private-provenance-identity.js";
import { prepareNativeCaptureKey } from "../src/private-provenance-native-capture-key.js";
import { verifyNativeCaptureCategoryPolicy, verifyNativeCaptureProducerCategoryPolicy } from "../src/private-provenance-native-category-policy.js";
import {
  NATIVE_ADMISSION, NATIVE_REVIEW_MARKER, NATIVE_SIGNING_ROUTE, NATIVE_STAGE, nativeCaptureAdmissionSchema, nativeDomains
} from "../src/private-provenance-native-contract.js";
import { createPublicProvenance, signPublicProvenance } from "../src/provenance.js";
import { capturedAt, intent, now, payloadHarness, privateRoleFixture, retainUntil } from "./helpers/private-provenance-aws-fixture.js";

const at = (seconds: number) => new Date(now.getTime() + seconds * 1_000).toISOString();

function fixture(options: { policy?: Uint8Array; producerCategories?: string[]; reviewerId?: string } = {}) {
  const f = privateRoleFixture("capture");
  if (options.policy) f.binding.policy.categoryPolicyId = `sha256-${controlHash(options.policy)}`;
  const producer = f.binding.principals.find((actor: { id: string; kind: string }) => actor.id === "producer" && actor.kind === "producer");
  if (options.producerCategories) producer.categoryIds = options.producerCategories;
  if (options.reviewerId !== undefined) producer.reviewerId = options.reviewerId;
  const controller = f.binding.workloads.find((worker: { purpose: string }) => worker.purpose === "controller");
  const signer = { ...controller, id: "worker-native-public-signer", purpose: "native-public-signer",
    workflowRef: controller.workflowRef.replace("/controller.yml@", "/native-public-signer.yml@"),
    signingKeyFingerprint: f.key("public-manifest"), transportKeyFingerprint: f.key("workload-transport") };
  f.binding.keys.find((entry: { fingerprint: string }) => entry.fingerprint === signer.signingKeyFingerprint).nativeStage = true;
  controller.runnerClass = "self-hosted";
  f.binding.workloads.push(signer);
  f.binding.aws.roles.push({ purpose: signer.purpose, arn: "arn:aws:iam::123456789012:role/provenance/native-public-signer",
    sessionSeconds: 900, oidcSubject: "repo:fixture/control:environment:production:job_workflow_ref:" + signer.workflowRef });
  f.binding.endpoints.push({ purpose: "native-public-signing", origin: "https://native-signing.invalid",
    route: NATIVE_SIGNING_ROUTE, tlsSpkiSha256: "c".repeat(64) });
  const reviewer = { principal: "native-reviewer", login: "fixture-review" };
  const targetPolicy = { ref: "refs/tags/v1.0.0", commit: "c".repeat(40), sha256: "d".repeat(64), canonicalization: "legacy" as const };
  f.binding.nativeStage = { contract: NATIVE_STAGE, capture: "required", controllerId: controller.id,
    signerId: signer.id, controllerDomains: [...nativeDomains], reviewer,
    targets: [{ repositoryId: "123", targetPolicy, captureProducerId: "producer",
      publisher: { workloadId: "worker-check-publisher", appId: "11", installationId: "22",
        actorId: "9", workflowId: "33", workflowSha: "1".repeat(40) } }] };

  const current = f.current();
  const { binding } = current.installed;
  const capture = binding.workloads.find((worker) => worker.purpose === "capture")!;
  const subject = { repository: "fixture/control", commitSha: "8".repeat(40) };
  const branch = "refs/heads/codex/native-capture-key";
  const runId = "gh-101-2";
  const manifest = createPublicProvenance({ runId, subject: { ...subject, ref: branch },
    execution: { workflow: NATIVE_REVIEW_MARKER, createdAt: at(-10) },
    reviewers: [{ login: reviewer.login, state: "approved" }], metadata: { policy: targetPolicy.sha256 } });
  const signedPublicEnvelope = controlWire(signPublicProvenance(manifest, {
    signedAt: at(-5), privateKey: f.privateKey(signer.signingKeyFingerprint)
  }));
  const base: PrivateProvenanceBinding = { domain: BUNDLE_DOMAIN, envelopeVersion: 1, canonicalization: CANON,
    algorithm: "aes-256-gcm", subject, runId, publicEnvelopeSha256: controlHash(signedPublicEnvelope) };
  const admission = nativeCaptureAdmissionSchema.parse({
    domain: NATIVE_ADMISSION, version: 1, canonicalization: CANON, configEpoch: binding.epoch, nativeStageContractId: NATIVE_STAGE,
    controllerId: controller.id, operationId: "6".repeat(64), operationContextSha256: "7".repeat(64), repositoryId: "123",
    subject, baseSha: "9".repeat(40), branch, controllerCommit: "1".repeat(40), controllerProjectionDigest: "1".repeat(64),
    targetPolicy, nativeCompletionSha256: "2".repeat(64), controllerRun: { id: "101", attempt: 2, workflowSha: controller.workflowSha },
    runId, issuedAt: at(0), expiresAt: at(120), admissionId: "admission-1", recipientCaptureId: capture.id, producerId: "producer",
    categoryPolicyId: binding.policy.categoryPolicyId, generator: { commit: "1".repeat(40), sourceSha256: "1".repeat(64) },
    governingIssue: { repositoryId: "123", number: 161 }, nativeReview: {
      ...reviewer, helperSha256: "c".repeat(64), model: "gpt-6.1-sol", profile: "fleet-native-sol-high-v1",
      reportSha256: "d".repeat(64), statusSha256: "e".repeat(64), execution: "distinct", githubApproval: "not-issued"
    },
    publicEnvelopeSha256: base.publicEnvelopeSha256
  });
  const source = { admission: f.signed(admission, controller.signingKeyFingerprint), signedPublicEnvelope };
  const evidence = () => controlWire({ schemaVersion: 1, evidence: [{ category: "validation-summary",
    text: controlWire({ checkId: "fabricated-check", result: "pass", passed: 1, failed: 0, revision: subject.commitSha }).toString("utf8") }] });
  return { f, current, binding, base, admission, evidence, source,
    context: { domain: BUNDLE_DOMAIN, version: "1", bindingSha256: controlHash(controlWire(base)) } };
}

describe("native capture category policy", () => {
  const entries = ["decision-summary", "review-summary", "validation-summary"];
  const grant = {
    repositoryId: "123", producerId: "producer", categoryIds: entries,
    issueRefs: ["fixture/control#161"], reviewerIds: ["fixture-reviewer"], checkIds: ["fabricated-check"]
  };
  const policyBytes = (grants = [grant]) => controlWire({
    domain: "bootstrap-private-capture-category-policy", version: 1, canonicalization: "sorted-json-v1", grants
  });
  const summary = (category: string, fields: object) => ({
    category, text: controlWire(fields).toString("utf8")
  });
  const decision = { issue: "fixture/control#161", decision: "Keep the approved target.", alternatives: [], reason: "Fixture." };
  const review = { issue: "fixture/control#161", reviewerId: "fixture-reviewer", result: "approved", findings: [] };

  it("matches every review to the authenticated producer's single enrolled reviewer ID", () => {
    const other = "fixture-other-reviewer";
    const policy = policyBytes([{ ...grant, reviewerIds: [review.reviewerId, other] }]);
    const f = fixture({ policy, producerCategories: entries, reviewerId: review.reviewerId });
    const check = (reviewerIds: string[], id = "producer") => {
      const evidence = controlWire({ schemaVersion: 1, evidence: [summary("decision-summary", decision),
        ...reviewerIds.map((reviewerId) => summary("review-summary", { ...review, reviewerId }))] });
      return verifyNativeCaptureProducerCategoryPolicy(f.current, f.source, policy, evidence, id, now);
    };
    expect(check([review.reviewerId, review.reviewerId]).categories).toEqual(["decision-summary", "review-summary"]);
    expect(() => check([review.reviewerId, other])).toThrow();
    expect(() => check([other, review.reviewerId])).toThrow();
    expect(() => check([review.reviewerId], "other-producer")).toThrow();
  });

  it("requires both reviewer enrollment and issue policy membership, while permitting ordinary summaries", () => {
    const policy = policyBytes();
    const evidence = controlWire({ schemaVersion: 1, evidence: [summary("review-summary", review)] });
    const without = fixture({ policy, producerCategories: entries });
    expect(() => verifyNativeCaptureProducerCategoryPolicy(without.current, without.source, policy, evidence, "producer", now)).toThrow();
    expect(verifyNativeCaptureCategoryPolicy(without.current, without.source, policy, evidence, now).categories).toEqual(["review-summary"]);
    const ordinary = controlWire({ schemaVersion: 1, evidence: [summary("decision-summary", decision)] });
    expect(verifyNativeCaptureProducerCategoryPolicy(without.current, without.source, policy, ordinary, "producer", now).categories)
      .toEqual(["decision-summary"]);
    const excluded = policyBytes([{ ...grant, reviewerIds: [] }]);
    const enrolled = fixture({ policy: excluded, producerCategories: entries, reviewerId: review.reviewerId });
    expect(() => verifyNativeCaptureProducerCategoryPolicy(enrolled.current, enrolled.source, excluded, evidence, "producer", now)).toThrow();
  });

  it("reports registry membership for a review summary without granting capture authority", () => {
    const policy = policyBytes();
    const f = fixture({ policy, producerCategories: entries });
    const evidence = controlWire({ schemaVersion: 1, evidence: [
      summary("review-summary", review), summary("decision-summary", decision),
      summary("validation-summary", { checkId: "fabricated-check", result: "pass", passed: 1, failed: 0, revision: f.admission.subject.commitSha })
    ] });
    const match = verifyNativeCaptureCategoryPolicy(f.current, f.source, policy, evidence, now);
    expect(match).toEqual({ categoryPolicySha256: controlHash(policy), evidenceSha256: controlHash(evidence), categories: entries });
    expect(Object.isFrozen(match)).toBe(true);
    expect(Object.isFrozen(match.categories)).toBe(true);
    expect(match.evidenceSha256).toBe(controlHash(evidence));
  });

  it("rejects substituted policy bytes, legacy policy IDs, and no matching scoped grant", () => {
    const policy = policyBytes();
    const otherPolicy = policyBytes([{ ...grant, repositoryId: "456" }]);
    const f = fixture({ policy });
    expect(() => verifyNativeCaptureCategoryPolicy(f.current, f.source, otherPolicy, f.evidence(), now)).toThrow();
    const noGrant = fixture({ policy: otherPolicy });
    expect(() => verifyNativeCaptureCategoryPolicy(noGrant.current, noGrant.source, otherPolicy, noGrant.evidence(), now)).toThrow();
    const legacy = fixture();
    expect(() => verifyNativeCaptureCategoryPolicy(legacy.current, legacy.source, policy, legacy.evidence(), now)).toThrow();
  });

  it("rejects ambiguous grants, a copied deployment, stale admission, and unenrolled categories", () => {
    const ambiguous = policyBytes([grant, grant]);
    const duplicate = fixture({ policy: ambiguous });
    expect(() => verifyNativeCaptureCategoryPolicy(duplicate.current, duplicate.source, ambiguous, duplicate.evidence(), now)).toThrow();
    const policy = policyBytes();
    const f = fixture({ policy });
    expect(() => verifyNativeCaptureCategoryPolicy({ ...f.current }, f.source, policy, f.evidence(), now)).toThrow();
    expect(() => verifyNativeCaptureCategoryPolicy(f.current, f.source, policy, f.evidence(), new Date(at(120)))).toThrow();
    const evidence = controlWire({ schemaVersion: 1, evidence: [summary("decision-summary", decision)] });
    expect(() => verifyNativeCaptureCategoryPolicy(f.current, f.source, policy, evidence, now)).toThrow();
  });

  it("intersects policy categories with enrollment and rejects noncanonical policy bytes", () => {
    const narrow = policyBytes([{ ...grant, categoryIds: ["validation-summary"] }]);
    const f = fixture({ policy: narrow, producerCategories: entries });
    const evidence = controlWire({ schemaVersion: 1, evidence: [summary("decision-summary", decision)] });
    expect(() => verifyNativeCaptureCategoryPolicy(f.current, f.source, narrow, evidence, now)).toThrow();
    const noncanonical = Buffer.concat([policyBytes(), Buffer.from("\n")]);
    const invalid = fixture({ policy: noncanonical, producerCategories: entries });
    expect(() => verifyNativeCaptureCategoryPolicy(invalid.current, invalid.source, noncanonical, evidence, now)).toThrow();
  });

  it.each(["issue", "reviewer", "check", "revision"] as const)("rejects an unapproved summary %s", (kind) => {
    const policy = policyBytes();
    const f = fixture({ policy, producerCategories: entries });
    const bad = {
      issue: summary("decision-summary", { ...decision, issue: "fixture/control#999" }),
      reviewer: summary("review-summary", { ...review, reviewerId: "unapproved-reviewer" }),
      check: summary("validation-summary", { checkId: "unapproved-check", result: "pass", passed: 1, failed: 0, revision: f.admission.subject.commitSha }),
      revision: summary("validation-summary", { checkId: "fabricated-check", result: "pass", passed: 1, failed: 0, revision: "e".repeat(40) })
    };
    const evidence = controlWire({ schemaVersion: 1, evidence: [bad[kind]] });
    expect(() => verifyNativeCaptureCategoryPolicy(f.current, f.source, policy, evidence, now)).toThrow();
  });
});

function fakeResponse(keyId: string, edits: Partial<GenerateDataKeyCommandOutput> = {}) {
  return { $metadata: { httpStatusCode: 200, attempts: 1 }, KeyId: keyId,
    Plaintext: new Uint8Array(32).fill(0xab), CiphertextBlob: new Uint8Array(48).fill(0xcd), ...edits };
}

function expectScrubbed(response: GenerateDataKeyCommandOutput, evidence: Buffer) {
  if (response.Plaintext) expect(Buffer.from(response.Plaintext)).toEqual(Buffer.alloc(response.Plaintext.length));
  if (response.CiphertextBlob) expect(Buffer.from(response.CiphertextBlob)).toEqual(Buffer.alloc(response.CiphertextBlob.length));
  expect(evidence).toEqual(Buffer.alloc(evidence.length));
}

type FabricatedRequest = {
  hostname: string; method: string; path: string; protocol: string; headers: Record<string, string>; body: string
};

describe("native capture client key plan", () => {
  it("issues one tightly scoped SDK command and seals interoperable ciphertext without exposing plaintext", async () => {
    const f = fixture();
    const { clientArn, serviceArn } = f.binding.aws.keys;
    const plan = prepareNativeCaptureKey(f.current, f.source, now);
    expect(Object.isFrozen(plan)).toBe(true);
    expect(Reflect.ownKeys(plan).sort()).toEqual(["seal", "sessionPolicy", "takeRequest"]);
    expect(JSON.parse(plan.sessionPolicy)).toEqual({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "kms:GenerateDataKey", Resource: clientArn,
      Condition: { StringEquals: { "kms:CallerAccount": f.binding.aws.accountId, "kms:EncryptionContext:domain": f.context.domain,
        "kms:EncryptionContext:version": f.context.version, "kms:EncryptionContext:bindingSha256": f.context.bindingSha256 },
      "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": ["domain", "version", "bindingSha256"] } }
    }] });
    expect(plan.sessionPolicy).not.toContain(serviceArn);
    const command = plan.takeRequest(now);
    expect(command).toBeInstanceOf(GenerateDataKeyCommand);
    expect(Object.isFrozen(command.input)).toBe(true);
    expect(Object.isFrozen(command.input.EncryptionContext)).toBe(true);
    const replacementInput = { ...command.input, KeyId: serviceArn };
    expect(Reflect.set(command, "input", replacementInput)).toBe(false);
    expect(Reflect.defineProperty(command, "input", { value: replacementInput })).toBe(false);
    expect(() => plan.takeRequest(now)).toThrow();

    // The SDK runs its real serialization and parsing against these fabricated credentials and response bytes.
    const key = randomBytes(32);
    const wrapped = randomBytes(48);
    const evidence = f.evidence();
    const original = Buffer.from(evidence);
    const handle = vi.fn(async (_request: FabricatedRequest) => ({ response: {
      statusCode: 200, headers: { "content-type": "application/x-amz-json-1.1" },
      body: Readable.from([Buffer.from(JSON.stringify({ KeyId: clientArn, Plaintext: key.toString("base64"),
        CiphertextBlob: wrapped.toString("base64") }))])
    } }));
    const client = new KMSClient({
      region: f.binding.aws.region, endpoint: "https://kms.us-east-2.amazonaws.com",
      maxAttempts: 1, credentials: { accessKeyId: "fabricated", secretAccessKey: "fabricated" },
      requestHandler: { handle, destroy() {} }
    });
    try {
      const response = await client.send(command);
      expect(handle).toHaveBeenCalledTimes(1);
      const [wire] = handle.mock.calls[0]!;
      expect(wire).toMatchObject({ hostname: "kms.us-east-2.amazonaws.com", method: "POST", path: "/", protocol: "https:" });
      expect(wire.headers["x-amz-target"]).toBe("TrentService.GenerateDataKey");
      expect(JSON.parse(wire.body)).toEqual({ KeyId: clientArn, KeySpec: "AES_256", EncryptionContext: f.context });
      expect(response.$metadata.attempts).toBe(1);
      expect(Buffer.from(response.Plaintext!)).toEqual(key);
      const sealed = plan.seal(response, evidence, now);
      expectScrubbed(response, evidence);
      const expected = { base: f.base, kmsKeyArn: clientArn, ciphertextEnvelopeSha256: controlHash(sealed) };
      expect(parsePrivateEnvelope(sealed, expected).wrappedKey).toBe(wrapped.toString("base64"));
      expect(sealed.toString("utf8")).not.toContain(key.toString("base64"));
      expect(sealed.toString("utf8")).not.toContain("fabricated-check");
      const plaintext = decryptPrivateEnvelope(sealed, expected, key);
      try { expect(plaintext).toEqual(original); }
      finally { plaintext.fill(0); }

      const repeatedResponse = fakeResponse(clientArn);
      const repeatedEvidence = f.evidence();
      expect(() => plan.seal(repeatedResponse, repeatedEvidence, now)).toThrow();
      expectScrubbed(repeatedResponse, repeatedEvidence);
    } finally {
      client.destroy();
      key.fill(0);
      original.fill(0);
    }
  });

  it("rejects a different authority role, a structural deployment copy and either substituted signed source", () => {
    const f = fixture();
    const verifier = f.f.current(f.f.pointer(), f.f.installFor("ciphertext-verifier"));
    expect(() => prepareNativeCaptureKey(verifier, f.source, now)).toThrow();
    expect(() => prepareNativeCaptureKey({ ...f.current }, f.source, now)).toThrow();
    expect(() => prepareNativeCaptureKey(f.current, { ...f.source, admission: Buffer.from("{}") }, now)).toThrow();
    expect(() => prepareNativeCaptureKey(f.current, { ...f.source, signedPublicEnvelope: Buffer.from("{}") }, now)).toThrow();
    const controller = f.binding.workloads.find(({ purpose }) => purpose === "controller")!;
    const other = f.f.signed({ ...f.admission, publicEnvelopeSha256: "f".repeat(64) }, controller.signingKeyFingerprint!);
    expect(() => prepareNativeCaptureKey(f.current, { ...f.source, admission: other }, now)).toThrow();
  });

  it.each([
    ["service ARN", (serviceArn: string) => ({ KeyId: serviceArn })],
    ["HTTP status", () => ({ $metadata: { httpStatusCode: 206, attempts: 1 } })],
    ["repeated SDK send", () => ({ $metadata: { httpStatusCode: 200, attempts: 2 } })],
    ["recipient ciphertext", () => ({ CiphertextForRecipient: new Uint8Array([1]) })],
    ["short plaintext key", () => ({ Plaintext: new Uint8Array(31).fill(0xab) })],
    ["oversized wrapped key", () => ({ CiphertextBlob: new Uint8Array(PRIVATE_PROVENANCE_LIMITS.wrappedKey + 1).fill(0xcd) })]
  ] as const)("denies %s and wipes the supplied plaintext buffers", (_fault, changes) => {
    const f = fixture();
    const { clientArn, serviceArn } = f.binding.aws.keys;
    const plan = prepareNativeCaptureKey(f.current, f.source, now);
    expect(plan.takeRequest(now)).toBeInstanceOf(GenerateDataKeyCommand);
    const response = fakeResponse(clientArn, changes(serviceArn));
    const evidence = f.evidence();
    expect(() => plan.seal(response, evidence, now)).toThrow();
    expectScrubbed(response, evidence);

    const replacement = fakeResponse(clientArn);
    const laterEvidence = f.evidence();
    expect(() => plan.seal(replacement, laterEvidence, now)).toThrow();
    expectScrubbed(replacement, laterEvidence);
  });

  it.each(["overlapping key", "overlapping evidence", "copied key", "copied evidence"] as const)(
    "rejects a wrapped key containing %s and scrubs all supplied arrays", (fault) => {
      const f = fixture();
      const plan = prepareNativeCaptureKey(f.current, f.source, now);
      expect(plan.takeRequest(now)).toBeInstanceOf(GenerateDataKeyCommand);
      const keyStorage = new Uint8Array(48).fill(0xab);
      const key = keyStorage.subarray(0, 32);
      const originalEvidence = f.evidence();
      const evidenceStorage = Buffer.concat([originalEvidence, Buffer.alloc(16, 0xef)]);
      const evidence = evidenceStorage.subarray(0, originalEvidence.length);
      let wrapped: Uint8Array;
      if (fault === "overlapping key") wrapped = keyStorage.subarray(16);
      else if (fault === "overlapping evidence") wrapped = evidenceStorage.subarray(evidence.length - 16);
      else if (fault === "copied key") wrapped = Uint8Array.from(key);
      else wrapped = Uint8Array.from(evidence);

      const response = fakeResponse(f.binding.aws.keys.clientArn, { Plaintext: key, CiphertextBlob: wrapped });
      expect(() => plan.seal(response, evidence, now)).toThrow();
      expectScrubbed(response, evidence);
    }
  );

  it.each(["without taking the request", "after cancellation", "after admission expiry", "after wall-clock rollback"] as const)(
    "denies and scrubs a response %s", (outcome) => {
      const f = fixture();
      const signal = new AbortController();
      const plan = prepareNativeCaptureKey(f.current, f.source, now);
      if (outcome !== "without taking the request") {
        plan.takeRequest(outcome === "after wall-clock rollback" ? new Date(at(1)) : now, signal.signal);
      }
      if (outcome === "after cancellation") signal.abort();
      const time = outcome === "after admission expiry" ? new Date(f.admission.expiresAt) : now;
      const response = fakeResponse(f.binding.aws.keys.clientArn);
      const evidence = f.evidence();
      expect(() => plan.seal(response, evidence, time, signal.signal)).toThrow();
      expectScrubbed(response, evidence);
    }
  );
});

describe("capture seal to independent retained ciphertext verification with a fabricated provider", () => {
  it.each(["confirmed", "uncertain"] as const)("performs a single capture PUT and verifies only a %s result", async (outcome) => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(now);
    const identities: PrivateRoleIdentity[] = [];
    try {
      const f = fixture();
      const plan = prepareNativeCaptureKey(f.current, f.source, now);
      const { keys, roles, buckets } = f.binding.aws;
      const command = plan.takeRequest(now);
      expect(command.input).toEqual({ KeyId: keys.clientArn, KeySpec: "AES_256", EncryptionContext: f.context });
      const evidence = f.evidence();
      const keyWire = vi.fn(async (req: FabricatedRequest) => {
        expect(req.hostname).toBe("kms.us-east-2.amazonaws.com");
        expect(req.headers["x-amz-target"]).toBe("TrentService.GenerateDataKey");
        expect(JSON.parse(req.body)).toEqual(command.input);
        const response = { KeyId: keys.clientArn, Plaintext: Buffer.alloc(32, 0xab).toString("base64"),
          CiphertextBlob: Buffer.alloc(48, 0xcd).toString("base64") };
        return { response: { statusCode: 200, headers: { "content-type": "application/x-amz-json-1.1" },
          body: Readable.from([Buffer.from(JSON.stringify(response))]) } };
      });
      const kms = new KMSClient({ region: "us-east-2", endpoint: "https://kms.us-east-2.amazonaws.com", maxAttempts: 1,
        credentials: { accessKeyId: "fabricated", secretAccessKey: "fabricated" }, requestHandler: { handle: keyWire, destroy() {} } });
      let kmsResult: GenerateDataKeyCommandOutput;
      try { kmsResult = await kms.send(command); } finally { kms.destroy(); }
      expect(keyWire).toHaveBeenCalledTimes(1);
      const bytes = plan.seal(kmsResult, evidence, now);
      expectScrubbed(kmsResult, evidence);
      expect(bytes.toString()).not.toContain("fabricated-check");
      let syncedBytes: Buffer | undefined;
      const capture = await payloadHarness("capture", (phase, _value, command) => {
        if (phase !== "put") return;
        expect(syncedBytes).toBeUndefined();
        expect(command.input).toMatchObject({
          Bucket: buckets.payload, IfNoneMatch: "*", ObjectLockMode: "GOVERNANCE",
          ObjectLockRetainUntilDate: new Date(retainUntil), SSEKMSKeyId: keys.serviceArn
        });
        syncedBytes = Buffer.from(command.input.Body);
        if (outcome === "uncertain") throw new Error("Fabricated lost response after storing complete ciphertext");
      }, undefined, f.f);
      const captureIdentity = await capture.start();
      identities.push(captureIdentity);
      expect(f.current.installed.bindingSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(capture.installed.bindingSha256).toBe(f.current.installed.bindingSha256);
      let enteredVerifier = false;
      const run = async () => {
        const location = await putPrivateRoleCiphertext(captureIdentity, bytes, intent);
        expect(syncedBytes).toEqual(bytes);
        expect(location).toEqual(capture.storage);
        await expect(inspectPrivateRoleCiphertext(captureIdentity, location, capturedAt)).rejects.toThrow();
        expect(capture.payloadCalls()).toHaveLength(1);
        enteredVerifier = true;
        const reader = await payloadHarness("ciphertext-verifier", undefined, undefined, f.f);
        expect(reader.installed.bindingSha256).toBe(capture.installed.bindingSha256);
        expect(reader.installed.localWorkloadId).not.toBe(capture.installed.localWorkloadId);
        const verifierIdentity = await reader.start();
        identities.push(verifierIdentity);
        reader.setBytes(syncedBytes!);
        // Observe the tuple read by the real role adapter before its public API drops the bytes.
        const original = storageApi.createPrivateCiphertextVerifier;
        type Readback = Awaited<ReturnType<ReturnType<typeof original>["read"]>>;
        const tuples: Readback[] = [];
        vi.spyOn(storageApi, "createPrivateCiphertextVerifier").mockImplementation((configuration, transport) => {
          const actual = original(configuration, transport);
          return { ...actual, read: async (locator) => {
            const tuple = await actual.read(locator);
            tuples.push(tuple);
            return tuple;
          } };
        });
        const inspection = await inspectPrivateRoleCiphertext(verifierIdentity, location, capturedAt);
        expect(tuples).toHaveLength(1);
        expect(tuples[0]!.bytes).toEqual(bytes);
        expect(tuples[0]!.inspection).toBe(inspection);
        const checked = verifyNativeCaptureCiphertext(f.admission, { storage: location, capturedAt, ciphertextEnvelopeSha256: controlHash(bytes),
          contentLength: bytes.byteLength }, tuples[0]!, {
          clientKeyArn: keys.clientArn, serviceKeyArn: keys.serviceArn, retentionPolicyId: f.binding.policy.retentionPolicyId
        }, now);
        expect(checked).toMatchObject({ storage: location, ciphertextEnvelopeSha256: controlHash(syncedBytes!),
          contentLength: bytes.byteLength, retention: { mode: "GOVERNANCE", retainUntil } });
        expect(reader.payloadCalls().map(({ kind, input }) => [kind, input.Key, input.VersionId])).toEqual([
          ["GetObjectCommand", location.key, location.versionId], ["GetObjectRetentionCommand", location.key, location.versionId]
        ]);
        expect(reader.stsCalls.at(-1)!.input.RoleArn).toBe(roles.find((role) => role.purpose === "ciphertext-verifier")!.arn);
      };
      if (outcome === "uncertain") {
        await expect(run()).rejects.toThrow("Private provenance identity unavailable or invalid.");
        expect(enteredVerifier).toBe(false);
      } else {
        await run();
        expect(enteredVerifier).toBe(true);
      }
      expect(capture.payloadCalls().map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
      expect(capture.stsCalls.at(-1)!.input.RoleArn).toBe(roles.find((role) => role.purpose === "capture")!.arn);
      expect(syncedBytes).toEqual(bytes);
      expect(() => plan.takeRequest(now)).toThrow();
    } finally {
      for (const identity of identities.reverse()) disposePrivateRoleIdentity(identity);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
      vi.useRealTimers();
    }
  });
});
