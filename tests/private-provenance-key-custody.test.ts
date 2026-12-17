import { createHash, createPrivateKey } from "node:crypto";
import { Readable } from "node:stream";
import { KMSClient } from "@aws-sdk/client-kms";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controlWire } from "../src/private-provenance-control.js";
import { disposePrivateRoleIdentity, queuePrivateRolePublicProvenance, signPrivateRolePublicProvenance,
  verifyPrivateRolePublicArtifactContents, verifyPrivateRoleUniquePullRequestArtifactContents } from "../src/private-provenance-identity.js";
import { generateProvenanceSigningKeyPair, signPublicProvenance, verifySignedPublicProvenance,
  type SignedPublicProvenance } from "../src/provenance.js";
import { makePublicArtifactZip } from "./helpers/public-provenance-artifact-zip.js";
import { now, payloadHarness, type Hook } from "./helpers/private-provenance-aws-fixture.js";

const subject = { repository: "fixture/control", commitSha: "c".repeat(40), pullRequest: 44 };
const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
const ciphertext = Buffer.alloc(128, 11);
const wrappedVersion = "fixture-custody-version";
const marker = "private-operation-diagnostic-must-not-escape";
const deny = (promise: Promise<unknown>) =>
  expect(promise).rejects.toThrow(/^Private provenance identity unavailable or invalid\.$/);
const toDer = (privateKey: ReturnType<typeof generateProvenanceSigningKeyPair>["privateKey"]) =>
  createPrivateKey({ key: privateKey, format: "jwk" }).export({ format: "der", type: "pkcs8" });
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(now); });
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); vi.useRealTimers(); });

async function signerHarness(options: { hook?: Hook; noCustody?: boolean; wrongRole?: boolean;
  alterKey?: (key: any, fixture: any) => void } = {}) {
  const target = { id: 123, full_name: "fixture/control", private: false, node_id: "fixture-repository", owner: { id: 456 } };
  const headRepository = { id: "fixture-fork", nameWithOwner: "fixture/fork", isPrivate: false };
  const pr = { id: 444, number: 44, state: "open", draft: false, node_id: "fixture-pr",
    base: { repo: target, ref: "main", sha: "d".repeat(40) },
    head: { repo: { id: 789, private: false, node_id: headRepository.id, full_name: headRepository.nameWithOwner },
      ref: "release/v1.2.3+build.4", sha: subject.commitSha } };
  const queriedPr = { id: "fixture-pr", number: 44, headRefOid: subject.commitSha, headRepository,
    headRefName: "release/v1.2.3+build.4", baseRefOid: "d".repeat(40), baseRefName: "main", state: "OPEN", isDraft: false,
    author: { id: "fixture-author", login: "fixture-author" }, reviewDecision: "APPROVED",
    latestOpinionatedReviews: { totalCount: 1, nodes: [{ id: "fixture-review",
      author: { id: "fixture-reviewer", login: "fixture-reviewer" }, commit: { oid: subject.commitSha },
      state: "APPROVED", submittedAt: "2026-11-15T00:59:00Z" }], pageInfo: { hasNextPage: false, endCursor: null } } };
  const gql = { data: { repository: { id: target.node_id, nameWithOwner: subject.repository,
    isPrivate: false, pullRequest: queriedPr } } };
  let fingerprint = ""; let secret: Buffer | undefined; let enrolledPublicKey;
  const h = await payloadHarness(options.wrongRole ? "ciphertext-verifier" : "public-signer", async (phase, value, command) => {
    if (phase === "pull") value = structuredClone(pr);
    if (phase === "graphql") value = structuredClone(gql);
    if (phase === "get" && command.input.Bucket === "fabricated-custody") {
      phase = "custody";
      value = { ...value, VersionId: command.input.VersionId, Body: Readable.from([ciphertext]), ContentLength: ciphertext.length,
        ChecksumSHA256: sha256(ciphertext).toString("base64") };
    }
    return await options.hook?.(phase, value, command) ?? value;
  }, (f) => {
    fingerprint = f.binding.workloads.find((worker: any) => worker.purpose === "public-signer").signingKeyFingerprint;
    const key = f.binding.keys.find((entry: any) => entry.fingerprint === fingerprint);
    if (!options.noCustody) key.custody = { versionId: wrappedVersion, ciphertextSha256: sha256(ciphertext).toString("hex") };
    options.alterKey?.(key, f);
    const pair = f.testKeyPair(fingerprint);
    secret = toDer(pair.privateKey);
    enrolledPublicKey = pair.publicKey;
  });
  const kms = vi.spyOn(KMSClient.prototype, "send").mockImplementation(async function(this: KMSClient, command: any) {
    expect(await this.config.credentials()).toMatchObject({ accessKeyId: "fabricated-access-2" });
    expect(await this.config.maxAttempts()).toBe(1);
    const response = { $metadata: { httpStatusCode: 200 }, EncryptionAlgorithm: "SYMMETRIC_DEFAULT",
      KeyId: h.f.binding.aws.keys.custodyArn, Plaintext: secret! };
    return await options.hook?.("kms", response, command) ?? response;
  } as any);
  return { ...h, kms, fingerprint, secret: secret!, publicKey: enrolledPublicKey!, queriedPr, pr };
}

describe("enrolled public provenance signing custody", () => {
  it("signs current native review lineage with only the configured exact version and KMS context", async () => {
    const h = await signerHarness();
    const identity = await h.start();
    vi.stubEnv("GH_TOKEN", "fabricated-unrelated-token");
    const bytes = await signPrivateRolePublicProvenance(identity, subject);
    const envelope = JSON.parse(bytes.toString("utf8"));
    expect(bytes).toEqual(controlWire(envelope));
    expect(verifySignedPublicProvenance(envelope, { trustedPublicKeys: [h.publicKey], expectedSubject: subject })).toMatchObject({
      runId: "gh-100-2", subject: { repository: subject.repository, commitSha: subject.commitSha, ref: "refs/pull/44/head" },
      reviewers: [{ login: "fixture-reviewer", state: "approved" }]
    });
    const key = `keys/semantic/v1/4/${h.fingerprint}.pkcs8.kms`;
    expect(h.s3Calls.filter((call) => call.input.Bucket === "fabricated-custody").map((call) => call.input)).toEqual([{
      Bucket: "fabricated-custody", Key: key, VersionId: wrappedVersion, ExpectedBucketOwner: "123456789012", ChecksumMode: "ENABLED"
    }]);
    const context = { ownerId: "worker-public-signer", purpose: "public-manifest", fingerprint: h.fingerprint, configEpoch: "4" };
    expect(h.kms).toHaveBeenCalledTimes(1);
    const command = h.kms.mock.calls[0]?.[0] as { input: unknown } | undefined;
    expect(command?.input).toEqual({
      CiphertextBlob: ciphertext, KeyId: h.f.binding.aws.keys.custodyArn, EncryptionAlgorithm: "SYMMETRIC_DEFAULT", EncryptionContext: context
    });
    expect(h.secret.every((byte) => byte === 0)).toBe(true);
    expect(h.stsCalls).toHaveLength(2);
    const policy = JSON.parse(h.stsCalls[1].input.Policy);
    expect(Buffer.byteLength(h.stsCalls[1].input.Policy)).toBeLessThanOrEqual(2048);
    expect(policy.Statement).toContainEqual({ Effect: "Allow", Action: "s3:GetObjectVersion",
      Resource: `arn:aws:s3:::fabricated-custody/${key}`, Condition: { StringEquals: { "s3:VersionId": wrappedVersion } } });
    const decrypt = policy.Statement.find((statement: any) => statement.Resource === h.f.binding.aws.keys.custodyArn);
    expect(decrypt).toMatchObject({ Action: "kms:Decrypt", Condition: { StringEquals: {
      "kms:EncryptionContext:ownerId": context.ownerId, "kms:EncryptionContext:fingerprint": context.fingerprint,
      "kms:EncryptionContext:purpose": context.purpose, "kms:EncryptionContext:configEpoch": context.configEpoch
    }, "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": expect.arrayContaining(Object.keys(context)) } } });
    expect(JSON.stringify(policy)).not.toMatch(/ListBucket|PutObject|Delete|GenerateDataKey/);
    const reviewFetches = h.fetchCalls.filter(({ url }) => url === "https://api.github.com/graphql");
    expect(reviewFetches.length).toBeGreaterThanOrEqual(4);
    for (const { init } of reviewFetches) expect(init).toMatchObject({
      method: "POST", redirect: "error", headers: { authorization: "Bearer fabricated-github-token" }
    });
    disposePrivateRoleIdentity(identity);
  });

  it.each([{ noCustody: true }, { wrongRole: true }])("denies unbound custody or a different enrolled role (%o)", async (options) => {
    const h = await signerHarness(options); const identity = await h.start();
    await deny(signPrivateRolePublicProvenance(identity, subject));
    expect(h.stsCalls).toHaveLength(1); expect(h.kms).not.toHaveBeenCalled();
  });

  it("acquires an exact custody lease with the maximum enrolled identity and object version lengths", async () => {
    const longId = "w".repeat(128);
    const longVersion = "V".repeat(256);
    const h = await signerHarness({ alterKey: (key, f) => {
      key.custody.versionId = longVersion;
      f.binding.workloads.find((worker: any) => worker.purpose === "public-signer").id = longId;
      f.bootstrap.workloadId = longId;
    } });
    expect(await signPrivateRolePublicProvenance(await h.start(), subject)).toBeInstanceOf(Buffer);
    expect(h.stsCalls).toHaveLength(2);
    expect(Buffer.byteLength(h.stsCalls[1].input.Policy)).toBeLessThanOrEqual(2048);
  });

  it("denies a copied handle and an input with caller-selected key metadata", async () => {
    const h = await signerHarness(); const identity = await h.start();
    await deny(signPrivateRolePublicProvenance({ ...identity }, subject));
    const extra = { ...subject, versionId: "different-version" };
    await deny(signPrivateRolePublicProvenance(identity, extra));
    expect(h.stsCalls).toHaveLength(1); expect(h.kms).not.toHaveBeenCalled();
  });

  it.each([
    ["changed version", { VersionId: "different-version" }],
    ["wrong service key", { SSEKMSKeyId: "different-service-key" }],
    ["partial response", { ContentRange: "bytes 0-127/128" }],
    ["missing full checksum", { ChecksumType: undefined }],
    ["unexpected bucket key", { BucketKeyEnabled: true }],
    ["oversized object", { ContentLength: 6145 }]
  ])("rejects %s before unwrapping", async (_name, changes) => {
    const h = await signerHarness({ hook: (phase, value) => phase === "custody" ? { ...value, ...changes } : value });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.kms).not.toHaveBeenCalled();
  });

  it("rejects a self-consistent provider checksum if the signed custody digest differs", async () => {
    const h = await signerHarness({ alterKey: (key) => { key.custody.ciphertextSha256 = "0".repeat(64); } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject)); expect(h.kms).not.toHaveBeenCalled();
  });

  it("rejects another Ed25519 key and wipes the returned plaintext bytes", async () => {
    const wrong = toDer(generateProvenanceSigningKeyPair().privateKey);
    const h = await signerHarness({ hook: (phase, value) => phase === "kms" ? { ...value, Plaintext: wrong } : value });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(wrong.every((byte) => byte === 0)).toBe(true);
  });

  it("never returns a signature when identity expires during decrypt", async () => {
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "kms") vi.setSystemTime(new Date(now.getTime() + 301_000));
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.secret.every((byte) => byte === 0)).toBe(true);
  });

  it("clears unwrap output and rejects an active pointer changed during decrypt", async () => {
    let h: Awaited<ReturnType<typeof signerHarness>>;
    h = await signerHarness({ hook: (phase, value) => {
      if (phase === "kms") h.setPointer({ ...h.f.pointer(), epoch: 5 });
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.kms).toHaveBeenCalledTimes(1);
    expect(h.secret.every((byte) => byte === 0)).toBe(true);
  });

  it("rejects a canonical AWS response naming the wrong custody key", async () => {
    const h = await signerHarness({ hook: (phase, value) => phase === "kms" ? { ...value, KeyId: "other-key" } : value });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.secret.every((byte) => byte === 0)).toBe(true);
  });

  it("rejects an authenticated review set if the head repository does not match the PR observation", async () => {
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "graphql") value.data.repository.pullRequest.headRepository.id = "other-fork";
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.stsCalls).toHaveLength(1); expect(h.kms).not.toHaveBeenCalled();
  });

  it("rejects a PR retargeted while an otherwise stable review lookup is in progress", async () => {
    let observations = 0;
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "pull" && ++observations === 2) value.base.ref = "different";
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.stsCalls).toHaveLength(1); expect(h.kms).not.toHaveBeenCalled();
  });

  it.each(["base-ref", "head-ref"] as const)(
    "rejects a stale %s before accepting otherwise stable PR reviews", async (moved) => {
      let reviewed = false;
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase === "graphql") reviewed = true;
        if (phase === moved) value.object.sha = "e".repeat(40);
        return value;
      } });
      await deny(signPrivateRolePublicProvenance(await h.start(), subject));
      expect(reviewed).toBe(false);
      expect(h.kms).not.toHaveBeenCalled();
    }
  );

  it.each(["base-ref", "head-ref"] as const)(
    "rejects a %s that moves while the PR and reviews remain unchanged", async (moved) => {
      let reviewed = false;
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase === "graphql") reviewed = true;
        if (reviewed && phase === moved) value.object.sha = "e".repeat(40);
        return value;
      } });
      await deny(signPrivateRolePublicProvenance(await h.start(), subject));
      expect(reviewed).toBe(true);
      expect(h.kms).not.toHaveBeenCalled();
    }
  );

  it.each(["numeric id", "repository name"] as const)(
    "rejects a fork whose live %s differs from the PR", async (mismatch) => {
      let checked = false;
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase === "head-repo") {
          checked = true;
          if (mismatch === "numeric id") value.id = 790;
          else value.full_name = "fixture/different";
        }
        return value;
      } });
      await deny(signPrivateRolePublicProvenance(await h.start(), subject));
      expect(checked).toBe(true);
      expect(h.kms).not.toHaveBeenCalled();
    }
  );

  it("withholds a signature if GitHub replaces a review ID while preserving its login and state", async () => {
    let signed = false;
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "kms") signed = true;
      if (phase === "graphql" && signed) value.data.repository.pullRequest.latestOpinionatedReviews.nodes[0].id = "replaced";
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.kms).toHaveBeenCalledTimes(1);
  });

  it("denies provider failures without leaking details or retrying", async () => {
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "kms") throw new Error(marker);
      return value;
    } });
    await deny(signPrivateRolePublicProvenance(await h.start(), subject));
    expect(h.kms).toHaveBeenCalledTimes(1);
  });
});

describe("PR public signer queue", () => {
  const queueVersion = "fixture/public+queue-\"version";
  const evidenceCalls = (h: Awaited<ReturnType<typeof signerHarness>>) =>
    h.s3Calls.filter(({ input }) => input.Bucket === "fabricated-evidence");

  it("stops before queueing when a current opinion requests changes despite aggregate approval", async () => {
    const h = await signerHarness();
    const opinions = h.queriedPr.latestOpinionatedReviews;
    opinions.nodes.push({ ...opinions.nodes[0]!, id: "another-review", state: "CHANGES_REQUESTED",
      author: { id: "another-reviewer", login: "second-reviewer" } });
    opinions.totalCount++;
    await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
    expect(h.kms).not.toHaveBeenCalled();
    expect(evidenceCalls(h)).toEqual([]);
  });

  it.each(["base commit", "base branch", "head branch", "head repository", "closed", "draft"])(
    "denies a review response for a different PR slot: %s", async (change) => {
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase !== "graphql") return value;
        const pr = value.data.repository.pullRequest;
        if (change === "base commit") pr.baseRefOid = "e".repeat(40);
        if (change === "base branch") pr.baseRefName = "other";
        if (change === "head branch") pr.headRefName = "other";
        if (change === "head repository") pr.headRepository.nameWithOwner = "fixture/other";
        if (change === "closed") pr.state = "CLOSED";
        if (change === "draft") pr.isDraft = true;
        return value;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
      expect(h.kms).not.toHaveBeenCalled();
      expect(evidenceCalls(h)).toEqual([]);
    });

  it.each(["missing date", "stale date", "cached", "wrong endpoint"])(
    "denies a nonfresh review response: %s", async (change) => {
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase !== "graphql") return value;
        const headers: Record<string, string> = {};
        if (change !== "missing date") headers.date = new Date(now.getTime() - (change === "stale date" ? 3_600_000 : 0)).toUTCString();
        if (change === "cached") headers.age = "1";
        const response = new Response(JSON.stringify(value), { status: 200, headers });
        Object.defineProperty(response, "url", { value: change === "wrong endpoint" ? "https://example.invalid/graphql" : "https://api.github.com/graphql" });
        return response;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
      expect(h.kms).not.toHaveBeenCalled();
      expect(evidenceCalls(h)).toEqual([]);
    });

  it("conditionally writes only the exact signed canonical envelope and returns the acknowledged version", async () => {
    const h = await signerHarness({ hook: (phase, value) => phase === "put" ? { ...value, VersionId: queueVersion } : value });
    const identity = await h.start();
    const result = await queuePrivateRolePublicProvenance(identity, subject);
    const [write] = evidenceCalls(h);
    expect(evidenceCalls(h)).toHaveLength(1);
    const bytes = write!.input.Body as Buffer;
    const digest = sha256(bytes);
    const envelope = JSON.parse(bytes.toString("utf8"));
    expect(bytes).toEqual(controlWire(envelope));
    expect(verifySignedPublicProvenance(envelope, { trustedPublicKeys: [h.publicKey], expectedSubject: subject })).toMatchObject({
      runId: "gh-100-2", subject: { repository: subject.repository, commitSha: subject.commitSha, ref: "refs/pull/44/head" },
      reviewers: [{ login: "fixture-reviewer", state: "approved" }]
    });
    const key = `public-ready/${digest.toString("hex")}.json`;
    expect(write!.kind).toBe("PutObjectCommand");
    expect(write!.input).toEqual({
      Bucket: "fabricated-evidence", Key: key, ExpectedBucketOwner: "123456789012", Body: bytes,
      ContentLength: bytes.length, ContentType: "application/json", ChecksumAlgorithm: "SHA256", ChecksumSHA256: digest.toString("base64"),
      IfNoneMatch: "*", ServerSideEncryption: "aws:kms", SSEKMSKeyId: h.f.binding.aws.keys.serviceArn, BucketKeyEnabled: false
    });
    expect(await write!.config.maxAttempts()).toBe(1);
    expect(write!.config.followRegionRedirects).toBe(false);
    expect(h.stsCalls).toHaveLength(3);
    const grant = h.stsCalls[2]!.input;
    expect(grant.RoleArn).toBe("arn:aws:iam::123456789012:role/provenance/public-signer");
    const resource = `arn:aws:s3:::fabricated-evidence/${key}`;
    expect(JSON.parse(grant.Policy)).toEqual({ Version: "2012-10-17", Statement: [
      { Effect: "Allow", Action: "s3:PutObject", Resource: resource, Condition: { StringEquals: {
        "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms",
        "s3:x-amz-server-side-encryption-aws-kms-key-id": h.f.binding.aws.keys.serviceArn
      } } },
      { Effect: "Allow", Action: "kms:GenerateDataKey", Resource: h.f.binding.aws.keys.serviceArn, Condition: { StringEquals: {
        "kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:CallerAccount": "123456789012", "kms:EncryptionContext:aws:s3:arn": resource
      } } }
    ] });
    expect(result).toEqual({ ...subject, baseSha: h.pr.base.sha, runId: "gh-100-2", envelopeSha256: digest.toString("hex"), versionId: queueVersion });
    expect(Object.isFrozen(result)).toBe(true);
    expect(h.fetchCalls.filter(({ url }) => url === "https://api.github.com/graphql").length).toBeGreaterThanOrEqual(6);
    disposePrivateRoleIdentity(identity);
  });

  it("rejects a copied identity, a different role and additional body inputs before taking custody", async () => {
    const h = await signerHarness({ wrongRole: true });
    const identity = await h.start();
    await deny(queuePrivateRolePublicProvenance(identity, subject));
    await deny(queuePrivateRolePublicProvenance({ ...identity }, subject));
    expect(h.stsCalls).toHaveLength(1);
    expect(h.kms).not.toHaveBeenCalled();
    expect(evidenceCalls(h)).toEqual([]);
    const eligible = await signerHarness();
    const extra = { ...subject, envelope: "caller-supplied", bucket: "caller-selected" };
    await deny(queuePrivateRolePublicProvenance(await eligible.start(), extra));
    expect(eligible.stsCalls).toHaveLength(1);
    expect(evidenceCalls(eligible)).toEqual([]);
  });

  it.each([
    ["unenrolled repository", { ...subject, repository: "fixture/unlisted" }],
    ["different expected commit", { ...subject, commitSha: "e".repeat(40) }],
    ["different pull request", { ...subject, pullRequest: 45 }]
  ])("refuses an unbound subject with %s before any queue write", async (_reason, selector) => {
    const h = await signerHarness();
    await deny(queuePrivateRolePublicProvenance(await h.start(), selector));
    expect(h.kms).not.toHaveBeenCalled();
    expect(evidenceCalls(h)).toEqual([]);
  });

  it.each([
    ["pre-existing version", { $metadata: { httpStatusCode: 412 } }],
    ["conditional conflict", { $metadata: { httpStatusCode: 409 } }],
    ["absent version", { VersionId: undefined }],
    ["unversioned sentinel", { VersionId: "null" }],
    ["wrong checksum", { ChecksumSHA256: "unrelated-digest" }],
    ["wrong service key", { SSEKMSKeyId: "unrelated-key" }],
    ["bucket key", { BucketKeyEnabled: true }],
    ["unexpected retry", { $metadata: { httpStatusCode: 200, attempts: 2 } }]
  ])("does not acknowledge a write with %s", async (_name, changes) => {
    const h = await signerHarness({ hook: (phase, value) => phase === "put" ? { ...value, ...changes } : value });
    await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
    expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    expect(h.stsCalls).toHaveLength(3);
  });

  it("withholds a version when the conditional PUT result is uncertain and never retries", async () => {
    const h = await signerHarness({ hook: (phase, value) => {
      if (phase === "put") throw new Error(marker);
      return value;
    } });
    await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
    expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    expect(h.stsCalls).toHaveLength(3);
  });

  it.each(["queue lease", "pre-write clock rollback"])("aborts a stalled PUT at the %s bound without a second write", async (limit) => {
    vi.useRealTimers();
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(now);
    const leaseDuration = 31_000;
    let enterWrite!: () => void;
    const writeEntered = new Promise<void>((resolve) => { enterWrite = resolve; });
    let releaseWrite!: () => void;
    const writeReleased = new Promise<void>((resolve) => { releaseWrite = resolve; });
    let writeLeaseIssued = false;
    let advancedClock = false;
    const h = await signerHarness({ async hook(phase, value, command) {
      if (phase === "sts" && command.input.Policy.includes("public-ready/")) {
        writeLeaseIssued = true;
        value.Credentials.Expiration = new Date(now.getTime() + leaseDuration + (limit === "pre-write clock rollback" ? 20_000 : 0));
      }
      if (limit === "pre-write clock rollback" && writeLeaseIssued) {
        if (phase === "current" && !advancedClock) {
          advancedClock = true;
          vi.setSystemTime(new Date(now.getTime() + 20_000));
        }
        if (phase === "config" && advancedClock) vi.setSystemTime(new Date(now.getTime() + 1_000));
      }
      if (phase === "put") {
        enterWrite();
        await writeReleased;
        return { ...value, VersionId: queueVersion };
      }
      return value;
    } });
    const settled = queuePrivateRolePublicProvenance(await h.start(), subject).then(() => "queued", () => "denied");
    try {
      expect(await Promise.race([writeEntered.then(() => "writing"), settled])).toBe("writing");
      await vi.advanceTimersByTimeAsync(leaseDuration + 1);
      expect(evidenceCalls(h)[0]?.options.abortSignal.aborted).toBe(true);
      expect(await settled).toBe("denied");
    } finally {
      releaseWrite();
    }
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    expect(h.stsCalls).toHaveLength(3);
  });

  it.each(["base commit", "head commit", "review identity", "active configuration", "workload job"] as const)(
    "refuses a changed %s after queue token acquisition and before PUT", async (change) => {
      let h: Awaited<ReturnType<typeof signerHarness>>;
      let duringWrite = false;
      h = await signerHarness({ hook: (phase, value, command) => {
        if (phase === "sts" && command.input.Policy.includes("public-ready/")) {
          duringWrite = true;
          if (change === "active configuration") h.setPointer({ ...h.f.pointer(), epoch: 5 });
        }
        if (duringWrite && phase === "pull") {
          if (change === "base commit") value.base.sha = "e".repeat(40);
          if (change === "head commit") value.head.sha = "e".repeat(40);
        }
        if (duringWrite && phase === "graphql" && change === "review identity") {
          value.data.repository.pullRequest.latestOpinionatedReviews.nodes[0].id = "review-replaced";
        }
        if (duringWrite && phase === "current" && change === "workload job") value.status = "completed";
        return value;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
      expect(duringWrite).toBe(true);
      expect(evidenceCalls(h)).toEqual([]);
    }
  );

  it.each(["base-ref", "head-ref"] as const)(
    "refuses a changed live %s after the write grant and before PUT", async (moved) => {
      let granted = false;
      const h = await signerHarness({ hook: (phase, value, command) => {
        if (phase === "sts" && command.input.Policy.includes("public-ready/")) granted = true;
        if (granted && phase === moved) value.object.sha = "e".repeat(40);
        return value;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
      expect(granted).toBe(true);
      expect(evidenceCalls(h)).toEqual([]);
    }
  );

  it.each(["base-ref", "head-ref"] as const)(
    "withholds the acknowledgment when live %s changes during PUT", async (moved) => {
      let written = false;
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase === "put") {
          written = true;
          return { ...value, VersionId: queueVersion };
        }
        if (written && phase === moved) value.object.sha = "e".repeat(40);
        return value;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject));
      expect(written).toBe(true);
      expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    }
  );

  it.each(["review", "job", "caller cancellation", "clock rollback"] as const)(
    "withholds an acknowledged version if %s invalidates the operation during PUT", async (change) => {
      const cancel = new AbortController();
      let written = false;
      const h = await signerHarness({ hook: (phase, value) => {
        if (phase === "put") {
          written = true;
          if (change === "caller cancellation") cancel.abort();
          if (change === "clock rollback") vi.setSystemTime(new Date(now.getTime() - 1));
          return { ...value, VersionId: queueVersion };
        }
        if (written && phase === "graphql" && change === "review") value.data.repository.pullRequest.reviewDecision = "CHANGES_REQUESTED";
        if (written && phase === "current" && change === "job") value.status = "completed";
        return value;
      } });
      await deny(queuePrivateRolePublicProvenance(await h.start(), subject, cancel.signal));
      expect(written).toBe(true);
      expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    }
  );

  it.each(["signing key", "active pointer", "write lease"] as const)(
    "withholds the acknowledgment if the %s expires when the bounded operation settles", async (expires) => {
      let h: Awaited<ReturnType<typeof signerHarness>>;
      let clockMoved = false;
      const deadline = new Date(now.getTime() + (expires === "write lease" ? 31_000 : 1_000));
      h = await signerHarness({
        alterKey(key) { if (expires === "signing key") key.notAfter = deadline.toISOString(); },
        hook(phase, value, command) {
          if (phase === "sts" && expires === "write lease" && command.input.Policy.includes("public-ready/")) {
            value.Credentials.Expiration = deadline;
          }
          if (phase !== "put") return value;
          const { options } = evidenceCalls(h).at(-1)!;
          // The internal operation aborts this signal in its final cleanup before the outward return.
          options.abortSignal.addEventListener("abort", () => {
            clockMoved = true;
            vi.setSystemTime(deadline);
          }, { once: true });
          return { ...value, VersionId: queueVersion };
        }
      });
      const identity = await h.start();
      if (expires === "active pointer") h.setPointer({ ...h.f.pointer(), validUntil: deadline.toISOString() });
      await deny(queuePrivateRolePublicProvenance(identity, subject));
      expect(clockMoved).toBe(true);
      expect(evidenceCalls(h).map(({ kind }) => kind)).toEqual(["PutObjectCommand"]);
    }
  );
});

describe("gate verification of ordinary PR public artifact contents", () => {
  async function artifactHarness(options: { gateHook?: Hook; signingExpiresAt?: Date } = {}) {
    const signer = await signerHarness({ alterKey: (key) => {
      if (options.signingExpiresAt) key.notAfter = options.signingExpiresAt.toISOString();
    } });
    const signerIdentity = await signer.start();
    const queued = await queuePrivateRolePublicProvenance(signerIdentity, subject);
    const queueWrites = signer.s3Calls.filter(({ kind, input }) => kind === "PutObjectCommand"
      && input.Bucket === "fabricated-evidence" && input.Key === `public-ready/${queued.envelopeSha256}.json`);
    expect(queueWrites).toHaveLength(1);
    const bytes = Buffer.from(queueWrites[0]!.input.Body);
    const path = `provenance/runs/${subject.commitSha}/${queued.runId}/public-envelope.json`;
    const archive = makePublicArtifactZip(path, bytes);
    const selector = { ...subject, baseSha: queued.baseSha, runId: queued.runId, envelopeSha256: queued.envelopeSha256,
      archiveSha256: sha256(archive).toString("hex") };
    const gate = await payloadHarness("gate-verifier", async (phase, value, command) => {
      if (phase === "pull") value = structuredClone(signer.pr);
      if (phase === "graphql") value = { data: { repository: { id: signer.pr.base.repo.node_id, nameWithOwner: subject.repository,
        isPrivate: false, pullRequest: structuredClone(signer.queriedPr) } } };
      return await options.gateHook?.(phase, value, command) ?? value;
    }, undefined, signer.f);
    const identity = await gate.start();
    return { signer, signerIdentity, gate, identity, archive, selector, path, bytes };
  }

  type ArtifactHarness = Awaited<ReturnType<typeof artifactHarness>>;
  type OpenPull = ArtifactHarness["signer"]["pr"];

  function mockOpenPulls(h: ArtifactHarness, list: (read: number) => OpenPull[]) {
    const prefix = `https://api.github.com/repos/${subject.repository}`;
    const underlyingFetch = globalThis.fetch;
    const queriedPages: number[] = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const page = url.href.startsWith(`${prefix}/pulls?`);
      if (!page && (url.href !== prefix || new Headers(init?.headers).has("authorization"))) {
        return underlyingFetch(input, init);
      }
      expect(new Headers(init?.headers).has("authorization")).toBe(false);
      expect(init).toMatchObject({ method: "GET", redirect: "error", credentials: "omit" });
      let value: unknown = { ...h.signer.pr.base.repo, visibility: "public" };
      if (page) {
        expect(url.searchParams.get("state")).toBe("open");
        expect(url.searchParams.has("base")).toBe(false);
        expect(url.searchParams.has("head")).toBe(false);
        queriedPages.push(Number(url.searchParams.get("page")));
        value = list(queriedPages.length);
      }
      const response = new Response(JSON.stringify(value), {
        headers: { "content-type": "application/json", date: new Date().toUTCString() }
      });
      Object.defineProperty(response, "url", { value: url.href });
      return response;
    });
    return queriedPages;
  }

  function sharedDraft(pull: OpenPull): OpenPull {
    return { ...pull, id: 445, number: 45, node_id: "other-pr", draft: true,
      base: { ...pull.base, ref: "release" },
      head: { ...pull.head, ref: "another-head", repo: { ...pull.head.repo, id: 790,
        node_id: "other-fork", full_name: "fixture/other-fork" } } };
  }

  it("accepts the original signed artifact when the only open PR at its head is the exact reviewed PR", async () => {
    const h = await artifactHarness();
    const unrelated = sharedDraft(h.signer.pr);
    unrelated.head.sha = "e".repeat(40);
    const pages = mockOpenPulls(h, () => [h.signer.pr, unrelated]);
    await verifyPrivateRoleUniquePullRequestArtifactContents(h.identity, h.selector, h.archive);
    expect(pages).toEqual([1, 1, 1, 1]);
    expect(h.gate.fetchCalls.some(({ url }) => url === "https://api.github.com/graphql")).toBe(true);
    expect(h.gate.s3Calls.every(({ kind, input }) => kind === "GetObjectCommand" && input.Bucket === "fabricated-config")).toBe(true);
  });

  it.each(["already open", "opened after the first stable inventory"] as const)(
    "refuses a draft on a distinct fork and base that shares the signed head (%s)", async (timing) => {
      const h = await artifactHarness();
      const other = sharedDraft(h.signer.pr);
      const pages = mockOpenPulls(h, (read) => timing === "already open" || read > 2 ? [h.signer.pr, other] : [h.signer.pr]);
      await deny(verifyPrivateRoleUniquePullRequestArtifactContents(h.identity, h.selector, h.archive));
      expect(pages.length).toBeGreaterThanOrEqual(timing === "already open" ? 1 : 3);
    });

  it.each(["numeric PR ID", "PR node ID", "base commit", "fork repository ID", "head ref", "fork repository name", "draft state"] as const)(
    "refuses a single open PR with matching number and head but a substituted %s", async (field) => {
      const h = await artifactHarness();
      const row = structuredClone(h.signer.pr);
      if (field === "numeric PR ID") row.id++;
      if (field === "PR node ID") row.node_id = "different-pr";
      if (field === "base commit") row.base.sha = "e".repeat(40);
      if (field === "fork repository ID") row.head.repo.id++;
      if (field === "head ref") row.head.ref = "different-branch";
      if (field === "fork repository name") row.head.repo.full_name = "fixture/renamed-fork";
      if (field === "draft state") row.draft = true;
      const pages = mockOpenPulls(h, () => [row]);
      await deny(verifyPrivateRoleUniquePullRequestArtifactContents(h.identity, h.selector, h.archive));
      expect(pages.length).toBeGreaterThan(0);
    });

  it("denies the verified archive if cancelled during the final complete inventory", async () => {
    const h = await artifactHarness();
    const caller = new AbortController();
    const pages = mockOpenPulls(h, (read) => {
      if (read === 4) caller.abort();
      return [h.signer.pr];
    });
    await deny(verifyPrivateRoleUniquePullRequestArtifactContents(h.identity, h.selector, h.archive, caller.signal));
    expect(pages).toEqual([1, 1, 1, 1]);
  });

  it("requires a fresh signed record when the live PR and selector advance to a new base", async () => {
    const next = "e".repeat(40);
    const h = await artifactHarness({ gateHook: (phase, value) => {
      if (phase === "pull") value.base.sha = next;
      if (phase === "base-ref") value.object.sha = next;
      if (phase === "graphql") value.data.repository.pullRequest.baseRefOid = next;
      return value;
    } });
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, { ...h.selector, baseSha: next }, h.archive));
  });

  it("accepts the independently observed PR and bytes from the original public-signer queue write", async () => {
    const h = await artifactHarness();
    await expect(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive)).resolves.toBeUndefined();
    expect(h.gate.fetchCalls.filter(({ url }) => url === "https://api.github.com/graphql").length).toBeGreaterThan(1);
    expect(h.gate.s3Calls.every(({ kind, input }) => kind === "GetObjectCommand" && input.Bucket === "fabricated-config")).toBe(true);
    expect(h.gate.stsCalls).toHaveLength(1);
  });

  it("rejects a copied, wrong-role, disposed or cancelled identity", async () => {
    const h = await artifactHarness();
    await deny(verifyPrivateRolePublicArtifactContents({ ...h.identity }, h.selector, h.archive));
    await deny(verifyPrivateRolePublicArtifactContents(h.signerIdentity, h.selector, h.archive));
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive, AbortSignal.abort()));
    disposePrivateRoleIdentity(h.identity);
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive));
  });

  it.each([
    { archiveSha256: "1".repeat(64) }, { envelopeSha256: "2".repeat(64) }, { baseSha: "3".repeat(40) },
    { commitSha: "4".repeat(40) }, { pullRequest: 45 }, { runId: "gh-101-2" }, { repository: "fixture/other" }
  ])("rejects different expected artifact or PR evidence (%o)", async (changed) => {
    const h = await artifactHarness();
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, { ...h.selector, ...changed }, h.archive));
  });

  it.each(["fork head", "base ref", "withdrawn approval", "new reviewer"] as const)(
    "rejects a changed %s observed independently after signing", async (change) => {
      const h = await artifactHarness({ gateHook: (phase, value) => {
        if (phase === "head-ref" && change === "fork head") value.object.sha = "4".repeat(40);
        if (phase === "base-ref" && change === "base ref") value.object.sha = "5".repeat(40);
        if (phase === "graphql") {
          const opinion = value.data.repository.pullRequest.latestOpinionatedReviews.nodes[0];
          if (change === "withdrawn approval") opinion.state = "CHANGES_REQUESTED";
          if (change === "new reviewer") opinion.author = { id: "other-reviewer-id", login: "other-reviewer" };
        }
        return value;
      } });
      await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive));
    });

  it("rejects an otherwise identical approval submitted after the signature", async () => {
    const h = await artifactHarness({ gateHook: (phase, value) => {
      if (phase === "graphql") {
        const opinion = value.data.repository.pullRequest.latestOpinionatedReviews.nodes[0];
        opinion.id = "later-review-id";
        opinion.submittedAt = new Date(now.getTime() + 1_000).toISOString();
      }
      return value;
    } });
    vi.setSystemTime(new Date(now.getTime() + 2_000));
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive));
  });

  it("rejects reviews that change while the verifier is reading the artifact", async () => {
    let gqlReads = 0;
    const h = await artifactHarness({ gateHook: (phase, value) => {
      if (phase === "graphql" && ++gqlReads >= 2) value.data.repository.pullRequest.latestOpinionatedReviews.nodes[0].id = "other-review-id";
      return value;
    } });
    await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive));
    expect(gqlReads).toBeGreaterThan(1);
  });

  it.each(["expired gate identity", "expired signer key", "revoked active configuration"] as const)(
    "rejects %s after signing", async (change) => {
      const boundary = new Date(now.getTime() + 1_000);
      const h = await artifactHarness(change === "expired signer key" ? { signingExpiresAt: boundary } : {});
      if (change === "expired gate identity") vi.setSystemTime(new Date(now.getTime() + 301_000));
      if (change === "expired signer key") vi.setSystemTime(boundary);
      if (change === "revoked active configuration") {
        const changed = structuredClone(h.signer.f.binding);
        changed.keys.find((key: { fingerprint: string }) => key.fingerprint === h.signer.fingerprint).revoked = true;
        h.gate.setPointer(h.signer.f.pointer(h.signer.f.signed(changed)));
      }
      await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive));
    });

  it.each(["caller cancellation", "disposed gate identity", "expired signer key"] as const)(
    "withholds a positive result after %s during final provider cleanup", async (change) => {
      const caller = new AbortController();
      const boundary = new Date(now.getTime() + 1_000);
      let h: Awaited<ReturnType<typeof artifactHarness>>;
      let attached = false;
      let changed = false;
      h = await artifactHarness({ signingExpiresAt: boundary, gateHook: (phase, value) => {
        if (!h || attached || phase !== "config") return value;
        attached = true;
        const providerSignal = h.gate.s3Calls.at(-1)!.options.abortSignal as AbortSignal;
        providerSignal.addEventListener("abort", () => {
          changed = true;
          if (change === "caller cancellation") caller.abort();
          if (change === "disposed gate identity") disposePrivateRoleIdentity(h.identity);
          if (change === "expired signer key") vi.setSystemTime(boundary);
        }, { once: true });
        return value;
      } });
      await deny(verifyPrivateRolePublicArtifactContents(h.identity, h.selector, h.archive, caller.signal));
      expect(changed).toBe(true);
    });

  it.each(["untrusted key", "subject ref", "signed run", "publisher workflow", "signature timestamp", "extra execution field"] as const)(
    "rejects %s even when the archive and envelope digests match", async (change) => {
      const h = await artifactHarness();
      const envelope: SignedPublicProvenance = JSON.parse(h.bytes.toString("utf8"));
      const manifest = envelope.manifest;
      if (change === "subject ref") manifest.subject.ref = "refs/pull/45/head";
      if (change === "signed run") manifest.runId = "gh-101-2";
      if (change === "publisher workflow") manifest.execution.workflow = "other-signer";
      if (change === "extra execution field") manifest.execution.runUrl = "https://example.invalid/fabricated";
      const privateKey = change === "untrusted key" ? generateProvenanceSigningKeyPair().privateKey : h.signer.f.privateKey(h.signer.fingerprint);
      const signedAt = change === "signature timestamp" ? new Date(now.getTime() + 1_000).toISOString() : envelope.signature.signedAt;
      const bytes = controlWire(signPublicProvenance(manifest, { privateKey, signedAt }));
      const archive = makePublicArtifactZip(h.path, bytes);
      const selector = { ...h.selector, archiveSha256: sha256(archive).toString("hex"), envelopeSha256: sha256(bytes).toString("hex") };
      await deny(verifyPrivateRolePublicArtifactContents(h.identity, selector, archive));
    });
});
