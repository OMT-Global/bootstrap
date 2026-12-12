import { reserveNativeCaptureReplayMarkers } from "./private-provenance-native-capture-replay.js";
import { NATIVE_CAPTURE_ADMISSION_ROUTE, publicReadyVersion } from "./private-provenance-native-contract.js";
import { gateInventoryRequest, readGateSharedHeadInventory } from "./private-provenance-gate-inventory.js";
import { MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES, readPublicProvenanceArtifactEntry } from "./private-provenance-public-artifact-zip.js";
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID, sign } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { TLSSocket } from "node:tls";
import { AssumeRoleWithWebIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { GetObjectCommand, GetObjectRetentionCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { DecryptCommand, KMSClient } from "@aws-sdk/client-kms";
import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";
import { z } from "zod";
import {
  bounded as snapshotBytes, decryptPrivateEnvelope, parseCanonical, parsePrivateEnvelope, privateProvenanceBinding,
  privateProvenanceKeyContext, PRIVATE_PROVENANCE_LIMITS, receiptPayloadSchema, RETENTION_MS, timestamp, verifyPrivateReceipt,
  type PrivateProvenanceKeyContext
} from "./private-provenance-codec.js";
import {
  createPrivateReadCoordinator, encodePrivateReadAuditSubmission, inspectPrivateReadAuditSubmission, parsePrivateApprovalStateRecord,
  privateApprovalStateKey, privateAuditAckSchema, PrivateStateConflict, verifyPrivateReadAuditAck,
  verifyPrivateReadAuditSubmission, verifyPrivateReadDocuments,
  type PrivateApprovalStore, type PrivateReadDocuments, type PrivateReadObservation, type PrivateReadPorts, type PrivateReadRequest
} from "./private-provenance-read.js";
import { controlBase, controlDigest, controlHash, controlId, controlText, controlTime, controlWire, parsePrivateControl,
  verifyPrivateControl, type PrivateControlKey } from "./private-provenance-control.js";
import {
  captureChallengeRequest, MAX_NATIVE_CAPTURE_DELIVERY, nativeCaptureDeliveryAck, parseNativeCaptureDelivery,
  verifyCaptureProducer, verifyNativeCaptureScope, verifyNativeCaptureSource, type NativeCaptureReplayIntent, type NativeCaptureSource, type NativeCaptureSubmission
} from "./private-provenance-capture-ingress.js";
import { prepareNativeCaptureKey } from "./private-provenance-native-capture-key.js";
import { nativeCaptureReceiptUploadSchema, type NativeCaptureReceiptUpload } from "./private-provenance-native-receipt.js";
import { verifyNativeCaptureProducerCategoryPolicy } from "./private-provenance-native-category-policy.js";
import { NATIVE_REVIEW_MARKER } from "./private-provenance-native-contract.js";
import { verifyNativeCaptureAdmission } from "./private-provenance-native-control.js";
import { createPrivateCiphertextWriter, createPrivateCiphertextVerifier, type PrivateCaptureStorageIntent,
  type PrivateCiphertextStorage, type PrivateCiphertextInspection, type PrivatePutObjectRequest } from "./private-provenance-storage.js";
import {
  inspectCurrentDeployment, inspectInstalledDeployment, verifyCurrentPointer,
  type InstalledDeployment, type CurrentDeployment
} from "./private-provenance-deployment.js";
import { observeWorkloadPublicGitHubReviews, publicPullRequestContextSchema,
  type PublicPullRequestContext } from "./provenance-github.js";
import {
  createPublicProvenance, provenanceSigningKeyFingerprint, signedProvenanceSigningPayload,
  signedPublicProvenanceSchema, verifySignedPublicProvenance, PROVENANCE_SIGNATURE_ALGORITHM,
  PROVENANCE_CANONICALIZATION_ID, SIGNED_PROVENANCE_ENVELOPE_VERSION, type ProvenanceSigningPublicKey
} from "./provenance.js";

const ISSUER = "https://token.actions.githubusercontent.com";
const JWKS = `${ISSUER}/.well-known/jwks`;
const AUDIENCE = "sts.amazonaws.com";
const REGION = "us-east-2";
const MAX_DOCUMENT = 16_384;
const DEADLINE = 10_000;
const numeric = (v: unknown): v is string => typeof v === "string" && /^[1-9][0-9]{0,19}$/.test(v);
const sha = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{40}$/.test(v);
const text = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0
  && Buffer.byteLength(v) <= max && !/[\u0000-\u001f\u007f]/.test(v);
const id = (v: unknown): string => {
  insist(typeof v === "number" && Number.isSafeInteger(v) && v > 0); return String(v);
};
type Json = Record<string, any>;
export class PrivateIdentityError extends Error {
  constructor() { super("Private provenance identity unavailable or invalid."); }
}
function insist(value: unknown): asserts value { if (!value) throw new PrivateIdentityError(); }

/** Opaque, process-owned observation. It exposes no token, credential, SDK client or arbitrary operation. */
export interface PrivateRoleIdentity {
  readonly workloadId: string;
  readonly purpose: InstalledDeployment["binding"]["workloads"][number]["purpose"];
  readonly expiresAt: string;
}
interface Session {
  installed: InstalledDeployment; s3: S3Client; githubToken: string; token: string;
  claims: JWTPayload; expires: number; controller: AbortController;
  runId: string; attempt: string;
}
const sessions = new WeakMap<PrivateRoleIdentity, Session>();

async function bounded<T>(parents: readonly AbortSignal[], operation: (signal: AbortSignal) => Promise<T>, milliseconds = DEADLINE): Promise<T> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  for (const parent of parents) {
    if (parent.aborted) abort();
    parent.addEventListener("abort", abort, { once: true });
  }
  const timer = setTimeout(abort, milliseconds);
  let rejectAbort: (() => void) | undefined;
  try {
    insist(!controller.signal.aborted);
    return await Promise.race([operation(controller.signal), new Promise<never>((_, reject) => {
      rejectAbort = () => reject(new PrivateIdentityError());
      controller.signal.addEventListener("abort", rejectAbort, { once: true });
    })]);
  } catch { throw new PrivateIdentityError(); }
  finally {
    clearTimeout(timer); for (const parent of parents) parent.removeEventListener("abort", abort);
    if (rejectAbort) controller.signal.removeEventListener("abort", rejectAbort);
    controller.abort();
  }
}
type HandoffClock = { wall: number; elapsed: number };

const handoffClock = (): HandoffClock => ({ wall: Date.now(), elapsed: performance.now() });

function handoffTime(started: HandoffClock, now: HandoffClock) {
  insist(now.wall >= started.wall && now.elapsed >= started.elapsed);
  return Math.max(now.wall, Math.floor(started.wall + (now.elapsed - started.elapsed)));
}

interface GitHubClock { observed: number; skewMs: number; requireFreshResponses?: boolean }

async function jsonResponse(url: string, token: string | undefined, signal: AbortSignal, limit = 262_144, clock?: GitHubClock) {
  const requestStartedAt = performance.now();
  const response = await fetch(url, { method: "GET", redirect: "error", signal, cache: "no-store",
    headers: { accept: "application/json", ...(url.startsWith("https://api.github.com/") ? { "x-github-api-version": "2022-11-28" } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {}) } });
  const receivedAt = Date.now();
  const receivedMonotonic = performance.now();
  const date = response.headers.get("date");
  const age = response.headers.get("age");
  insist(response.status === 200 && !response.redirected && !response.headers.has("link") && response.body);
  const reader = response.body.getReader(); const parts: Uint8Array[] = []; let total = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    if (clock) {
      const observed = Date.parse(date ?? "");
      insist(Number.isFinite(observed) && Math.abs(receivedAt - observed) <= clock.skewMs
        && (!clock.requireFreshResponses || (age === null || age === "0") && new Date(observed).toUTCString() === date));
      clock.observed = Math.max(clock.observed, observed);
    }
    for (;;) {
      const next = await reader.read(); insist(!signal.aborted);
      if (next.done) break;
      total += next.value.byteLength; insist(total <= limit); parts.push(next.value);
    }
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts)));
    insist(value !== null && typeof value === "object" && !Array.isArray(value));
    return { value: value as Json, date, age, receivedAt, receivedMonotonic, requestStartedAt };
  } finally { signal.removeEventListener("abort", cancel); cancel(); }
}

async function json(url: string, token: string | undefined, signal: AbortSignal, limit?: number, clock?: GitHubClock): Promise<Json> {
  return (await jsonResponse(url, token, signal, limit, clock)).value;
}

function runtime(audience = AUDIENCE) {
  const token = process.env.GITHUB_TOKEN;
  const requestToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const runId = process.env.GITHUB_RUN_ID; const attempt = process.env.GITHUB_RUN_ATTEMPT;
  const rawUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  insist(process.env.GITHUB_ACTIONS === "true" && text(token, 16_384) && text(requestToken, 16_384)
    && numeric(runId) && numeric(attempt) && text(rawUrl, 4096));
  const url = new URL(rawUrl);
  // GitHub supplies a per-job URL. Only its HTTPS Actions service namespace and idtoken route are admitted.
  insist(url.protocol === "https:" && !url.username && !url.password && !url.port && !url.hash
    && /^[a-z0-9-]+\.actions\.githubusercontent\.com$/.test(url.hostname)
    && /^\/[A-Za-z0-9._/-]+\/idtoken$/.test(url.pathname)
    && [...url.searchParams.keys()].every((key) => key === "api-version" || key === "audience")
    && (!url.searchParams.has("audience") || url.searchParams.get("audience") === audience));
  url.searchParams.set("audience", audience);
  return { githubToken: token, requestToken, tokenUrl: url.href, runId, attempt };
}
function enrollment(installed: InstalledDeployment, workloadId = installed.localWorkloadId) {
  inspectInstalledDeployment(installed, new Date());
  const binding = installed.binding;
  const workload = binding.workloads.find((w) => w.id === workloadId)!;
  const role = binding.aws.roles.find((r) => r.purpose === workload.purpose)!;
  const repository = workload.repositoryId === binding.controlRepository.id ? binding.controlRepository
    : binding.repositories.find((r) => r.id === workload.repositoryId)!;
  insist(workload && role && repository); return { binding, workload, role, repository };
}
async function verifyToken(token: string, installed: InstalledDeployment, signal: AbortSignal,
  options: { runId?: string; attempt?: string; audience?: string; workloadId?: string }) {
  const { workload, role, repository } = enrollment(installed, options.workloadId);
  const audience = options.audience ?? AUDIENCE;
  insist(text(token, MAX_DOCUMENT));
  const keys = await json(JWKS, undefined, signal, 65_536);
  insist(Array.isArray(keys.keys) && keys.keys.length > 0 && keys.keys.length <= 16);
  const { payload: c, protectedHeader } = await jwtVerify(token, createLocalJWKSet(keys as { keys: any[] }), {
    issuer: ISSUER, audience, subject: role.oidcSubject, algorithms: ["RS256"], typ: "JWT",
    clockTolerance: 0, maxTokenAge: 600, requiredClaims: ["iat", "nbf", "exp", "jti"], currentDate: new Date()
  });
  insist(text(protectedHeader.kid, 256) && Object.keys(protectedHeader).every((k) => ["alg", "kid", "typ", "x5t"].includes(k))
    && c.aud === audience && typeof c.iat === "number" && Number.isSafeInteger(c.iat)
    && typeof c.exp === "number" && Number.isSafeInteger(c.exp) && c.exp > c.iat && c.exp - c.iat <= 600
    && text(c.jti, 256) && c.repository === repository.nameWithOwner && c.repository_id === repository.id
    && c.repository_owner_id === repository.ownerId && numeric(c.run_id) && numeric(c.run_attempt)
    && (options.runId === undefined || c.run_id === options.runId)
    && (options.attempt === undefined || c.run_attempt === options.attempt)
    && c.environment === workload.environment && c.event_name === workload.eventName && c.ref === workload.ref
    && c.runner_environment === workload.runnerClass && sha(c.sha) && sha(c.workflow_sha)
    && numeric(c.actor_id) && numeric(c.check_run_id) && text(c.workflow_ref, 1024));
  // Enrollment includes job_workflow_ref in its exact subject: only the pinned reusable-job contract is supported.
  insist(c.job_workflow_ref === workload.workflowRef && c.job_workflow_sha === workload.workflowSha);
  return c;
}
async function nativeContext(session: Pick<Session, "installed" | "githubToken" | "claims" | "runId" | "attempt">,
  signal: AbortSignal, workloadId?: string, clock?: GitHubClock) {
  const { workload, repository } = enrollment(session.installed, workloadId); const c = session.claims;
  const prefix = `https://api.github.com/repos/${repository.nameWithOwner}`;
  const get = (path: string) => json(prefix + path, session.githubToken, signal, undefined, clock);
  const sameRepository = (r: Json) => r && id(r.id) === repository.id && r.full_name === repository.nameWithOwner
    && r.owner && id(r.owner.id) === repository.ownerId;
  const liveRepository = await get("");
  insist(sameRepository(liveRepository));
  const runPath = `/actions/runs/${session.runId}`;
  const run = await get(`${runPath}/attempts/${session.attempt}`);
  insist(id(run.id) === session.runId && id(run.run_attempt) === session.attempt && sameRepository(run.repository)
    && sameRepository(run.head_repository) && run.head_sha === c.sha && run.event === workload.eventName
    && run.head_branch === workload.ref.slice("refs/heads/".length) && run.status === "in_progress"
    && run.conclusion === null && run.actor && id(run.actor.id) === c.actor_id);
  insist(text(run.path, 1024));
  const callerPath = /^(\.github\/workflows\/[A-Za-z0-9_.-]+\.ya?ml)(?:@(.+))?$/.exec(run.path);
  // GitHub returns either a bare workflow path or a ref-qualified path. Never ignore a supplied ref.
  insist(callerPath && (callerPath[2] === undefined || callerPath[2] === workload.ref
    || callerPath[2] === workload.ref.slice("refs/heads/".length))
    && c.workflow_ref === `${repository.nameWithOwner}/${callerPath[1]}@${workload.ref}`);
  insist(Array.isArray(run.referenced_workflows) && run.referenced_workflows.length <= 100
    && run.referenced_workflows.filter((w: Json) => w.path === workload.workflowRef && w.sha === workload.workflowSha).length === 1);
  // One bounded complete page is sufficient for this fixed workload; larger/ambiguous runs fail closed.
  const jobs = await get(`${runPath}/attempts/${session.attempt}/jobs?per_page=100`);
  insist(Number.isSafeInteger(jobs.total_count) && jobs.total_count > 0 && jobs.total_count <= 100
    && Array.isArray(jobs.jobs) && jobs.jobs.length === jobs.total_count);
  const matching = jobs.jobs.filter((j: Json) => j.check_run_url === `${prefix}/check-runs/${c.check_run_id}`);
  insist(matching.length === 1); const job = matching[0];
  insist(id(job.run_id) === session.runId && job.run_url === prefix + runPath && job.head_sha === c.sha
    && job.status === "in_progress" && job.conclusion === null && job.completed_at === null
    && Array.isArray(job.labels) && job.labels.every((v: unknown) => typeof v === "string")
    && job.labels.includes("self-hosted") === (workload.runnerClass === "self-hosted") && id(job.runner_id));
  // Re-read current attempt so an older still-readable attempt cannot authenticate after a rerun/cancellation.
  const { value: current, ...timing } = await jsonResponse(prefix + runPath, session.githubToken, signal, undefined, clock);
  insist(id(current.id) === session.runId && id(current.run_attempt) === session.attempt
    && current.status === "in_progress" && current.conclusion === null && current.head_sha === c.sha);
  return { liveRepository, attempt: run, current, startedAt: job.started_at as unknown, ...timing };
}
function sessionPolicy(installed: InstalledDeployment): string {
  const { binding } = enrollment(installed);
  const resource = `arn:aws:s3:::${installed.configLocation.bucket}/${installed.configLocation.key}`;
  return JSON.stringify({ Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: "s3:GetObject", Resource: resource },
    { Effect: "Allow", Action: "kms:Decrypt", Resource: binding.aws.keys.serviceArn, Condition: { StringEquals: {
      "kms:ViaService": `s3.${REGION}.amazonaws.com`, "kms:CallerAccount": binding.aws.accountId,
      "kms:EncryptionContext:aws:s3:arn": resource
    } } }
  ] });
}
async function pointer(session: Session, signal: AbortSignal, assertLive?: () => void): Promise<CurrentDeployment> {
  assertLive?.();
  insist(!session.controller.signal.aborted && Date.now() < session.expires);
  const { binding } = enrollment(session.installed); const location = session.installed.configLocation;
  const output = await session.s3.send(new GetObjectCommand({ Bucket: location.bucket, Key: location.key,
    ExpectedBucketOwner: binding.aws.accountId, ChecksumMode: "ENABLED" }), { abortSignal: signal });
  const body = output.Body;
  const destroy = () => { if (body && "destroy" in body && typeof body.destroy === "function") body.destroy(); };
  signal.addEventListener("abort", destroy, { once: true });
  try {
    assertLive?.();
    insist(output.$metadata.httpStatusCode === 200 && Number.isSafeInteger(output.ContentLength)
      && output.ContentLength! > 0 && output.ContentLength! <= MAX_DOCUMENT
      && output.ServerSideEncryption === "aws:kms" && output.SSEKMSKeyId === binding.aws.keys.serviceArn
      && output.BucketKeyEnabled !== true && !output.DeleteMarker && !output.ContentRange
      && body && Symbol.asyncIterator in body);
    const parts: Buffer[] = []; let length = 0;
    for await (const chunk of body as AsyncIterable<Uint8Array>) {
      assertLive?.();
      insist(!signal.aborted && chunk instanceof Uint8Array); length += chunk.byteLength;
      insist(length <= MAX_DOCUMENT); parts.push(Buffer.from(chunk));
    }
    const bytes = Buffer.concat(parts);
    assertLive?.();
    insist(!signal.aborted && !session.controller.signal.aborted && Date.now() < session.expires
      && length === output.ContentLength && (output.ChecksumSHA256 === undefined
        || createHash("sha256").update(bytes).digest("base64") === output.ChecksumSHA256));
    return verifyCurrentPointer({ bytes, bucket: location.bucket, key: location.key }, session.installed, new Date());
  } finally { signal.removeEventListener("abort", destroy); destroy(); }
}

// Credentials stay inside this module; every exchange uses the already verified exact role/token.
async function exchange(session: Pick<Session, "installed" | "token" | "claims" | "runId" | "attempt">,
  policy: string, signal: AbortSignal, custody = false): Promise<{ s3: S3Client; expires: number; kms?: KMSClient }> {
  const { binding, role } = enrollment(session.installed);
  insist(!signal.aborted && Date.now() < session.claims.exp! * 1000 && Buffer.byteLength(policy) <= 2048);
  const config = { region: REGION, maxAttempts: 1, useFipsEndpoint: false, useDualstackEndpoint: false,
    requestHandler: { connectionTimeout: 2000, socketTimeout: 5000 } };
  const sts = new STSClient({ ...config, endpoint: `https://sts.${REGION}.amazonaws.com`,
    credentials: async () => { throw new PrivateIdentityError(); } });
  try {
    const sessionName = `bootstrap-${session.runId}-${session.attempt}`; insist(sessionName.length <= 64);
    const started = Date.now();
    const result = await sts.send(new AssumeRoleWithWebIdentityCommand({ RoleArn: role.arn,
      RoleSessionName: sessionName, WebIdentityToken: session.token, DurationSeconds: role.sessionSeconds,
      Policy: policy }), { abortSignal: signal });
    const c = result.Credentials; const expires = c?.Expiration?.getTime();
    insist(!signal.aborted && result.$metadata.httpStatusCode === 200 && result.SubjectFromWebIdentityToken === role.oidcSubject
      && result.Audience === AUDIENCE && result.AssumedRoleUser?.Arn ===
        `arn:aws:sts::${binding.aws.accountId}:assumed-role/${role.arn.split("/").at(-1)}/${sessionName}`
      && c && text(c.AccessKeyId, 128) && text(c.SecretAccessKey, 256) && text(c.SessionToken, 16_384)
      && expires && Number.isFinite(expires) && expires > Date.now() + 30_000 && expires <= started + role.sessionSeconds * 1000 + 5000);
    const credentials = {
      accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken, expiration: c.Expiration!
    };
    const s3 = new S3Client({ ...config, endpoint: `https://s3.${REGION}.amazonaws.com`, forcePathStyle: true,
      followRegionRedirects: false, useArnRegion: false, credentials });
    try {
      const kms = custody ? new KMSClient({ ...config, endpoint: `https://kms.${REGION}.amazonaws.com`, credentials }) : undefined;
      return { s3, expires: Math.min(expires, session.claims.exp! * 1000, Date.parse(binding.validUntil)),
        ...(kms ? { kms } : {}) };
    } catch (error) { s3.destroy(); throw error; }
  } finally { sts.destroy(); }
}
/** Fixed Actions-runtime entrypoint; importing the module performs no credential lookup or provider operation. */
export async function establishPrivateRoleIdentity(installed: InstalledDeployment, signal?: AbortSignal): Promise<PrivateRoleIdentity> {
  return bounded(signal ? [signal] : [], async (abortSignal) => {
    const { workload } = enrollment(installed); const inputs = runtime();
    const acquired = await json(inputs.tokenUrl, inputs.requestToken, abortSignal, MAX_DOCUMENT + 1024);
    insist(text(acquired.value, MAX_DOCUMENT)); const token = acquired.value;
    const claims = await verifyToken(token, installed, abortSignal, { runId: inputs.runId, attempt: inputs.attempt });
    const context = { installed, token, claims, githubToken: inputs.githubToken, runId: inputs.runId, attempt: inputs.attempt };
    await nativeContext(context, abortSignal);
    const lease = await exchange(context, sessionPolicy(installed), abortSignal);
    let owned = false;
    try {
      const session: Session = { ...context, ...lease, controller: new AbortController() };
      await pointer(session, abortSignal); insist(!abortSignal.aborted);
      const handle = Object.freeze({ workloadId: workload.id, purpose: workload.purpose, expiresAt: new Date(session.expires).toISOString() });
      sessions.set(handle, session); owned = true; return handle;
    } finally { if (!owned) lease.s3.destroy(); }
  });
}
export async function refreshPrivateRoleIdentity(identity: PrivateRoleIdentity, signal?: AbortSignal): Promise<CurrentDeployment> {
  const session = sessions.get(identity); insist(session && !session.controller.signal.aborted && Date.now() < session.expires);
  return bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
    await nativeContext(session, abortSignal);
    return await pointer(session, abortSignal);
  });
}
export function disposePrivateRoleIdentity(identity: PrivateRoleIdentity): void {
  const session = sessions.get(identity); insist(session); sessions.delete(identity);
  session.controller.abort(); session.s3.destroy(); session.token = ""; session.githubToken = "";
}

// The configured descriptor is selected exclusively through the enrolled local workload and current root binding.
function signingCustody(session: Session, purpose: "public-manifest" | "audit-ack" | "workload-transport") {
  const { binding, workload } = enrollment(session.installed);
  const transport = purpose === "workload-transport";
  insist(workload.purpose === (transport ? "read-broker" : purpose === "public-manifest" ? "public-signer" : "audit"));
  const fingerprint = transport ? workload.transportKeyFingerprint : workload.signingKeyFingerprint;
  const key = session.installed.keys.find((entry) => entry.fingerprint === fingerprint);
  insist(key && key.ownerId === workload.id && key.purpose === purpose && !key.revoked && key.custody
    && Date.parse(key.notBefore) <= Date.now() && Date.now() < Date.parse(key.notAfter));
  return {
    key, versionId: key.custody.versionId, sha256: key.custody.ciphertextSha256,
    object: `keys/${transport ? "transport" : "semantic"}/v1/${binding.epoch}/${key.fingerprint}.pkcs8.kms`,
    context: { purpose: key.purpose, ownerId: key.ownerId, fingerprint: key.fingerprint, configEpoch: String(binding.epoch) }
  };
}
function custodyPolicy(session: Session, custody: ReturnType<typeof signingCustody>) {
  const { binding } = enrollment(session.installed);
  const resource = `arn:aws:s3:::${binding.aws.buckets.custody}/${custody.object}`;
  return JSON.stringify({ Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: "s3:GetObjectVersion", Resource: resource,
      Condition: { StringEquals: { "s3:VersionId": custody.versionId } } },
    { Effect: "Allow", Action: "kms:Decrypt", Resource: binding.aws.keys.serviceArn,
      Condition: { StringEquals: { "kms:ViaService": `s3.${REGION}.amazonaws.com`, "kms:CallerAccount": binding.aws.accountId,
        "kms:EncryptionContext:aws:s3:arn": resource } } },
    { Effect: "Allow", Action: "kms:Decrypt", Resource: binding.aws.keys.custodyArn, Condition: {
      StringEquals: { "kms:CallerAccount": binding.aws.accountId, "kms:EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        ...Object.fromEntries(Object.entries(custody.context).map(([key, value]) => [`kms:EncryptionContext:${key}`, value])) },
      "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": Object.keys(custody.context) }
    } }
  ] });
}
const MAX_WRAPPED_SIGNER_BYTES = 6144;
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

async function readCustodyObject(session: Session, custody: ReturnType<typeof signingCustody>, signal: AbortSignal, assertLive?: () => void) {
  const { binding } = enrollment(session.installed);
  assertLive?.();
  const output = await session.s3.send(new GetObjectCommand({
    Bucket: binding.aws.buckets.custody, Key: custody.object, VersionId: custody.versionId,
    ExpectedBucketOwner: binding.aws.accountId, ChecksumMode: "ENABLED"
  }), { abortSignal: signal });
  const body = output.Body;
  const destroy = () => { if (body && "destroy" in body && typeof body.destroy === "function") body.destroy(); };
  signal.addEventListener("abort", destroy, { once: true });
  try {
    assertLive?.();
    insist(!signal.aborted && Date.now() < session.expires && output.$metadata.httpStatusCode === 200
      && output.VersionId === custody.versionId && output.ChecksumType === "FULL_OBJECT"
      && output.ServerSideEncryption === "aws:kms" && output.SSEKMSKeyId === binding.aws.keys.serviceArn
      && output.BucketKeyEnabled !== true && !output.DeleteMarker && output.ContentRange === undefined
      && output.PartsCount === undefined && output.SSECustomerAlgorithm === undefined
      && Number.isSafeInteger(output.ContentLength) && output.ContentLength! > 0 && output.ContentLength! <= MAX_WRAPPED_SIGNER_BYTES
      && body && Symbol.asyncIterator in body);
    const bytes = Buffer.alloc(output.ContentLength!);
    let length = 0;
    for await (const chunk of body as AsyncIterable<Uint8Array>) {
      assertLive?.();
      insist(!signal.aborted && Date.now() < session.expires && chunk instanceof Uint8Array
        && chunk.byteLength > 0 && length + chunk.byteLength <= bytes.length);
      bytes.set(chunk, length);
      length += chunk.byteLength;
    }
    const digest = createHash("sha256").update(bytes).digest();
    insist(!signal.aborted && length === bytes.length && output.ChecksumSHA256 === digest.toString("base64")
      && custody.sha256 === digest.toString("hex"));
    return bytes;
  } finally {
    signal.removeEventListener("abort", destroy);
    destroy();
  }
}

// Never expose an unwrapped key or a general signing function outside this module.
async function unwrapSigningKey(session: Session, scoped: Session, kms: KMSClient | undefined,
  custody: ReturnType<typeof signingCustody>, signal: AbortSignal,
  ordinary?: { assertLive: () => void; refresh: (current: CurrentDeployment) => Promise<void> }) {
  const ciphertext = await readCustodyObject(scoped, custody, signal, ordinary?.assertLive);
  const { binding } = enrollment(session.installed);
  const current = await pointer(session, signal, ordinary?.assertLive);
  if (ordinary) { await ordinary.refresh(current); ordinary.assertLive(); }
  insist(kms && !signal.aborted && Date.now() < scoped.expires);
  const response = await kms.send(new DecryptCommand({ CiphertextBlob: ciphertext, KeyId: binding.aws.keys.custodyArn,
    EncryptionAlgorithm: "SYMMETRIC_DEFAULT", EncryptionContext: custody.context }), { abortSignal: signal });
  const plaintext = response.Plaintext;
  try {
    ordinary?.assertLive();
    insist(!signal.aborted && Date.now() < scoped.expires && response.$metadata.httpStatusCode === 200
      && response.KeyId === binding.aws.keys.custodyArn && response.EncryptionAlgorithm === "SYMMETRIC_DEFAULT"
      && response.CiphertextForRecipient === undefined && plaintext instanceof Uint8Array
      && plaintext.byteLength === ED25519_PKCS8_PREFIX.byteLength + 32
      && ED25519_PKCS8_PREFIX.every((byte, index) => plaintext[index] === byte));
    const der = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    insist(privateKey.asymmetricKeyType === "ed25519");
    const publicKey = createPublicKey(privateKey).export({ format: "jwk" }) as ProvenanceSigningPublicKey;
    insist(provenanceSigningKeyFingerprint(publicKey) === custody.key.fingerprint);
    return { privateKey, publicKey };
  } finally { if (plaintext instanceof Uint8Array) plaintext.fill(0); }
}

async function observeSignablePullRequest(session: Session, expected: PublicPullRequestContext, signal: AbortSignal) {
  const { binding } = enrollment(session.installed);
  const enrolled = binding.repositories.find((repo) => repo.nameWithOwner === expected.repository);
  insist(enrolled);
  const root = `https://api.github.com/repos/${enrolled.nameWithOwner}`;
  const clock: GitHubClock = { observed: 0, skewMs: binding.policy.clockSkewSeconds * 1000, requireFreshResponses: true };
  const baseMatches = (repo: Json) => repo && id(repo.id) === enrolled.id && repo.full_name === enrolled.nameWithOwner
    && repo.private === false && repo.owner && id(repo.owner.id) === enrolled.ownerId && text(repo.node_id, 256);
  const native = await json(root, session.githubToken, signal, undefined, clock);
  insist(baseMatches(native));
  const observe = async () => {
    const pr = await json(`${root}/pulls/${expected.pullRequest}`, session.githubToken, signal, undefined, clock);
    insist(pr.number === expected.pullRequest && pr.state === "open" && pr.draft === false
      && text(pr.node_id, 256) && baseMatches(pr.base?.repo) && pr.base.repo.node_id === native.node_id
      && pr.base.ref === enrolled.baseRef.slice("refs/heads/".length) && sha(pr.base.sha)
      && pr.head?.sha === expected.commitSha && text(pr.head.ref, 255) && pr.head.repo?.private === false
      && text(pr.head.repo.node_id, 256) && text(pr.head.repo.full_name, 256));
    const validBranch = (value: string) => Buffer.byteLength(`refs/heads/${value}`) <= 255
      && /^[A-Za-z0-9_./-]+$/.test(value) && !value.includes("..") && !value.includes("@{")
      && value.split("/").every((part) => part && !part.startsWith(".") && !part.endsWith(".") && !part.endsWith(".lock"));
    insist(validBranch(pr.base.ref) && validBranch(pr.head.ref));
    const headRepository = publicPullRequestContextSchema.shape.repository.parse(pr.head.repo.full_name);
    return { identity: { repositoryNodeId: native.node_id, headRepositoryNodeId: pr.head.repo.node_id, pullRequestNodeId: pr.node_id },
      pullId: id(pr.id), baseSha: pr.base.sha, baseRef: pr.base.ref, headRef: pr.head.ref,
      headRepository, headRepositoryId: id(pr.head.repo.id) };
  };
  const before = await observe();
  const checkRef = async (repositoryRoot: string, branch: string, expectedSha: string) => {
    const value = await json(`${repositoryRoot}/git/ref/heads/${encodeURIComponent(branch)}`, session.githubToken, signal, undefined, clock);
    insist(value.ref === `refs/heads/${branch}` && value.object?.type === "commit" && value.object.sha === expectedSha);
  };
  const checkBase = () => checkRef(root, before.baseRef, before.baseSha);
  const headRoot = `https://api.github.com/repos/${before.headRepository.split("/").map(encodeURIComponent).join("/")}`;
  const checkHead = async () => {
    const current = await json(headRoot, session.githubToken, signal, undefined, clock);
    insist(id(current.id) === before.headRepositoryId && current.full_name === before.headRepository
      && current.node_id === before.identity.headRepositoryNodeId && current.private === false && current.visibility === "public");
    await checkRef(headRoot, before.headRef, expected.commitSha);
  };
  await checkBase();
  await checkHead();
  const identity = { ...before.identity, gateSlot: { headRepository: before.headRepository, baseRefOid: before.baseSha,
    baseRefName: before.baseRef, headRefName: before.headRef, clockSkewMs: clock.skewMs } };
  const reviews = await observeWorkloadPublicGitHubReviews(expected, identity, session.githubToken, signal);
  await checkHead();
  await checkBase();
  insist(JSON.stringify(before) === JSON.stringify(await observe()));
  const gatePull = { repositoryId: enrolled.id, pullNumber: expected.pullRequest, pullId: before.pullId,
    pullNodeId: before.identity.pullRequestNodeId, baseRef: enrolled.baseRef, baseSha: before.baseSha,
    headSha: expected.commitSha, headRepositoryId: before.headRepositoryId };
  const reviewedHead = { repository: before.headRepository, ref: `refs/heads/${before.headRef}` };
  return { reviewers: reviews.reviewers, latestOpinionAt: reviews.latestOpinionAt, enrolled, gatePull, reviewedHead,
    baseSha: before.baseSha, snapshot: JSON.stringify({ ...before, reviews: reviews.snapshot }) };
}

type ReviewedPublicProvenance = {
  session: Session; expected: PublicPullRequestContext; baseSha: string; runId: string; bytes: Buffer;
  signal: AbortSignal; assertLive: () => void; narrowDeadline: (limit: number) => void; revalidate: () => Promise<void>;
};

// The signer and queue share a single owned deadline and the same authenticated PR observation.
async function withReviewedPublicProvenance<T>(identity: PrivateRoleIdentity, selector: PublicPullRequestContext,
  signal: AbortSignal | undefined, complete: (signed: ReviewedPublicProvenance) => T | Promise<T>): Promise<T> {
  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    const session = sessions.get(identity);
    insist(session && !session.controller.signal.aborted && Date.now() < session.expires);
    const expected = publicPullRequestContextSchema.parse(selector);
    const custody = signingCustody(session, "public-manifest");
    const started = handoffClock();
    const deadline = new AbortController();
    let expiresAt = Math.min(session.expires, Date.parse(custody.key.notAfter), started.wall + 120_000);
    let monotonicExpiresAt = started.elapsed + expiresAt - started.wall;
    const remaining = () => {
      const current = handoffClock();
      monotonicExpiresAt = Math.min(monotonicExpiresAt, current.elapsed + expiresAt - handoffTime(started, current));
      const duration = Math.floor(monotonicExpiresAt - current.elapsed);
      insist(sessions.get(identity) === session && !session.controller.signal.aborted && !signal?.aborted
        && !deadline.signal.aborted && duration > 0);
      return duration;
    };
    const narrowDeadline = (limit: number) => {
      insist(Number.isFinite(limit));
      expiresAt = Math.min(expiresAt, limit);
      const duration = remaining();
      clearTimeout(deadlineTimer);
      deadlineTimer = setTimeout(() => deadline.abort(), duration);
    };
    narrowDeadline(expiresAt);
    const result = await bounded([session.controller.signal, deadline.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const assertLive = () => { remaining(); insist(!abortSignal.aborted); };
      const clock = (): GitHubClock => ({ observed: 0, skewMs: enrollment(session.installed).binding.policy.clockSkewSeconds * 1000,
        requireFreshResponses: true });
      const initial = await fresh(session, abortSignal, assertLive, clock());
      narrowDeadline(Date.parse(initial.pointer.validUntil));
      const before = await observeSignablePullRequest(session, expected, abortSignal);
      const refresh = async () => {
        const current = await fresh(session, abortSignal, assertLive, clock());
        insist(current.pointerSha256 === initial.pointerSha256);
        narrowDeadline(Date.parse(current.pointer.validUntil));
      };
      const revalidate = async () => {
        assertLive();
        insist((await observeSignablePullRequest(session, expected, abortSignal)).snapshot === before.snapshot);
        await refresh();
        signingCustody(session, "public-manifest");
        assertLive();
      };
      await refresh();
      const lease = await exchange(session, custodyPolicy(session, custody), abortSignal, true);
      let bytes: Buffer;
      const runId = `gh-${session.runId}-${session.attempt}`;
      try {
        narrowDeadline(lease.expires);
        assertLive();
        const scoped = { ...session, ...lease };
        insist((await pointer(session, abortSignal, assertLive)).pointerSha256 === initial.pointerSha256);
        const { privateKey, publicKey } = await unwrapSigningKey(session, scoped, lease.kms, custody, abortSignal, {
          assertLive,
          async refresh(current) {
            insist(current.pointerSha256 === initial.pointerSha256);
            await revalidate();
            narrowDeadline(lease.expires);
          }
        });
        insist((await pointer(session, abortSignal, assertLive)).pointerSha256 === initial.pointerSha256);
        assertLive();
        signingCustody(session, "public-manifest");
        const signedAt = new Date().toISOString();
        const manifest = createPublicProvenance({ runId,
          subject: { repository: expected.repository, commitSha: expected.commitSha, ref: `refs/pull/${expected.pullRequest}/head` },
          execution: { workflow: "bootstrap-public-signer", createdAt: signedAt }, reviewers: before.reviewers });
        const value = sign(null, Buffer.from(signedProvenanceSigningPayload(manifest, signedAt), "utf8"), privateKey).toString("base64");
        const envelope = signedPublicProvenanceSchema.parse({ envelopeVersion: SIGNED_PROVENANCE_ENVELOPE_VERSION, manifest,
          signature: { algorithm: PROVENANCE_SIGNATURE_ALGORITHM, canonicalization: PROVENANCE_CANONICALIZATION_ID, publicKey,
            fingerprint: custody.key.fingerprint, signedAt, value } });
        verifySignedPublicProvenance(envelope, { trustedPublicKeys: [custody.key.publicJwk], expectedSubject: expected });
        bytes = controlWire(envelope);
        insist(bytes.byteLength <= PRIVATE_PROVENANCE_LIMITS.publicEnvelope);
      } finally {
        try { lease.kms?.destroy(); } finally { lease.s3.destroy(); }
      }
      await revalidate();
      return await complete({ session, expected, baseSha: before.baseSha, runId, bytes, signal: abortSignal, assertLive, narrowDeadline, revalidate });
    }, 120_000);
    remaining();
    return result;
  } catch { throw new PrivateIdentityError(); }
  finally { clearTimeout(deadlineTimer); }
}

/** Construct a v2 envelope only for current native approvals of the selected enrolled PR. */
export async function signPrivateRolePublicProvenance(identity: PrivateRoleIdentity, selector: PublicPullRequestContext,
  signal?: AbortSignal): Promise<Buffer> {
  return withReviewedPublicProvenance(identity, selector, signal, ({ bytes }) => bytes);
}

/** Sign and conditionally queue only that invocation's public envelope. */
export async function queuePrivateRolePublicProvenance(identity: PrivateRoleIdentity, selector: PublicPullRequestContext,
  signal?: AbortSignal) {
  return withReviewedPublicProvenance(identity, selector, signal, async (signed) => {
    const { session, expected, baseSha, runId, bytes, signal, assertLive, narrowDeadline, revalidate } = signed;
    const { binding } = enrollment(session.installed);
    const envelopeSha256 = controlHash(bytes);
    const reference = { Bucket: binding.aws.buckets.evidence, Key: `public-ready/${envelopeSha256}.json`,
      ExpectedBucketOwner: binding.aws.accountId };
    const resource = `arn:aws:s3:::${reference.Bucket}/${reference.Key}`;
    const policy = JSON.stringify({ Version: "2012-10-17", Statement: [
      { Effect: "Allow", Action: "s3:PutObject", Resource: resource, Condition: { StringEquals: {
        "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms",
        "s3:x-amz-server-side-encryption-aws-kms-key-id": binding.aws.keys.serviceArn
      } } },
      { Effect: "Allow", Action: "kms:GenerateDataKey", Resource: binding.aws.keys.serviceArn, Condition: { StringEquals: {
        "kms:ViaService": `s3.${REGION}.amazonaws.com`, "kms:CallerAccount": binding.aws.accountId,
        "kms:EncryptionContext:aws:s3:arn": resource
      } } }
    ] });
    assertLive();
    const lease = await exchange(session, policy, signal);
    let versionId: string;
    try {
      narrowDeadline(lease.expires);
      await revalidate();
      narrowDeadline(lease.expires);
      assertLive();
      const checksum = createHash("sha256").update(bytes).digest("base64");
      const output = await lease.s3.send(new PutObjectCommand({ ...reference, Body: bytes, ContentLength: bytes.length,
        ContentType: "application/json", ChecksumAlgorithm: "SHA256", ChecksumSHA256: checksum, IfNoneMatch: "*",
        ServerSideEncryption: "aws:kms", SSEKMSKeyId: binding.aws.keys.serviceArn, BucketKeyEnabled: false }), { abortSignal: signal });
      assertLive();
      insist(output.$metadata.httpStatusCode === 200 && (output.$metadata.attempts === undefined || output.$metadata.attempts === 1)
        && output.ChecksumSHA256 === checksum && output.ChecksumType === "FULL_OBJECT"
        && output.ServerSideEncryption === "aws:kms" && output.SSEKMSKeyId === binding.aws.keys.serviceArn
        && output.BucketKeyEnabled !== true && output.SSECustomerAlgorithm === undefined && output.SSECustomerKeyMD5 === undefined);
      versionId = publicReadyVersion.parse(output.VersionId);
      insist(Buffer.from(versionId, "utf8").toString("utf8") === versionId);
    } finally { lease.s3.destroy(); }
    await revalidate();
    return Object.freeze({ ...expected, baseSha, runId, envelopeSha256, versionId });
  });
}

/** Stable inventory for the explicit repository/PR/head under the enrolled verifier's current authority. */
export async function observePrivateGateSharedHead(identity: PrivateRoleIdentity, input: unknown, signal?: AbortSignal) {
  try {
    const session = sessions.get(identity);
    insist(session && enrollment(session.installed).workload.purpose === "gate-verifier");
    const expected = gateInventoryRequest.parse(input);
    const target = session.installed.binding.repositories.find((repo) => repo.id === expected.repositoryId);
    insist(target && target.baseRef === expected.baseRef);
    const started = handoffClock();
    let expires = Math.min(session.expires, started.wall + 120_000);
    const assertLive = () => insist(!signal?.aborted && !session.controller.signal.aborted &&
      sessions.get(identity) === session && handoffTime(started, handoffClock()) < expires);
    const result = await bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const skewMs = session.installed.binding.policy.clockSkewSeconds * 1000;
      const clock: GitHubClock = { observed: 0, skewMs, requireFreshResponses: true };
      const initial = await fresh(session, abortSignal, assertLive, clock);
      expires = Math.min(expires, Date.parse(initial.pointer.validUntil));
      assertLive();
      const inventory = await readGateSharedHeadInventory(target, expected, skewMs, abortSignal);
      assertLive();
      const final = await fresh(session, abortSignal, assertLive, clock);
      insist(final.pointerSha256 === initial.pointerSha256);
      assertLive();
      return inventory;
    }, 120_000);
    assertLive();
    return result;
  } catch { throw new PrivateIdentityError(); }
}

const artifactContentsSelector = publicPullRequestContextSchema.extend({
  baseSha: z.string().regex(/^[0-9a-f]{40}$/),
  runId: z.string().regex(/^gh-[1-9][0-9]{0,19}-[1-9][0-9]{0,19}$/),
  envelopeSha256: controlDigest,
  archiveSha256: controlDigest
}).strict();

type ArtifactContentsSelector = z.input<typeof artifactContentsSelector>;

/** Inspect an ordinary PR archive, independently of the native check's repository-wide scope. */
export function verifyPrivateRolePublicArtifactContents(identity: PrivateRoleIdentity,
  selector: ArtifactContentsSelector, archive: Uint8Array, signal?: AbortSignal): Promise<void> {
  return verifyOrdinaryArtifactContents(identity, selector, archive, false, signal);
}

/** Verify the archive in the context of the sole open PR at its head, across all base branches and forks. */
export function verifyPrivateRoleUniquePullRequestArtifactContents(identity: PrivateRoleIdentity,
  selector: ArtifactContentsSelector, archive: Uint8Array, signal?: AbortSignal): Promise<void> {
  return verifyOrdinaryArtifactContents(identity, selector, archive, true, signal);
}

async function verifyOrdinaryArtifactContents(identity: PrivateRoleIdentity, selector: ArtifactContentsSelector,
  archive: Uint8Array, requireUniqueHead: boolean, signal?: AbortSignal): Promise<void> {
  try {
    const session = sessions.get(identity);
    insist(session && !signal?.aborted && !session.controller.signal.aborted && Date.now() < session.expires
      && enrollment(session.installed).workload.purpose === "gate-verifier");
    const expected = artifactContentsSelector.parse(selector);
    const subject = { repository: expected.repository, pullRequest: expected.pullRequest, commitSha: expected.commitSha };
    const copy = snapshotBytes(archive, MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES);
    insist(controlHash(copy) === expected.archiveSha256);
    const entry = `provenance/runs/${expected.commitSha}/${expected.runId}/public-envelope.json`;
    const bytes = readPublicProvenanceArtifactEntry(copy, entry);
    insist(controlHash(bytes) === expected.envelopeSha256);
    const envelope = signedPublicProvenanceSchema.parse(parsePrivateControl(bytes, PRIVATE_PROVENANCE_LIMITS.publicEnvelope, 8));
    const started = handoffClock();
    const currentTime = () => handoffTime(started, handoffClock());
    let expires = Math.min(session.expires, started.wall + 30_000);
    const assertActive = () => insist(sessions.get(identity) === session && !session.controller.signal.aborted
      && !signal?.aborted && currentTime() < expires);
    await bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const assertLive = () => { assertActive(); insist(!abortSignal.aborted); };
      const clock: GitHubClock = { observed: 0, skewMs: session.installed.binding.policy.clockSkewSeconds * 1000,
        requireFreshResponses: true };
      const current = await fresh(session, abortSignal, assertLive, clock);
      expires = Math.min(expires, Date.parse(current.pointer.validUntil));
      const signer = current.installed.binding.workloads.find((worker) => worker.purpose === "public-signer");
      const key = current.installed.keys.find((candidate) => candidate.fingerprint === signer?.signingKeyFingerprint);
      insist(signer && key && key.ownerId === signer.id && key.purpose === "public-manifest" && !key.nativeStage && !key.revoked);
      expires = Math.min(expires, Date.parse(key.notAfter));
      assertLive();
      const manifest = verifySignedPublicProvenance(envelope, { trustedPublicKeys: [key.publicJwk], expectedSubject: subject });
      const signedAt = Date.parse(controlTime.parse(envelope.signature.signedAt));
      const signature = Buffer.from(envelope.signature.value, "base64");
      insist(signature.length === 64 && signature.toString("base64") === envelope.signature.value
        && signedAt >= Math.max(Date.parse(key.notBefore), Date.parse(current.installed.binding.issuedAt))
        && signedAt <= currentTime());
      const observation = await observeSignablePullRequest(session, subject, abortSignal);
      insist(observation.baseSha === expected.baseSha && observation.latestOpinionAt <= signedAt
        && observation.reviewers.every((row) => row.state !== "changes_requested"));
      const readUnique = async () => {
        const inventory = await readGateSharedHeadInventory(observation.enrolled, observation.gatePull, clock.skewMs,
          abortSignal, observation.reviewedHead);
        assertLive();
        insist(inventory.status === "unique");
        return inventory.inventorySha256;
      };
      const initialInventory = requireUniqueHead ? await readUnique() : undefined;
      const expectedManifest = createPublicProvenance({ runId: expected.runId,
        subject: { repository: subject.repository, commitSha: subject.commitSha, ref: `refs/pull/${subject.pullRequest}/head` },
        execution: { workflow: "bootstrap-public-signer", createdAt: envelope.signature.signedAt },
        reviewers: observation.reviewers });
      insist(controlWire(manifest).equals(controlWire(expectedManifest)));
      assertLive();
      insist((await observeSignablePullRequest(session, subject, abortSignal)).snapshot === observation.snapshot);
      if (initialInventory !== undefined) insist(await readUnique() === initialInventory);
      insist((await fresh(session, abortSignal, assertLive, clock)).pointerSha256 === current.pointerSha256);
      assertLive();
    }, 30_000);
    assertActive();
  } catch { throw new PrivateIdentityError(); }
}

const PAYLOAD_PREFIX = "payloads/captures/";
function payloadSession(identity: PrivateRoleIdentity, purpose: "capture" | "ciphertext-verifier" | "read-broker") {
  const session = sessions.get(identity);
  insist(session && !session.controller.signal.aborted && Date.now() < session.expires);
  const { binding, workload } = enrollment(session.installed); insist(workload.purpose === purpose);
  return { session, binding, config: { region: REGION as "us-east-2", bucket: binding.aws.buckets.payload,
    prefix: PAYLOAD_PREFIX, serviceKeyArn: binding.aws.keys.serviceArn } };
}
interface NativeWorkloadDeadline { expires: number; monotonicExpires: number }

function workloadResponseActive(signal: AbortSignal, deadline?: NativeWorkloadDeadline) {
  return !signal.aborted && (!deadline || Date.now() < deadline.expires && performance.now() < deadline.monotonicExpires);
}

function narrowWorkloadDeadline(deadline: NativeWorkloadDeadline, expires: number, now: number) {
  deadline.expires = Math.min(deadline.expires, expires);
  deadline.monotonicExpires = Math.min(deadline.monotonicExpires, performance.now() + deadline.expires - now);
}

function requireNativeWorkloadSocket(socket: TLSSocket, fingerprint: string) {
  insist(socket instanceof TLSSocket && socket.encrypted && !socket.destroyed);
  const protocol = socket.getProtocol();
  insist(protocol === "TLSv1.2" || protocol === "TLSv1.3");
  const certificate = socket.getX509Certificate();
  insist(certificate && controlHash(certificate.publicKey.export({ type: "spki", format: "der" })) === fingerprint);
}

declare const nativeCaptureDeliveryBrand: unique symbol;

export interface PrivateNativeCaptureDelivery { readonly [nativeCaptureDeliveryBrand]: true }

type CaptureDeliveryMetadata = Readonly<z.infer<typeof nativeCaptureDeliveryAck>>;

type ReceivedCaptureDelivery = {
  identity: PrivateRoleIdentity; session: Session; socket: TLSSocket; source: NativeCaptureSource;
  deadline: NativeWorkloadDeadline; acknowledgementDeadline: NativeWorkloadDeadline;
  requestSignal: AbortSignal | undefined; ownerSignal: AbortSignal | undefined; endpointPin: string;
  claims: JWTPayload; controllerId: string; pointerSha256: string; metadata: CaptureDeliveryMetadata;
  acknowledgement: "ready" | "attempted" | "accepted"; started: boolean; requireCurrent?: () => void;
};

const nativeCaptureDeliveries = new WeakMap<PrivateNativeCaptureDelivery, ReceivedCaptureDelivery>();

const captureDeliveryReservations = new WeakMap<Session, Map<string, NativeWorkloadDeadline>>();

const captureAdmissionSockets = new WeakSet<TLSSocket>();

async function refreshCaptureDelivery(delivery: ReceivedCaptureDelivery, signal: AbortSignal) {
  const started = handoffClock();
  const { session, binding } = payloadSession(delivery.identity, "capture");
  insist(session === delivery.session && !delivery.ownerSignal?.aborted && workloadResponseActive(signal, delivery.deadline));
  const clock: GitHubClock = { observed: 0, skewMs: binding.policy.clockSkewSeconds * 1000, requireFreshResponses: true };
  const { claims } = delivery;
  const activeController = await nativeContext({ ...session, claims, runId: String(claims.run_id), attempt: String(claims.run_attempt) },
    signal, delivery.controllerId, clock);
  const activeCapture = await nativeContext(session, signal, undefined, clock);
  const current = await pointer(session, signal);
  const now = Math.max(Date.now(), clock.observed);
  const verified = verifyNativeCaptureSource(current, delivery.source, new Date(now));
  insist(current.pointerSha256 === delivery.pointerSha256 && verified.admissionSha256 === delivery.metadata.admissionSha256
    && verified.admission.publicEnvelopeSha256 === delivery.metadata.publicEnvelopeSha256
    && typeof activeController.startedAt === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(activeController.startedAt)
    && Date.parse(activeController.startedAt) <= Date.parse(verified.admission.issuedAt));
  narrowWorkloadDeadline(delivery.deadline, verified.expires, now);
  // GitHub's Date is rounded down and valid only for a fresh response. The upper bound includes elapsed local time.
  for (const observation of [activeController, activeCapture]) {
    const providerNow = Date.parse(observation.date ?? "");
    delivery.deadline.monotonicExpires = Math.min(delivery.deadline.monotonicExpires,
      observation.requestStartedAt + delivery.deadline.expires - (providerNow + 1000));
  }
  insist(workloadResponseActive(signal, delivery.deadline));
  const requireCurrent = () => {
    const effective = Math.max(handoffTime(started, handoffClock()), clock.observed);
    insist(sessions.get(delivery.identity) === session && !delivery.ownerSignal?.aborted
      && !delivery.requestSignal?.aborted && workloadResponseActive(session.controller.signal, delivery.deadline)
      && effective < delivery.deadline.expires && current.pointerSha256 === delivery.pointerSha256);
    inspectCurrentDeployment(current, new Date(effective));
    const source = verifyNativeCaptureSource(current, delivery.source, new Date(effective));
    insist(source.admissionSha256 === delivery.metadata.admissionSha256
      && source.admission.publicEnvelopeSha256 === delivery.metadata.publicEnvelopeSha256);
    return effective;
  };
  requireCurrent();
  return { current, requireCurrent };
}

/** Fixed controller-to-capture admission port. Producer evidence uses its own authenticated channel. */
export function createPrivateNativeCaptureAdmissionIngress(identity: PrivateRoleIdentity, signal?: AbortSignal) {
  const { session, binding } = payloadSession(identity, "capture");
  const endpoint = binding.endpoints.find((entry) => entry.purpose === "capture");
  const controller = binding.workloads.find(({ id }) => id === binding.nativeStage?.controllerId);
  const transport = session.installed.keys.find((key) => key.ownerId === controller?.id
    && key.purpose === "workload-transport" && key.fingerprint === controller?.transportKeyFingerprint);
  insist(endpoint && controller?.purpose === "controller" && transport && !transport.revoked);
  const { origin, tlsSpkiSha256 } = endpoint;
  const audience = origin + NATIVE_CAPTURE_ADMISSION_ROUTE;
  const challenges = new WeakMap<TLSSocket, { challengeId: string; nonce: string; deadline: NativeWorkloadDeadline }>();

  const challenge = (socket: TLSSocket) => {
    requireNativeWorkloadSocket(socket, tlsSpkiSha256);
    insist(payloadSession(identity, "capture").session === session && !signal?.aborted && !captureAdmissionSockets.has(socket));
    const windowMs = Math.min(binding.policy.challengeMaxSeconds * 1000, session.expires - Date.now());
    insist(windowMs > 0);
    const pending = { challengeId: randomUUID(), nonce: randomBytes(32).toString("base64"),
      deadline: { expires: Date.now() + windowMs, monotonicExpires: performance.now() + windowMs } };
    captureAdmissionSockets.add(socket);
    challenges.set(socket, pending);
    return Object.freeze({ challengeId: pending.challengeId, nonce: pending.nonce, origin, audience });
  };

  const receive = async (socket: TLSSocket, token: string, proof: Uint8Array, body: Uint8Array, requestSignal?: AbortSignal):
    Promise<PrivateNativeCaptureDelivery> => {
    const connection = new AbortController();
    const close = () => connection.abort();
    let listening = false;
    try {
      requireNativeWorkloadSocket(socket, tlsSpkiSha256);
      socket.once("close", close);
      listening = true;
      const pending = challenges.get(socket);
      challenges.delete(socket);
      insist(pending && payloadSession(identity, "capture").session === session && !signal?.aborted && !requestSignal?.aborted
        && workloadResponseActive(connection.signal, pending.deadline));
      const bytes = snapshotBytes(body, MAX_NATIVE_CAPTURE_DELIVERY);
      const verifiedProof = verifyPrivateControl(snapshotBytes(proof, MAX_DOCUMENT), workloadProof, "workload-transport", [{
        ownerId: transport.ownerId, purpose: "workload-transport", publicKey: transport.publicJwk,
        notBefore: transport.notBefore, notAfter: transport.notAfter, revoked: transport.revoked
      }], new Date());
      const request = verifiedProof.payload;
      const bodySha256 = controlHash(bytes);
      insist(request.workloadId === controller.id && request.challengeId === pending.challengeId && request.nonce === pending.nonce
        && request.origin === origin && request.audience === audience && request.bodySha256 === bodySha256);
      const source = parseNativeCaptureDelivery(bytes);
      const parents = [connection.signal, session.controller.signal, ...[signal, requestSignal].filter((parent) => parent !== undefined)];
      const result = await bounded(parents, async (abortSignal) => {
        const initial = await pointer(session, abortSignal);
        const verified = verifyNativeCaptureSource(initial, source, new Date());
        const { admission } = verified;
        const claims = await verifyToken(token, session.installed, abortSignal,
          { audience, workloadId: controller.id, runId: admission.controllerRun.id, attempt: String(admission.controllerRun.attempt) });
        const expires = Math.min(verified.expires, session.expires, Date.parse(transport.notAfter), claims.exp! * 1000);
        const deadline = { expires, monotonicExpires: performance.now() + expires - Date.now() };
        const data: ReceivedCaptureDelivery = {
          identity, session, socket, source, deadline, acknowledgementDeadline: pending.deadline, requestSignal, ownerSignal: signal,
          endpointPin: tlsSpkiSha256, claims, controllerId: controller.id, pointerSha256: initial.pointerSha256,
          metadata: Object.freeze({ admissionSha256: verified.admissionSha256, publicEnvelopeSha256: admission.publicEnvelopeSha256, bodySha256 }),
          acknowledgement: "ready", started: false
        };
        const refreshed = await refreshCaptureDelivery(data, abortSignal);
        insist(workloadResponseActive(abortSignal, pending.deadline) && workloadResponseActive(abortSignal, deadline));
        const admissionExpires = Date.parse(admission.expiresAt);
        return { data, requireCurrent: refreshed.requireCurrent, id: admission.admissionId,
          reservation: { expires: admissionExpires, monotonicExpires: performance.now() + admissionExpires - Date.now() } };
      });
      socket.removeListener("close", close);
      listening = false;
      result.requireCurrent();
      requireNativeWorkloadSocket(socket, tlsSpkiSha256);
      insist(!requestSignal?.aborted && !signal?.aborted && sessions.get(identity) === session
        && workloadResponseActive(connection.signal, pending.deadline) && workloadResponseActive(session.controller.signal, result.data.deadline));
      const reservations = captureDeliveryReservations.get(session) ?? new Map<string, NativeWorkloadDeadline>();
      // This guard only deduplicates delivery in a live process; durable producer replay stays separate.
      for (const [id, window] of reservations) {
        if (window.expires <= Date.now() && window.monotonicExpires <= performance.now()) reservations.delete(id);
      }
      insist(!reservations.has(result.id) && reservations.size < 256);
      reservations.set(result.id, result.reservation);
      captureDeliveryReservations.set(session, reservations);
      const delivery = Object.freeze({}) as PrivateNativeCaptureDelivery;
      nativeCaptureDeliveries.set(delivery, result.data);
      return delivery;
    } catch { throw new PrivateIdentityError(); }
    finally { if (listening && socket instanceof TLSSocket) socket.removeListener("close", close); }
  };

  const acknowledge = async (socket: TLSSocket, delivery: PrivateNativeCaptureDelivery) => {
    const owned = nativeCaptureDeliveries.get(delivery);
    insist(owned && owned.identity === identity && owned.socket === socket && owned.acknowledgement === "ready");
    owned.acknowledgement = "attempted";
    const connection = new AbortController();
    const close = () => connection.abort();
    const active = () => {
      insist(sessions.get(identity) === session && !owned.requestSignal?.aborted && !signal?.aborted
        && workloadResponseActive(connection.signal, owned.deadline)
        && workloadResponseActive(session.controller.signal, owned.acknowledgementDeadline));
      requireNativeWorkloadSocket(socket, owned.endpointPin);
    };
    socket.once("close", close);
    try {
      let refreshed: Awaited<ReturnType<typeof refreshCaptureDelivery>>;
      try {
        active();
        refreshed = await bounded([connection.signal, session.controller.signal, ...[signal, owned.requestSignal].filter((parent) => parent !== undefined)],
          (abortSignal) => refreshCaptureDelivery(owned, abortSignal));
      } finally { socket.removeListener("close", close); }
      refreshed.requireCurrent();
      active();
      owned.requireCurrent = refreshed.requireCurrent;
      owned.acknowledgement = "accepted";
      return controlWire(owned.metadata);
    } catch { throw new PrivateIdentityError(); }
  };
  const requireHandoff = (delivery: PrivateNativeCaptureDelivery) => {
    const owned = nativeCaptureDeliveries.get(delivery);
    insist(owned && owned.identity === identity && owned.acknowledgement === "accepted" && owned.requireCurrent);
    owned.requireCurrent();
    insist(workloadResponseActive(session.controller.signal, owned.acknowledgementDeadline));
  };
  return Object.freeze({ origin, challenge, receive, acknowledge, requireHandoff });
}

declare const captureIntake: unique symbol;
export interface PrivateNativeCaptureIntake { readonly [captureIntake]: true }
declare const captureReplayReservation: unique symbol;
export interface PrivateNativeCaptureReplayReservation { readonly [captureReplayReservation]: true }
const captureConnections = new WeakSet<TLSSocket>();
declare const deliveredCaptureIntake: unique symbol;

export interface PrivateNativeDeliveredCaptureIntake { readonly [deliveredCaptureIntake]: true }

function requireCaptureSocket(socket: TLSSocket, pin: string) {
  insist(socket instanceof TLSSocket && socket.encrypted && !socket.destroyed && socket.getProtocol());
  const certificate = socket.getX509Certificate();
  insist(certificate && createHash("sha256").update(certificate.publicKey.export({ type: "spki", format: "der" }))
    .digest("hex") === pin);
}

/** Diagnostic ingress for an in-process signed source. Hosted delivery uses the owned admission handoff. */
export function createPrivateNativeCaptureIngress(identity: PrivateRoleIdentity, source: NativeCaptureSource, signal?: AbortSignal) {
  return createNativeCaptureProducerIngress<PrivateNativeCaptureIntake>(identity, source, signal).ingress;
}

/** Start the independent producer channel from the original authenticated controller delivery. */
export function createPrivateNativeCaptureIngressFromDelivery(identity: PrivateRoleIdentity, delivery: PrivateNativeCaptureDelivery,
  signal?: AbortSignal) {
  const owned = nativeCaptureDeliveries.get(delivery);
  insist(owned && owned.identity === identity && owned.acknowledgement === "accepted" && !owned.started && !signal?.aborted
    && workloadResponseActive(owned.session.controller.signal, owned.deadline) && owned.requireCurrent);
  owned.requireCurrent();
  const { ingress, reserveReplay, checkCategoryPolicy, storeReservedEvidence } = createNativeCaptureProducerIngress<PrivateNativeDeliveredCaptureIntake>(identity, owned.source, signal, {
    requireActive() {
      owned.requireCurrent?.();
      insist(sessions.get(identity) === owned.session && !owned.ownerSignal?.aborted
        && workloadResponseActive(owned.session.controller.signal, owned.deadline));
    },
    refresh: (abortSignal) => refreshCaptureDelivery(owned, abortSignal),
    deadline: owned.deadline, ownerSignal: owned.ownerSignal, controllerSocket: owned.socket
  });
  owned.started = true;
  return Object.freeze({ ...ingress, reserveReplay, checkCategoryPolicy, storeReservedEvidence });
}

function createNativeCaptureProducerIngress<Intake extends PrivateNativeCaptureIntake | PrivateNativeDeliveredCaptureIntake>(
  identity: PrivateRoleIdentity, source: NativeCaptureSource, signal?: AbortSignal,
  delivery?: { requireActive(): void; refresh(signal: AbortSignal): Promise<{ current: CurrentDeployment; requireCurrent(): number }>;
    deadline: NativeWorkloadDeadline; ownerSignal: AbortSignal | undefined; controllerSocket: TLSSocket }) {
  try {
    const { session, binding } = payloadSession(identity, "capture");
    const endpoint = binding.endpoints.find((entry) => entry.purpose === "capture");
    insist(endpoint && binding.nativeStage && !signal?.aborted);
    const { origin, tlsSpkiSha256 } = endpoint;
    const requireSocket = (socket: TLSSocket) => {
      if (delivery) {
        insist(socket !== delivery.controllerSocket);
        requireNativeWorkloadSocket(socket, tlsSpkiSha256);
      } else requireCaptureSocket(socket, tlsSpkiSha256);
    };
    const sourceBytes = {
      admission: snapshotBytes(source.admission, MAX_DOCUMENT),
      signedPublicEnvelope: snapshotBytes(source.signedPublicEnvelope, PRIVATE_PROVENANCE_LIMITS.publicEnvelope)
    };
    type Pending = ReturnType<typeof captureChallengeRequest.parse> & { challengeId: string; nonce: string; origin: string; expires: number };
    const challenges = new WeakMap<TLSSocket, Pending>();
    const intakes = new WeakMap<Intake, { socket: TLSSocket; replay: NativeCaptureReplayIntent; signal: AbortSignal;
      requireActive(): number; refreshReplay(signal: AbortSignal): Promise<void>; discard: () => void;
      checkCategoryPolicy(policyBytes: Uint8Array): ReturnType<typeof verifyNativeCaptureProducerCategoryPolicy>;
      store(policy: Buffer, signal: AbortSignal): Promise<NativeCaptureReceiptUpload>;
      reservation?: "attempted" | PrivateNativeCaptureReplayReservation }>();
    let claimed = false;

    function challenge(socket: TLSSocket, request: Uint8Array) {
      try {
        payloadSession(identity, "capture"); requireSocket(socket);
        delivery?.requireActive();
        insist(!signal?.aborted && !claimed && !captureConnections.has(socket));
        const input = captureChallengeRequest.parse(parsePrivateControl(request));
        const pending = { ...input, origin, challengeId: randomUUID(), nonce: randomBytes(32).toString("base64"),
          expires: Math.min(Date.now() + binding.policy.challengeMaxSeconds * 1000, session.expires) };
        captureConnections.add(socket);
        challenges.set(socket, pending);
        return Object.freeze({ challengeId: pending.challengeId, nonce: pending.nonce, origin });
      } catch { throw new PrivateIdentityError(); }
    }

    async function admit(socket: TLSSocket, body: NativeCaptureSubmission, requestSignal?: AbortSignal): Promise<Intake> {
      let rejectedEvidence: Buffer | undefined;
      try {
        const started = handoffClock();
        payloadSession(identity, "capture"); requireSocket(socket);
        delivery?.requireActive();
        const pending = challenges.get(socket);
        insist(pending && started.wall < pending.expires && !claimed && !signal?.aborted && !requestSignal?.aborted);
        challenges.delete(socket);
        const owned = {
          proof: snapshotBytes(body.proof, MAX_DOCUMENT), submission: snapshotBytes(body.submission, MAX_DOCUMENT),
          evidence: snapshotBytes(body.evidence, PRIVATE_PROVENANCE_LIMITS.input)
        };
        rejectedEvidence = owned.evidence;
        const proof = verifyCaptureProducer(session.installed, pending, owned, new Date(started.wall));
        const deadline = Math.min(proof.expires, pending.expires, session.expires, delivery?.deadline.expires ?? Infinity);
        const operationDeadline = Math.min(deadline, started.wall + DEADLINE);
        const parents = [session.controller.signal, signal, requestSignal, delivery?.ownerSignal].filter((parent) => parent !== undefined);
        const connection = new AbortController();
        const close = () => connection.abort();
        const remaining = Math.min(operationDeadline - handoffTime(started, handoffClock()),
          delivery ? delivery.deadline.monotonicExpires - performance.now() : Infinity);
        insist(remaining > 0);

        let current: CurrentDeployment;
        let requireCurrent: (() => number) | undefined;
        socket.once("close", close);
        try {
          const result = await bounded([connection.signal, ...parents], async (abortSignal) => delivery
            ? delivery.refresh(abortSignal) : { current: await fresh(session, abortSignal), requireCurrent: undefined }, remaining);
          current = result.current;
          requireCurrent = result.requireCurrent;
        } finally {
          socket.removeListener("close", close);
        }

        function liveTime() {
          requireSocket(socket);
          delivery?.requireActive();
          requireCurrent?.();
          insist(sessions.get(identity) === session && !claimed && !connection.signal.aborted
            && parents.every((parent) => !parent.aborted));
          const observed = handoffClock();
          const effective = handoffTime(started, observed);
          insist(observed.wall >= Date.parse(current.verifiedAt) && effective < operationDeadline);
          return { wall: observed.wall, effective };
        }

        // No ownership is granted during provider checks or temporary listener cleanup.
        const intake = Object.freeze({}) as Intake;
        let timer: ReturnType<typeof setTimeout> | undefined;
        let discarded = false;
        const discard = () => {
          discarded = true;
          intakes.delete(intake);
          clearTimeout(timer);
          connection.abort();
          owned.evidence.fill(0);
          socket.removeListener("close", discard);
          for (const parent of parents) parent.removeEventListener("abort", discard);
        };
        try {
          socket.once("close", discard);
          for (const parent of parents) parent.addEventListener("abort", discard, { once: true });
          const { wall, effective } = liveTime();
          const verified = verifyNativeCaptureScope(current, sourceBytes, pending, owned, new Date(wall));
          let expires = Math.min(deadline, verified.expires);
          if (effective > wall) {
            expires = Math.min(expires, verifyNativeCaptureScope(current, sourceBytes, pending, owned, new Date(effective)).expires);
          }
          inspectCurrentDeployment(current, new Date(liveTime().effective));
          const finalTime = liveTime().effective;
          insist(!discarded && finalTime < expires);
          timer = setTimeout(discard, Math.min(expires - finalTime,
            delivery ? delivery.deadline.monotonicExpires - performance.now() : Infinity));
          timer.unref();
          const requireActive = () => {
            requireSocket(socket);
            delivery?.requireActive();
            insist(!discarded && sessions.get(identity) === session && !connection.signal.aborted
              && parents.every((parent) => !parent.aborted));
            const observed = handoffClock();
            const live = Math.max(handoffTime(started, observed), requireCurrent?.() ?? 0);
            const remaining = Math.min(expires - live, delivery ? delivery.deadline.monotonicExpires - observed.elapsed : Infinity);
            insist(observed.wall >= Date.parse(current.verifiedAt) && remaining > 0);
            inspectCurrentDeployment(current, new Date(live));
            return remaining;
          };
          const refreshReplay = async (abortSignal: AbortSignal) => {
            insist(delivery && !abortSignal.aborted);
            requireActive();
            const refreshed = await delivery.refresh(abortSignal);
            insist(!abortSignal.aborted);
            requireActive();
            const now = Math.max(handoffTime(started, handoffClock()), refreshed.requireCurrent());
            const scope = verifyNativeCaptureScope(refreshed.current, sourceBytes, pending, owned, new Date(now));
            insist(controlWire(scope.replay).equals(controlWire(verified.replay)));
            expires = Math.min(expires, scope.expires);
            current = refreshed.current;
            requireCurrent = refreshed.requireCurrent;
            requireActive();
          };
          const checkCategoryPolicy = (policyBytes: Uint8Array) => {
            requireActive();
            const now = Math.max(handoffTime(started, handoffClock()), requireCurrent?.() ?? 0);
            const result = verifyNativeCaptureProducerCategoryPolicy(current, sourceBytes, policyBytes, owned.evidence,
              verified.replay.submission.producerId, new Date(now));
            requireActive();
            return result;
          };
          const store = async (policy: Buffer, abortSignal: AbortSignal) => {
            insist(delivery);
            await refreshReplay(abortSignal);
            checkCategoryPolicy(policy);
            const activeTime = () => {
              requireActive();
              return new Date(Math.max(handoffTime(started, handoffClock()), requireCurrent?.() ?? 0));
            };
            const plan = prepareNativeCaptureKey(current, sourceBytes, activeTime());
            const sealed = await sealReservedNativeEvidence(session, plan, owned.evidence, activeTime, refreshReplay, abortSignal);
            const refreshCapture = async (sendSignal: AbortSignal) => {
              requireActive();
              const refreshed = await delivery.refresh(sendSignal);
              refreshed.requireCurrent();
              requireActive();
            };
            try {
              const capturedAt = new Date(wall).toISOString();
              const storage = await putPrivateCiphertext(identity, sealed, { captureId: randomUUID(), capturedAt,
                retainUntil: new Date(wall + RETENTION_MS).toISOString() }, abortSignal, refreshCapture);
              requireActive();
              const upload = nativeCaptureReceiptUploadSchema.parse({ storage, capturedAt,
                ciphertextEnvelopeSha256: controlHash(sealed), contentLength: sealed.byteLength });
              return Object.freeze({ ...upload, storage: Object.freeze(upload.storage) });
            } finally { sealed.fill(0); }
          };
          intakes.set(intake, { socket, replay: verified.replay, signal: connection.signal, requireActive, refreshReplay,
            checkCategoryPolicy, store, discard });
          claimed = true;
          rejectedEvidence = undefined;
          return intake;
        } catch (error) {
          discard();
          throw error;
        }
      } catch { throw new PrivateIdentityError(); }
      finally { rejectedEvidence?.fill(0); }
    }

    async function reserveReplay(socket: TLSSocket, intake: Intake,
      requestSignal?: AbortSignal): Promise<PrivateNativeCaptureReplayReservation> {
      try {
        const owned = intakes.get(intake);
        insist(delivery && owned?.socket === socket && owned.reservation === undefined);
        // Claim before inspecting socket methods, caller inputs or any asynchronous provider.
        owned.reservation = "attempted";
        insist(requestSignal === undefined || requestSignal instanceof AbortSignal);
        const requireActive = () => {
          insist(intakes.get(intake) === owned && !requestSignal?.aborted);
          const remaining = owned.requireActive();
          insist(intakes.get(intake) === owned && !requestSignal?.aborted);
          return remaining;
        };
        const remaining = owned.requireActive();
        requireActive();
        const { accountId, buckets, keys } = binding.aws;
        const parents = requestSignal ? [owned.signal, requestSignal] : [owned.signal];
        await bounded(parents, async (abortSignal) => {
          const requireOpen = () => {
            insist(!abortSignal.aborted);
            return requireActive();
          };
          await reserveNativeCaptureReplayMarkers(owned.replay, { bucket: buckets.state, accountId, serviceKey: keys.serviceArn },
            async (_key, _version, execute, policy) => {
              await owned.refreshReplay(abortSignal);
              const phaseSignal = AbortSignal.any([abortSignal, AbortSignal.timeout(Math.ceil(requireOpen()))]);
              const lease = await exchange(session, policy, phaseSignal);
              let destroyed = false;
              let cleanupFailed = false;
              const destroy = () => {
                if (destroyed) return;
                destroyed = true;
                try { lease.s3.destroy(); }
                catch { cleanupFailed = true; }
              };
              let leaseSignal: AbortSignal | undefined;
              try {
                const leaseRemaining = Math.min(lease.expires - Date.now(), requireOpen());
                insist(leaseRemaining > 0);
                leaseSignal = AbortSignal.any([phaseSignal, AbortSignal.timeout(Math.ceil(leaseRemaining))]);
                leaseSignal.addEventListener("abort", destroy, { once: true });
                insist(!leaseSignal.aborted);
                const result = await execute(lease.s3, leaseSignal, async (sendSignal) => {
                  await owned.refreshReplay(sendSignal);
                  requireOpen();
                  insist(!sendSignal.aborted && Date.now() < lease.expires);
                });
                requireOpen();
                insist(!leaseSignal.aborted && Date.now() < lease.expires);
                return result;
              } finally {
                leaseSignal?.removeEventListener("abort", destroy);
                destroy();
                insist(!cleanupFailed);
              }
            }, requireOpen);
          await owned.refreshReplay(abortSignal);
          requireOpen();
        }, remaining);
        requireActive();
        const reservation = Object.freeze({}) as PrivateNativeCaptureReplayReservation;
        owned.reservation = reservation;
        return reservation;
      } catch { throw new PrivateIdentityError(); }
    }

    const ingress = Object.freeze({
      origin, challenge, admit,
      /** Read the verified replay intent. A durable consumer is still required before encryption. */
      readReplayIntent(socket: TLSSocket, intake: Intake) {
        try {
          const owned = intakes.get(intake);
          insist(delivery && owned?.socket === socket);
          owned.requireActive();
          insist(intakes.get(intake) === owned && payloadSession(identity, "capture").session === session);
          return owned.replay;
        } catch { throw new PrivateIdentityError(); }
      },
      discard(socket: TLSSocket, intake: Intake) {
        const owned = intakes.get(intake);
        insist(owned?.socket === socket);
        owned.discard();
      }
    });
    /** Check the captured bytes against the enrolled policy. This returns digests and categories only. */
    function checkCategoryPolicy(socket: TLSSocket, intake: Intake, reservation: PrivateNativeCaptureReplayReservation,
      policyBytes: Uint8Array) {
      try {
        const owned = intakes.get(intake);
        insist(delivery && owned?.socket === socket && typeof owned.reservation === "object" && owned.reservation === reservation);
        return owned.checkCategoryPolicy(policyBytes);
      } catch { throw new PrivateIdentityError(); }
    }

    async function storeReservedEvidence(socket: TLSSocket, intake: Intake, reservation: PrivateNativeCaptureReplayReservation,
      policyBytes: Uint8Array, requestSignal?: AbortSignal): Promise<NativeCaptureReceiptUpload> {
      try {
        const owned = intakes.get(intake);
        insist(delivery && owned?.socket === socket && typeof owned.reservation === "object" && owned.reservation === reservation);
        // Claim before calling socket methods or inspecting input. An uncertain outcome remains consumed.
        owned.reservation = "attempted";
        try {
          insist(requestSignal === undefined || requestSignal instanceof AbortSignal);
          const remaining = owned.requireActive();
          const policy = snapshotBytes(policyBytes, MAX_DOCUMENT);
          const parents = requestSignal ? [owned.signal, requestSignal] : [owned.signal];
          return await bounded(parents, (signal) => owned.store(policy, signal), remaining);
        } finally { owned.discard(); }
      } catch { throw new PrivateIdentityError(); }
    }

    return { ingress, reserveReplay, checkCategoryPolicy, storeReservedEvidence };
  } catch { throw new PrivateIdentityError(); }
}

/** Only the original capture role receives a key response and supplies the privately held intake buffer. */
async function sealReservedNativeEvidence(session: Session, plan: ReturnType<typeof prepareNativeCaptureKey>, evidence: Buffer,
  activeTime: () => Date, refresh: (signal: AbortSignal) => Promise<void>, signal: AbortSignal) {
  const lease = await exchange(session, plan.sessionPolicy, signal, true);
  const closeKms = closeResourceOnAbort(signal, () => lease.kms?.destroy());
  const closeS3 = closeResourceOnAbort(signal, () => lease.s3.destroy());
  let ciphertext: Buffer | undefined;
  try {
    await refresh(signal);
    const at = activeTime();
    insist(lease.kms && !signal.aborted && at.getTime() < lease.expires);
    const leaseSignal = AbortSignal.any([signal, AbortSignal.timeout(Math.ceil(lease.expires - at.getTime()))]);
    const result = await lease.kms.send(plan.takeRequest(at, leaseSignal), { abortSignal: leaseSignal });
    const clearKey = closeResourceOnAbort(leaseSignal, () => {
      try { if (result.Plaintext instanceof Uint8Array) result.Plaintext.fill(0); }
      finally { if (result.CiphertextBlob instanceof Uint8Array) result.CiphertextBlob.fill(0); }
    });
    try {
      insist(!leaseSignal.aborted);
      await refresh(leaseSignal);
      const now = activeTime();
      insist(!leaseSignal.aborted && now.getTime() < lease.expires);
      ciphertext = plan.seal(result, evidence, now, leaseSignal);
      return ciphertext;
    } finally { clearKey(); }
  } finally {
    try {
      try { closeKms(); }
      finally { closeS3(); }
    } catch (error) { ciphertext?.fill(0); throw error; }
  }
}

function immutableObjectPolicy(session: Session, bucket: string, key: string, versionId: string | undefined,
  retainUntil?: string, includeConfig = true) {
  const { binding } = enrollment(session.installed);
  const resource = `arn:aws:s3:::${bucket}/${key}`;
  const policy = includeConfig ? JSON.parse(sessionPolicy(session.installed)) : { Version: "2012-10-17", Statement: [] };
  if (versionId === undefined) {
    const retention = { StringEquals: { "s3:object-lock-mode": "GOVERNANCE" },
      DateEquals: { "s3:object-lock-retain-until-date": retainUntil } };
    policy.Statement.push({ Effect: "Allow", Action: "s3:PutObject", Resource: resource,
      Condition: { ...retention, Null: { "s3:if-none-match": "false" }, StringEquals: {
        ...retention.StringEquals, "s3:x-amz-server-side-encryption": "aws:kms",
        "s3:x-amz-server-side-encryption-aws-kms-key-id": binding.aws.keys.serviceArn
      } } }, { Effect: "Allow", Action: "s3:PutObjectRetention", Resource: resource, Condition: retention });
  } else {
    policy.Statement.push({ Effect: "Allow", Action: "s3:GetObjectVersion", Resource: resource,
      Condition: { StringEquals: { "s3:VersionId": versionId } } },
    // S3 exposes no version-id IAM condition for retention metadata; the fixed request still pins it.
    { Effect: "Allow", Action: "s3:GetObjectRetention", Resource: resource });
  }
  policy.Statement.push({ Effect: "Allow", Action: versionId === undefined ? "kms:GenerateDataKey" : "kms:Decrypt",
    Resource: binding.aws.keys.serviceArn, Condition: { StringEquals: {
      "kms:ViaService": `s3.${REGION}.amazonaws.com`, "kms:CallerAccount": binding.aws.accountId,
      "kms:EncryptionContext:aws:s3:arn": resource
    } } });
  return JSON.stringify(policy);
}
async function fresh(session: Session, signal: AbortSignal, assertLive?: () => void, clock?: GitHubClock) {
  assertLive?.();
  insist(!signal.aborted && !session.controller.signal.aborted && Date.now() < session.expires);
  await nativeContext(session, signal, undefined, clock);
  assertLive?.();
  return await pointer(session, signal, assertLive);
}
/** Authenticate the local capture worker and verify the controller's record before accepting a producer submission. */
export async function verifyPrivateRoleNativeCaptureAdmission(identity: PrivateRoleIdentity, bytes: Uint8Array,
  signal?: AbortSignal) {
  try {
    const { session, binding } = payloadSession(identity, "capture");
    insist(binding.nativeStage && bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_DOCUMENT);
    const record = Buffer.from(bytes);
    return await bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const current = await fresh(session, abortSignal);
      insist(!abortSignal.aborted && Date.now() < session.expires);
      return verifyNativeCaptureAdmission(record, current, new Date());
    });
  } catch { throw new PrivateIdentityError(); }
}
function clientKey(bytes: Uint8Array, keyArn: string) {
  const value = parseCanonical(bytes, PRIVATE_PROVENANCE_LIMITS.envelope, 5) as { header?: { kmsKeyArn?: unknown } };
  insist(value?.header?.kmsKeyArn === keyArn);
}
function normalizedObject(output: Json) {
  insist(output.DeleteMarker !== true && output.ContentRange === undefined && output.PartsCount === undefined
    && output.BucketKeyEnabled !== true && output.SSECustomerAlgorithm === undefined);
  return { statusCode: output.$metadata?.httpStatusCode, VersionId: output.VersionId,
    ChecksumSHA256: output.ChecksumSHA256, ChecksumType: output.ChecksumType,
    ServerSideEncryption: output.ServerSideEncryption, SSEKMSKeyId: output.SSEKMSKeyId,
    ...(output.BucketKeyEnabled === undefined ? {} : { BucketKeyEnabled: output.BucketKeyEnabled }) };
}
/** Fixed SDK upload; intent is checked data, not capture admission or a receipt. Never retry an uncertain write. */
export async function putPrivateRoleCiphertext(identity: PrivateRoleIdentity, bytes: Uint8Array,
  intent: PrivateCaptureStorageIntent, signal?: AbortSignal): Promise<PrivateCiphertextStorage> {
  return putPrivateCiphertext(identity, bytes, intent, signal);
}

async function putPrivateCiphertext(identity: PrivateRoleIdentity, bytes: Uint8Array, intent: PrivateCaptureStorageIntent,
  signal?: AbortSignal, refreshCapture?: (signal: AbortSignal) => Promise<void>): Promise<PrivateCiphertextStorage> {
  try {
    const { session, binding, config } = payloadSession(identity, "capture");
    insist(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= PRIVATE_PROVENANCE_LIMITS.envelope);
    // The hosted continuation already holds the sole reference to its sealed buffer and clears it on exit.
    const owned = refreshCapture && Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    const admitted = structuredClone(intent);
    clientKey(owned, binding.aws.keys.clientArn);
    const captured = Date.parse(timestamp.parse(admitted.capturedAt));
    insist(captured <= Date.now() && Date.now() - captured <= binding.policy.clockSkewSeconds * 1000
      && admitted.retainUntil === new Date(captured + RETENTION_MS).toISOString());
    return await bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const refreshWriter = refreshCapture ?? ((signal: AbortSignal) => fresh(session, signal));
      const send = async (request: PrivatePutObjectRequest, sendSignal: AbortSignal) => {
        await refreshWriter(sendSignal);
        // Hosted capture refreshes configuration under its original authenticated role.
        const policy = immutableObjectPolicy(session, binding.aws.buckets.payload, request.Key, undefined,
          admitted.retainUntil, refreshCapture === undefined);
        const lease = await exchange(session, policy, sendSignal);
        try {
          if (refreshCapture) await refreshCapture(sendSignal);
          else await pointer({ ...session, ...lease }, sendSignal);
          insist(!sendSignal.aborted && Date.now() < lease.expires && Date.now() - captured <= binding.policy.clockSkewSeconds * 1000);
          const result = await lease.s3.send(new PutObjectCommand({ ...request,
            ObjectLockRetainUntilDate: new Date(request.ObjectLockRetainUntilDate) }), { abortSignal: sendSignal });
          const normalized = normalizedObject(result);
          await refreshWriter(sendSignal);
          return normalized;
        } finally { lease.s3.destroy(); }
      };
      const writer = createPrivateCiphertextWriter(config, { region: REGION, async putObject(request, writerSignal) {
        const sendSignal = AbortSignal.any([abortSignal, writerSignal]);
        const clear = refreshCapture ? closeResourceOnAbort(sendSignal, () => request.Body.fill(0)) : undefined;
        try { return await send(request, sendSignal); }
        finally { clear?.(); }
      } });
      return await writer.put(owned, admitted);
    }, 30_000);
  } catch { throw new PrivateIdentityError(); }
}
function clientKeyReadPolicy(clientArn: string, context: PrivateProvenanceKeyContext) {
  const entries = Object.entries(context);
  return JSON.stringify({ Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: "kms:Decrypt", Resource: clientArn, Condition: {
      StringEquals: { "kms:EncryptionAlgorithm": "SYMMETRIC_DEFAULT", ...Object.fromEntries(
        entries.map(([key, value]) => [`kms:EncryptionContext:${key}`, value])) },
      "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": entries.map(([key]) => key) }
    } }
  ] });
}

async function readExactPayload(payload: ReturnType<typeof payloadSession>, locator: PrivateCiphertextStorage, captured: number,
  abortSignal: AbortSignal, reservation?: { expires: number; revalidate: () => Promise<void> }) {
  const { session, binding, config } = payload;
  let lease: Awaited<ReturnType<typeof exchange>> | undefined;
  let closeBody: (() => void) | undefined;
  let deadline = Math.min(session.expires, captured + RETENTION_MS, reservation?.expires ?? Infinity);
  const live = (signal: AbortSignal) => insist(!signal.aborted && captured <= Date.now() && Date.now() < deadline);
  const verifier = createPrivateCiphertextVerifier(config, {
    region: REGION,
    async getObject(request, streamSignal) {
      const signal = AbortSignal.any([abortSignal, streamSignal]);
      const current = await fresh(session, signal);
      deadline = Math.min(deadline, Date.parse(current.pointer.validUntil));
      live(signal);
      insist(text(request.VersionId, 1024) && !request.VersionId.includes("${"));
      const policy = immutableObjectPolicy(session, binding.aws.buckets.payload, request.Key, request.VersionId, undefined, false);
      const scoped = await exchange(session, policy, signal);
      if (signal.aborted) { scoped.s3.destroy(); throw new PrivateIdentityError(); }
      lease = scoped;
      const active = await pointer(session, signal);
      deadline = Math.min(deadline, lease.expires, Date.parse(active.pointer.validUntil));
      if (reservation) await reservation.revalidate();
      live(signal);
      const output = await lease.s3.send(new GetObjectCommand(request), { abortSignal: signal });
      const body = output.Body;
      const destroy = () => { if (body && "destroy" in body && typeof body.destroy === "function") body.destroy(); };
      if (signal.aborted) { destroy(); throw new PrivateIdentityError(); }
      signal.addEventListener("abort", destroy, { once: true });
      closeBody = () => { signal.removeEventListener("abort", destroy); destroy(); };
      const normalized = normalizedObject(output);
      insist(output.LastModified instanceof Date && Number.isFinite(output.LastModified.getTime())
        && Math.abs(output.LastModified.getTime() - captured) <= binding.policy.clockSkewSeconds * 1000
        && output.LastModified.getTime() <= Date.now() + binding.policy.clockSkewSeconds * 1000
        && body && Symbol.asyncIterator in body);
      return { ...normalized, ContentLength: output.ContentLength, Body: {
        async *[Symbol.asyncIterator]() {
          for await (const chunk of body as AsyncIterable<Uint8Array>) { live(signal); yield chunk; }
        }
      } };
    },
    async getObjectRetention(request, streamSignal) {
      const signal = AbortSignal.any([abortSignal, streamSignal]);
      live(signal);
      insist(lease);
      const output = await lease.s3.send(new GetObjectRetentionCommand(request), { abortSignal: signal });
      live(signal);
      const date = output.Retention?.RetainUntilDate;
      insist(date instanceof Date && Number.isFinite(date.getTime()) && date.getTime() === captured + RETENTION_MS);
      return { statusCode: output.$metadata?.httpStatusCode,
        Retention: { Mode: output.Retention?.Mode, RetainUntilDate: date.toISOString() } };
    }
  });
  try {
    const result = await verifier.read(locator);
    clientKey(result.bytes, binding.aws.keys.clientArn);
    const current = await fresh(session, abortSignal);
    deadline = Math.min(deadline, Date.parse(current.pointer.validUntil));
    live(abortSignal);
    return result;
  } finally {
    closeBody?.();
    lease?.s3.destroy();
  }
}

/** Ciphertext-only verifier. No receipt signing, client-key unwrap, plaintext or caller SDK client. */
export async function inspectPrivateRoleCiphertext(identity: PrivateRoleIdentity, storage: PrivateCiphertextStorage,
  capturedAt: string, signal?: AbortSignal): Promise<PrivateCiphertextInspection> {
  try {
    const payload = payloadSession(identity, "ciphertext-verifier");
    const locator = structuredClone(storage); const captured = Date.parse(timestamp.parse(capturedAt));
    insist(captured <= Date.now() && Date.now() < captured + RETENTION_MS);
    return await bounded([payload.session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const { inspection } = await readExactPayload(payload, locator, captured, abortSignal);
      return inspection;
    }, 30_000);
  } catch { throw new PrivateIdentityError(); }
}

type ApprovalRecord = ReturnType<typeof parsePrivateApprovalStateRecord>;
function checkApprovalKey(key: string) {
  insist(typeof key === "string" && /^approvals\/[0-9a-f]{64}\.json(?![\s\S])/.test(key));
}
function stateEtag(value: unknown): string {
  insist(typeof value === "string" && /^"[\x21\x23-\x7e]{1,1022}"(?![\s\S])/.test(value));
  return value;
}
function stateRecord(key: string, bytes: Uint8Array, epoch: number): ApprovalRecord {
  const state = parsePrivateApprovalStateRecord(bytes);
  insist(state.configEpoch === epoch && privateApprovalStateKey(state.delegationId, state.approvalId) === key);
  return state;
}
function stateSession(identity: PrivateRoleIdentity) {
  const session = sessions.get(identity);
  insist(session && !session.controller.signal.aborted && Date.now() < session.expires);
  const { binding, workload } = enrollment(session.installed); insist(workload.purpose === "read-broker");
  return { session, binding };
}
function statePolicy(session: Session, key: string, operation: "read" | "create" | "replace") {
  const { binding } = enrollment(session.installed);
  const resource = `arn:aws:s3:::${binding.aws.buckets.state}/${key}`;
  const policy = JSON.parse(sessionPolicy(session.installed));
  if (operation !== "create") policy.Statement.push({ Effect: "Allow", Action: "s3:GetObject", Resource: resource });
  if (operation !== "read") policy.Statement.push({ Effect: "Allow", Action: "s3:PutObject", Resource: resource,
    Condition: { Null: { [operation === "create" ? "s3:if-none-match" : "s3:if-match"]: "false" },
      StringEquals: { "s3:x-amz-server-side-encryption": "aws:kms",
        "s3:x-amz-server-side-encryption-aws-kms-key-id": binding.aws.keys.serviceArn } } });
  const actions = operation === "read" ? ["kms:Decrypt"] : operation === "create" ? ["kms:GenerateDataKey"]
    : ["kms:Decrypt", "kms:GenerateDataKey"];
  policy.Statement.push({ Effect: "Allow", Action: actions, Resource: binding.aws.keys.serviceArn,
    Condition: { StringEquals: { "kms:ViaService": `s3.${REGION}.amazonaws.com`,
      "kms:CallerAccount": binding.aws.accountId, "kms:EncryptionContext:aws:s3:arn": resource } } });
  return JSON.stringify(policy);
}
function stateMetadata(output: Json, session: Session, checksum?: string) {
  const { binding } = enrollment(session.installed); const value = normalizedObject(output);
  insist(value.statusCode === 200 && text(value.VersionId, 1024) && value.VersionId !== "null"
    && value.ChecksumType === "FULL_OBJECT" && typeof value.ChecksumSHA256 === "string"
    && value.ServerSideEncryption === "aws:kms" && value.SSEKMSKeyId === binding.aws.keys.serviceArn
    && (checksum === undefined || value.ChecksumSHA256 === checksum));
  return { etag: stateEtag(output.ETag), versionId: value.VersionId };
}
async function readApprovalObject(session: Session, key: string, signal: AbortSignal) {
  insist(!signal.aborted && Date.now() < session.expires);
  const { binding } = enrollment(session.installed);
  let output;
  try {
    output = await session.s3.send(new GetObjectCommand({ Bucket: binding.aws.buckets.state, Key: key,
      ExpectedBucketOwner: binding.aws.accountId, ChecksumMode: "ENABLED" }), { abortSignal: signal });
  } catch (error) {
    const e = error as { name?: unknown; $metadata?: { httpStatusCode?: unknown } };
    // A missing key is commonly 403 without ListBucket. Never turn that denial into absence.
    if (!signal.aborted && e?.name === "NoSuchKey" && e.$metadata?.httpStatusCode === 404) return null;
    throw new PrivateIdentityError();
  }
  const body = output.Body;
  const destroy = () => { if (body && "destroy" in body && typeof body.destroy === "function") body.destroy(); };
  signal.addEventListener("abort", destroy, { once: true });
  try {
    const metadata = stateMetadata(output, session);
    insist(!signal.aborted && body && Symbol.asyncIterator in body && Number.isSafeInteger(output.ContentLength)
      && output.ContentLength! > 0 && output.ContentLength! <= MAX_DOCUMENT);
    const chunks: Buffer[] = []; let length = 0; let count = 0;
    for await (const chunk of body as AsyncIterable<Uint8Array>) {
      insist(!signal.aborted && Date.now() < session.expires && chunk instanceof Uint8Array && ++count <= MAX_DOCUMENT);
      length += chunk.byteLength; insist(length <= MAX_DOCUMENT); chunks.push(Buffer.from(chunk));
    }
    const bytes = Buffer.concat(chunks);
    insist(!signal.aborted && length === output.ContentLength
      && createHash("sha256").update(bytes).digest("base64") === output.ChecksumSHA256);
    const record = stateRecord(key, bytes, binding.epoch);
    return { bytes, ...metadata, record };
  } finally { signal.removeEventListener("abort", destroy); destroy(); }
}
function freshStateTime(state: ApprovalRecord, session: Session) {
  const updated = Date.parse(state.updatedAt); const now = Date.now();
  insist(updated <= now && now - updated <= enrollment(session.installed).binding.policy.clockSkewSeconds * 1000);
}
function stateTransition(prior: ApprovalRecord, next: ApprovalRecord) {
  for (const key of ["approvalId", "delegationId", "approvalSha256", "configEpoch", "requestId"] as const) insist(prior[key] === next[key]);
  insist(next.revision === prior.revision + 1 && Date.parse(next.updatedAt) >= Date.parse(prior.updatedAt));
  if (prior.state === "available" && next.state === "reserved") {
    insist(prior.operationId === null && next.operationId !== null && next.revocationSha256 === null);
  } else {
    insist(prior.operationId === next.operationId);
    insist((prior.state === "available" || prior.state === "reserved") && next.state === "revoked"
      || prior.state === "reserved" && (next.state === "spent" || next.state === "failed"));
  }
}
function conditionalStateConflict(error: unknown) {
  const e = error as { name?: unknown; $metadata?: { httpStatusCode?: unknown } };
  return e?.name === "PreconditionFailed" && e.$metadata?.httpStatusCode === 412
    || e?.name === "ConditionalRequestConflict" && e.$metadata?.httpStatusCode === 409;
}
/** Fixed state SDK capability; callers still need the authenticated approval/coordinator protocol. */
export function createPrivateRoleApprovalStore(identity: PrivateRoleIdentity, signal?: AbortSignal): PrivateApprovalStore {
  stateSession(identity); // Reject copied, disposed and wrong-role handles before creating a capability.
  const run = async <T>(key: string, operation: "read" | "create" | "replace",
    execute: (session: Session, abortSignal: AbortSignal) => Promise<T>): Promise<T> => {
    const { session } = stateSession(identity); checkApprovalKey(key);
    return bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      await fresh(session, abortSignal);
      const lease = await exchange(session, statePolicy(session, key, operation), abortSignal);
      try {
        const scoped = { ...session, ...lease }; await pointer(scoped, abortSignal);
        const value = await execute(scoped, abortSignal);
        await fresh(scoped, abortSignal); return value;
      } finally { lease.s3.destroy(); }
    }, 30_000);
  };
  const write = async (key: string, supplied: Uint8Array, conditional: { kind: "create" } | { kind: "replace"; etag: string }) => {
    try {
      const { binding, session } = stateSession(identity); checkApprovalKey(key);
      insist(supplied instanceof Uint8Array && supplied.byteLength > 0 && supplied.byteLength <= MAX_DOCUMENT);
      const bytes = Buffer.from(supplied); const next = stateRecord(key, bytes, binding.epoch);
      const etag = conditional.kind === "create" ? undefined : stateEtag(conditional.etag);
      if (etag === undefined) insist(next.revision === 0 && next.operationId === null
        && (next.state === "available" || next.state === "revoked" && next.requestId === null));
      freshStateTime(next, session);
      const result = await run(key, conditional.kind, async (scoped, abortSignal) => {
        if (etag !== undefined) {
          const prior = await readApprovalObject(scoped, key, abortSignal); insist(prior);
          if (prior.etag !== etag) return "conflict";
          stateTransition(prior.record, next);
        }
        await fresh(scoped, abortSignal); freshStateTime(next, scoped);
        const checksum = createHash("sha256").update(bytes).digest("base64");
        let output;
        try {
          output = await scoped.s3.send(new PutObjectCommand({ Bucket: binding.aws.buckets.state, Key: key,
            ExpectedBucketOwner: binding.aws.accountId, Body: bytes, ContentLength: bytes.length,
            ContentType: "application/json", ChecksumAlgorithm: "SHA256", ChecksumSHA256: checksum,
            ServerSideEncryption: "aws:kms", SSEKMSKeyId: binding.aws.keys.serviceArn, BucketKeyEnabled: false,
            ...(etag === undefined ? { IfNoneMatch: "*" } : { IfMatch: etag }) }), { abortSignal });
        } catch (error) {
          if (!abortSignal.aborted && conditionalStateConflict(error)) return "conflict";
          throw new PrivateIdentityError();
        }
        return stateMetadata(output, scoped, checksum);
      });
      if (result === "conflict") throw new PrivateStateConflict();
      return result.versionId;
    } catch (error) { if (error instanceof PrivateStateConflict) throw error; throw new PrivateIdentityError(); }
  };
  return Object.freeze({
    async read(key: string) {
      const value = await run(key, "read", (session, abortSignal) => readApprovalObject(session, key, abortSignal));
      return value === null ? null : { bytes: Buffer.from(value.bytes), etag: value.etag, versionId: value.versionId };
    },
    async create(key: string, bytes: Uint8Array) { await write(key, bytes, { kind: "create" }); },
    replace: (key: string, etag: string, bytes: Uint8Array) => write(key, bytes, { kind: "replace", etag })
  });
}

const workloadProof = z.object({
  ...controlBase("bootstrap-workload-proof"), workloadId: controlId, challengeId: controlId,
  nonce: z.string().regex(/^[A-Za-z0-9+/]{43}=$/), bodySha256: controlDigest,
  origin: controlText(512), audience: controlText(1024)
}).strict();

export interface PrivateAuditAdmission {
  readonly eventId: string;
}
type AuditSubmission = ReturnType<typeof verifyPrivateReadAuditSubmission>;
type AuditConnection = { identity: PrivateRoleIdentity; expires: number; socket: TLSSocket; brokerClaims: JWTPayload };
const auditAdmissions = new WeakMap<PrivateAuditAdmission, {
  submission: AuditSubmission
} & AuditConnection>();
export type VerifiedPrivateAuditStorage = Readonly<Omit<z.infer<typeof privateAuditAckSchema>, "domain" | "version" | "canonicalization">>;
const auditStorageEvidence = new WeakMap<VerifiedPrivateAuditStorage, AuditConnection & { eventAt: string }>();

function auditContext(identity: PrivateRoleIdentity) {
  const session = sessions.get(identity);
  insist(session && !session.controller.signal.aborted && Date.now() < session.expires);
  const { binding, workload } = enrollment(session.installed);
  insist(workload.purpose === "audit");
  const broker = binding.workloads.find((item) => item.purpose === "read-broker");
  const endpoint = binding.endpoints.find((item) => item.purpose === "audit");
  insist(broker && endpoint);
  return { session, binding, workload, broker, endpoint, keys: controlKeyring(session.installed) };
}
function controlKeyring(installed: InstalledDeployment): PrivateControlKey[] {
  return installed.keys.flatMap((key) => {
    switch (key.purpose) {
      case "deployment-root": case "requester-request": case "codex-read-approval": case "audit-ack":
      case "workload-transport": case "requester-transport":
        return [{ ownerId: key.ownerId, purpose: key.purpose, publicKey: key.publicJwk,
          notBefore: key.notBefore, notAfter: key.notAfter, revoked: key.revoked }];
      default: return [];
    }
  });
}
function verifyAuditScope(body: Uint8Array, binding: InstalledDeployment["binding"], auditOwnerId: string,
  brokerWorkloadId: string, keys: readonly PrivateControlKey[]) {
  const route = inspectPrivateReadAuditSubmission(body);
  const repository = binding.repositories.find((repo) => repo.nameWithOwner === route.repository);
  insist(repository);
  const observation: PrivateReadObservation = { configEpoch: binding.epoch, approvalMaxSeconds: binding.policy.approvalMaxSeconds,
    repositoryId: repository.id, repository: repository.nameWithOwner, requesterId: route.actorId,
    auditOwnerId, auditBucket: binding.aws.buckets.audit, auditPrefix: "events/", brokerWorkloadId, keys };
  const submission = verifyPrivateReadAuditSubmission(body, observation, new Date(), binding.policy.clockSkewSeconds);
  if (!submission.revoked) {
    const actor = binding.principals.find((p) => p.kind === "requester" && p.id === route.actorId);
    insist(actor && actor.repositoryIds.includes(repository.id) && submission.event.purposeId
      && actor.purposeIds.includes(submission.event.purposeId)
      && submission.categoryIds.every((category) => actor.categoryIds.includes(category)));
  }
  return { observation, submission };
}
function requirePinnedLocalTlsSocket(socket: TLSSocket, expectedSpkiSha256: string) {
  insist(socket instanceof TLSSocket && socket.encrypted && !socket.destroyed && socket.getProtocol());
  const certificate = socket.getX509Certificate();
  insist(certificate && createHash("sha256").update(certificate.publicKey.export({ type: "spki", format: "der" }))
    .digest("hex") === expectedSpkiSha256);
}

const requesterChallengeRequest = z.object({ requesterId: controlId, requestId: controlId }).strict();
const requestProof = z.object({
  ...controlBase("bootstrap-request-proof"), challengeId: controlId, nonce: z.string().regex(/^[A-Za-z0-9+/]{43}=$/),
  requestSha256: controlDigest, origin: controlText(512)
}).strict();
const encodedReadDocument = z.string().min(1).max(Math.ceil(MAX_DOCUMENT / 3) * 4).transform((value, context) => {
  const bytes = Buffer.from(value, "base64");
  if (!bytes.length || bytes.length > MAX_DOCUMENT || bytes.toString("base64") !== value) {
    context.addIssue({ code: "custom", message: "Invalid signed read document." });
    return z.NEVER;
  }
  return bytes;
});
const requesterReadSubmission = z.object({
  proof: encodedReadDocument, request: encodedReadDocument, approval: encodedReadDocument, delegation: encodedReadDocument
}).strict();
type RequesterChallenge = z.infer<typeof requesterChallengeRequest> & { challengeId: string; nonce: string; expires: number };
type RequesterHandoffClock = { wall: number; elapsed: number };
export interface PrivateRequesterReadAdmission {
  readonly requesterId: string;
  readonly requestId: string;
}
const readChallenges = new WeakSet<TLSSocket>();
const requesterAdmissions = new WeakMap<PrivateRequesterReadAdmission, {
  identity: PrivateRoleIdentity; socket: TLSSocket; documents: z.infer<typeof requesterReadSubmission>;
  challenge: RequesterChallenge; expires: number; started: RequesterHandoffClock;
  signal: AbortSignal | undefined; requestSignal: AbortSignal | undefined
}>();

function requesterContext(identity: PrivateRoleIdentity) {
  const { session, binding } = stateSession(identity);
  const endpoint = binding.endpoints.find((item) => item.purpose === "read");
  const audit = binding.workloads.find((item) => item.purpose === "audit");
  insist(endpoint && audit);
  return { session, binding, endpoint, audit, keys: controlKeyring(session.installed) };
}

function verifyRequesterSubmission(context: ReturnType<typeof requesterContext>, pending: RequesterChallenge,
  documents: z.infer<typeof requesterReadSubmission>, now: Date) {
  const { binding, endpoint, session, audit, keys } = context;
  const actor = binding.principals.find((item) => item.kind === "requester" && item.id === pending.requesterId);
  insist(actor);
  const proof = verifyPrivateControl(documents.proof, requestProof, "requester-transport", keys, now);
  const p = proof.payload;
  insist(proof.ownerId === actor.id && proof.fingerprint === actor.transportKeyFingerprint
    && p.challengeId === pending.challengeId && p.nonce === pending.nonce
    && p.origin === endpoint.origin && p.requestSha256 === controlHash(documents.request));
  // The signed request still needs semantic verification. Its repository only selects an enrolled registry entry.
  const wire = parsePrivateControl(documents.request) as { payload?: { subject?: { repository?: unknown } } };
  const repo = binding.repositories.find((item) => item.nameWithOwner === wire?.payload?.subject?.repository);
  insist(repo && actor.repositoryIds.includes(repo.id));
  const observation: PrivateReadObservation = {
    configEpoch: binding.epoch, approvalMaxSeconds: binding.policy.approvalMaxSeconds,
    repositoryId: repo.id, repository: repo.nameWithOwner, requesterId: actor.id,
    auditOwnerId: audit.id, brokerWorkloadId: session.installed.localWorkloadId, auditBucket: binding.aws.buckets.audit,
    auditPrefix: "events/", keys
  };
  const { request, requestKeyFingerprint } = verifyPrivateReadDocuments(documents, observation, now);
  insist(requestKeyFingerprint === actor.signingKeyFingerprint && request.requestId === pending.requestId
    && actor.purposeIds.includes(request.purposeId)
    && request.requestedCategoryIds.every((category) => actor.categoryIds.includes(category)));
  return { request, observation };
}

async function withRequesterConnection<T>(
  socket: TLSSocket, session: Session, parents: Array<AbortSignal | undefined>, deadline: number,
  operation: (signal: AbortSignal) => Promise<T>, milliseconds = DEADLINE
): Promise<T> {
  const connection = new AbortController();
  const close = () => connection.abort();
  socket.once("close", close);
  try {
    const remaining = deadline - Date.now();
    insist(remaining > 0 && !socket.destroyed);
    return await bounded([connection.signal, session.controller.signal, ...parents.filter((parent) => parent !== undefined)],
      operation, Math.min(remaining, milliseconds));
  } finally { socket.removeListener("close", close); }
}

const requesterHandoffClock = (): RequesterHandoffClock => ({ wall: Date.now(), elapsed: performance.now() });

function requesterHandoffTime(started: RequesterHandoffClock, now: RequesterHandoffClock) {
  insist(now.wall >= started.wall && now.elapsed >= started.elapsed);
  return Math.max(now.wall, Math.floor(started.wall + (now.elapsed - started.elapsed)));
}

async function prepareRequesterHandoff(identity: PrivateRoleIdentity, context: ReturnType<typeof requesterContext>,
  socket: TLSSocket, challenge: RequesterChallenge, documents: z.infer<typeof requesterReadSubmission>,
  parents: Array<AbortSignal | undefined>, admitted?: { expires: number; started: RequesterHandoffClock }) {
  const { session, endpoint } = context;
  const started = requesterHandoffClock();
  const originalExpiry = admitted?.expires ?? challenge.expires;
  const current = await withRequesterConnection(socket, session, parents, originalExpiry,
    (abortSignal) => fresh(session, abortSignal));
  const expires = Math.min(originalExpiry, Date.parse(current.pointer.validUntil), session.expires);
  // Bounded cleanup cancels its own signal. The original owners must still be live.
  return () => {
    requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
    insist(sessions.get(identity) === session && !session.controller.signal.aborted && parents.every((parent) => !parent?.aborted));
    const now = requesterHandoffClock();
    const operationTime = requesterHandoffTime(started, now);
    const effectiveTime = admitted ? Math.max(operationTime, requesterHandoffTime(admitted.started, now)) : operationTime;
    insist(now.wall >= Date.parse(current.verifiedAt) && operationTime < started.wall + DEADLINE && effectiveTime < expires);
    const { request, observation } = verifyRequesterSubmission(context, challenge, documents, new Date(now.wall));
    const effective = new Date(effectiveTime);
    inspectCurrentDeployment(current, effective);
    if (effectiveTime > now.wall) verifyRequesterSubmission(context, challenge, documents, effective);
    return { request, observation, expires, started };
  };
}

/** Same-connection requester proof and signed read scope. Receipt and release authority are established separately. */
export function createPrivateRequesterReadIngress(identity: PrivateRoleIdentity, signal?: AbortSignal) {
  const context = requesterContext(identity);
  const { session, binding, endpoint } = context;
  const challenges = new WeakMap<TLSSocket, RequesterChallenge>();
  function challenge(socket: TLSSocket, body: Uint8Array) {
    try {
      stateSession(identity); requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
      insist(!signal?.aborted && !readChallenges.has(socket));
      const input = requesterChallengeRequest.parse(parsePrivateControl(body, 65_536));
      const pending = { ...input, challengeId: randomUUID(), nonce: randomBytes(32).toString("base64"),
        expires: Math.min(Date.now() + binding.policy.challengeMaxSeconds * 1000, session.expires) };
      readChallenges.add(socket);
      challenges.set(socket, pending);
      return Object.freeze({ challengeId: pending.challengeId, nonce: pending.nonce, origin: endpoint.origin });
    } catch { throw new PrivateIdentityError(); }
  }
  async function admit(socket: TLSSocket, body: Uint8Array, requestSignal?: AbortSignal): Promise<PrivateRequesterReadAdmission> {
    try {
      stateSession(identity); requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
      const pending = challenges.get(socket);
      insist(pending && Date.now() < pending.expires && !signal?.aborted && !requestSignal?.aborted);
      challenges.delete(socket);
      const documents = requesterReadSubmission.parse(parsePrivateControl(body, 65_536));
      verifyRequesterSubmission(context, pending, documents, new Date());
      const verifyCurrent = await prepareRequesterHandoff(identity, context, socket, pending, documents, [signal, requestSignal]);
      const admission = Object.freeze({ requesterId: pending.requesterId, requestId: pending.requestId });
      const { expires, started } = verifyCurrent();
      requesterAdmissions.set(admission, { identity, socket, documents, challenge: pending, expires, started, signal, requestSignal });
      return admission;
    } catch { throw new PrivateIdentityError(); }
  }
  return Object.freeze({ origin: endpoint.origin, challenge, admit });
}

/** One-use retrieval of connection-bound read documents. This observation confers no payload or storage authority. */
export async function consumePrivateRequesterReadAdmission(
  identity: PrivateRoleIdentity, socket: TLSSocket, admission: PrivateRequesterReadAdmission, signal?: AbortSignal
): Promise<{ documents: PrivateReadDocuments; request: PrivateReadRequest; observation: PrivateReadObservation }> {
  try {
    const owned = requesterAdmissions.get(admission);
    insist(owned?.identity === identity && owned.socket === socket);
    requesterAdmissions.delete(admission);
    const context = requesterContext(identity);
    const { documents, challenge } = owned;
    requirePinnedLocalTlsSocket(socket, context.endpoint.tlsSpkiSha256);
    const verifyCurrent = await prepareRequesterHandoff(identity, context, socket, challenge, documents,
      [signal, owned.signal, owned.requestSignal], owned);
    const { request, observation } = verifyCurrent();
    return { documents: { request: documents.request, approval: documents.approval, delegation: documents.delegation }, request, observation };
  } catch { throw new PrivateIdentityError(); }
}

function historicalReadKeys(binding: InstalledDeployment["binding"], purpose: "public-manifest" | "capture-receipt", at: number, now: number, nativeStage = false) {
  insist(Number.isFinite(at) && at <= now);
  return binding.keys.filter((key) => key.purpose === purpose && !key.revoked && (key.nativeStage === true) === nativeStage
    && Date.parse(key.notBefore) <= at && at < Date.parse(key.notAfter)).map((key) => key.publicJwk);
}

interface BrokerReceiptDocuments {
  readonly signedPublicEnvelope: Uint8Array;
  readonly receipt: Uint8Array;
}
function verifiedBrokerReceipt(payload: ReturnType<typeof payloadSession>, request: PrivateReadRequest, documents: BrokerReceiptDocuments) {
  const { binding } = payload;
  const now = Date.now();
  insist(controlHash(documents.receipt) === request.receiptSha256);
  const publicEnvelope = signedPublicProvenanceSchema.parse(parseCanonical(documents.signedPublicEnvelope, PRIVATE_PROVENANCE_LIMITS.publicEnvelope, 8));
  const publicSignedAt = Date.parse(publicEnvelope.signature.signedAt);
  const base = privateProvenanceBinding({
    signedPublicEnvelope: documents.signedPublicEnvelope, expected: { ...request.subject, runId: request.runId },
    trustedPublicKeys: historicalReadKeys(binding, "public-manifest", publicSignedAt, now,
      publicEnvelope.manifest.execution.workflow === NATIVE_REVIEW_MARKER)
  });
  const wire = parseCanonical(documents.receipt, PRIVATE_PROVENANCE_LIMITS.receipt, 5) as { payload?: unknown };
  const signedAt = Date.parse(receiptPayloadSchema.parse(wire?.payload).signedAt);
  const receipt = verifyPrivateReceipt(documents.receipt, historicalReadKeys(binding, "capture-receipt", signedAt, now), base).payload;
  const captured = Date.parse(receipt.capturedAt);
  const retentionDeadline = Date.parse(receipt.retention.retainUntil);
  const locator = receipt.storage;
  insist(publicSignedAt <= signedAt && captured <= now && now < retentionDeadline && retentionDeadline === captured + RETENTION_MS
    && receipt.retention.policyId === binding.policy.retentionPolicyId && receipt.retention.mode === binding.policy.mode
    && locator.bucket === binding.aws.buckets.payload && locator.region === binding.aws.region
    && /^payloads\/captures\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json$/.test(locator.key)
    && text(locator.versionId, 1024) && locator.versionId !== "null" && !locator.versionId.includes("${")
    && controlWire(locator).equals(controlWire(request.storage)));
  return { base, receipt, captured, retentionDeadline };
}

async function decryptBrokerReceipt(payload: ReturnType<typeof payloadSession>, verified: ReturnType<typeof verifiedBrokerReceipt>,
  reservation: { expires: number; revalidate: () => Promise<void> }, signal: AbortSignal) {
  const { base, receipt, captured } = verified;
  const { session, binding } = payload;
  const kmsKeyArn = binding.aws.keys.clientArn;
  const context = privateProvenanceKeyContext(base);
  const { bytes, inspection } = await readExactPayload(payload, receipt.storage, captured, signal, reservation);
  insist(inspection.mode === receipt.retention.mode && inspection.retainUntil === receipt.retention.retainUntil);
  const expected = { base, kmsKeyArn, ciphertextEnvelopeSha256: receipt.ciphertextEnvelopeSha256 };
  const envelope = parsePrivateEnvelope(bytes, expected);
  await reservation.revalidate();
  insist(!signal.aborted && Date.now() < reservation.expires);
  const lease = await exchange(session, clientKeyReadPolicy(kmsKeyArn, context), signal, true);
  const closeKms = closeResourceOnAbort(signal, () => lease.kms?.destroy());
  const closeS3 = closeResourceOnAbort(signal, () => lease.s3.destroy());
  let plaintext: Buffer | undefined;
  try {
    let deadline: number;
    try {
      const current = await fresh(session, signal);
      deadline = Math.min(lease.expires, reservation.expires, Date.parse(current.pointer.validUntil));
      await reservation.revalidate();
      insist(lease.kms && !signal.aborted && Date.now() < deadline);
      const result = await lease.kms.send(new DecryptCommand({
        KeyId: kmsKeyArn, EncryptionAlgorithm: "SYMMETRIC_DEFAULT", EncryptionContext: { ...context },
        CiphertextBlob: Buffer.from(envelope.wrappedKey, "base64")
      }), { abortSignal: signal });
      const returned = result.Plaintext;
      try {
        insist(!signal.aborted && Date.now() < deadline && result.$metadata.httpStatusCode === 200 && result.KeyId === kmsKeyArn
          && result.EncryptionAlgorithm === "SYMMETRIC_DEFAULT" && result.CiphertextForRecipient === undefined
          && returned instanceof Uint8Array && returned.byteLength === 32);
        const key = Buffer.from(returned.buffer, returned.byteOffset, returned.byteLength);
        plaintext = decryptPrivateEnvelope(bytes, expected, key);
      } finally { if (returned instanceof Uint8Array) returned.fill(0); }
    } finally {
      try { closeKms(); }
      finally { closeS3(); }
    }
    insist(plaintext && !signal.aborted && Date.now() < deadline);
    const result = plaintext;
    plaintext = undefined;
    return result;
  } catch { throw new PrivateIdentityError(); }
  finally { plaintext?.fill(0); }
}

/**
 * Private broker continuation for an already-resolved receipt/public pair. A protected receipt lookup
 * must supply these bytes; the requester wire does not carry them or select a provider locator.
 * The returned buffer is owned by the TLS response handler and must be cleared after delivery.
 */
export async function readPrivateRoleBundle(identity: PrivateRoleIdentity, socket: TLSSocket, admission: PrivateRequesterReadAdmission,
  documents: BrokerReceiptDocuments, signal?: AbortSignal): Promise<Buffer> {
  let pendingPlaintext: Buffer | undefined;
  try {
    const owned = requesterAdmissions.get(admission);
    insist(owned?.identity === identity && owned.socket === socket);
    const payload = payloadSession(identity, "read-broker");
    const { session } = payload;
    const proof = {
      receipt: snapshotBytes(documents.receipt, PRIVATE_PROVENANCE_LIMITS.receipt),
      signedPublicEnvelope: snapshotBytes(documents.signedPublicEnvelope, PRIVATE_PROVENANCE_LIMITS.publicEnvelope)
    };
    const parentSignals = [signal, owned.signal, owned.requestSignal];
    const maximumReadTime = 120_000;
    const started = requesterHandoffClock();
    const ready = await withRequesterConnection(socket, session, parentSignals, owned.expires, async (abortSignal) => {
      const scope = await consumePrivateRequesterReadAdmission(identity, socket, admission, abortSignal);
      const verified = verifiedBrokerReceipt(payload, scope.request, proof);
      const { approval } = verifyPrivateReadDocuments(scope.documents, scope.observation, new Date());
      const decryptExpires = Math.min(owned.expires, verified.retentionDeadline, Date.parse(approval.expiresAt));
      const pinned = requesterContext(identity).endpoint.tlsSpkiSha256;
      const checkConnection = () => {
        insist(!abortSignal.aborted && Date.now() < owned.expires);
        requirePinnedLocalTlsSocket(socket, pinned);
      };
      const read = createPrivateReadCoordinator({
        state: createPrivateRoleApprovalStore(identity, abortSignal),
        audit: createPrivateRoleReadBrokerAudit(identity, abortSignal),
        now: () => new Date(),
        async observe() {
          checkConnection();
          await fresh(session, abortSignal);
          checkConnection();
          insist(Date.now() < verified.retentionDeadline);
          return scope.observation;
        },
        async loadVerifiedBundle(request, revalidateReservation) {
          checkConnection();
          insist(controlWire(request).equals(controlWire(scope.request)));
          return await decryptBrokerReceipt(payload, verified, { expires: decryptExpires, revalidate: revalidateReservation }, abortSignal);
        }
      });
      const plaintext = await read.read(scope.documents);
      try {
        insist(!abortSignal.aborted);
        pendingPlaintext = plaintext;
        const current = await fresh(session, abortSignal);
        const expires = Math.min(owned.expires, session.expires, verified.retentionDeadline,
          Date.parse(current.pointer.validUntil), started.wall + maximumReadTime);
        const assertCurrent = () => {
          requirePinnedLocalTlsSocket(socket, pinned);
          const now = requesterHandoffClock();
          const effectiveTime = requesterHandoffTime(started, now);
          insist(sessions.get(identity) === session && !session.controller.signal.aborted && parentSignals.every((parent) => !parent?.aborted)
            && now.wall >= Date.parse(current.verifiedAt) && effectiveTime < expires);
          inspectCurrentDeployment(current, new Date(effectiveTime));
        };
        insist(!abortSignal.aborted);
        assertCurrent();
        return { plaintext, assertCurrent };
      } catch {
        plaintext.fill(0);
        throw new PrivateIdentityError();
      }
    }, maximumReadTime);
    // Ownership transfers only after the bounded operation has finished its cleanup.
    ready.assertCurrent();
    pendingPlaintext = undefined;
    return ready.plaintext;
  } catch { throw new PrivateIdentityError(); }
  finally { pendingPlaintext?.fill(0); }
}

/** Fixed TLS ingress boundary for the read-broker audit sender. HTTP framing remains a bounded caller responsibility. */
export function createPrivateReadAuditIngress(identity: PrivateRoleIdentity, signal?: AbortSignal) {
  const { session, binding, workload, broker, endpoint, keys } = auditContext(identity);
  const audience = `${endpoint.origin}/audit`;
  const challenges = new WeakMap<TLSSocket, { challengeId: string; nonce: string; expires: number }>();
  function challenge(socket: TLSSocket) {
    auditContext(identity); requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
    insist(!signal?.aborted && (challenges.get(socket)?.expires ?? 0) <= Date.now());
    const state = { challengeId: randomUUID(), nonce: randomBytes(32).toString("base64"),
      expires: Math.min(Date.now() + binding.policy.challengeMaxSeconds * 1000, session.expires) };
    challenges.set(socket, state);
    return Object.freeze({ challengeId: state.challengeId, nonce: state.nonce, origin: endpoint.origin, audience });
  }
  async function admit(socket: TLSSocket, token: string, proof: Uint8Array, body: Uint8Array,
    requestSignal?: AbortSignal): Promise<PrivateAuditAdmission> {
    try {
      requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
      const pending = challenges.get(socket);
      insist(pending && Date.now() < pending.expires);
      challenges.delete(socket); // Spend the challenge before any await or provider observation.
      insist(body instanceof Uint8Array && body.byteLength > 0 && body.byteLength <= 65_536
        && proof instanceof Uint8Array && proof.byteLength > 0 && proof.byteLength <= MAX_DOCUMENT);
      const ownedBody = Buffer.from(body); const ownedProof = Buffer.from(proof);
      const close = new AbortController();
      const abort = () => close.abort();
      socket.once("close", abort);
      try {
        return await bounded([close.signal, session.controller.signal, ...(signal ? [signal] : []), ...(requestSignal ? [requestSignal] : [])], async (abortSignal) => {
          const signed = verifyPrivateControl(ownedProof, workloadProof, "workload-transport", keys, new Date());
          const p = signed.payload;
          insist(signed.ownerId === broker.id && signed.fingerprint === broker.transportKeyFingerprint && p.workloadId === broker.id
            && p.challengeId === pending.challengeId && p.nonce === pending.nonce && p.origin === endpoint.origin
            && p.audience === audience && p.bodySha256 === controlHash(ownedBody));
          const claims = await verifyToken(token, session.installed, abortSignal, { audience, workloadId: broker.id });
          await fresh(session, abortSignal);
          await nativeContext({ ...session, claims, runId: String(claims.run_id), attempt: String(claims.run_attempt) }, abortSignal, broker.id);
          await fresh(session, abortSignal);
          const expires = Math.min(pending.expires, claims.exp! * 1000, session.expires);
          insist(!abortSignal.aborted && Date.now() < expires);
          requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
          const { submission } = verifyAuditScope(ownedBody, binding, workload.id, broker.id, keys);
          insist(Date.now() < expires);
          const admitted = Object.freeze({ eventId: submission.event.eventId });
          auditAdmissions.set(admitted, { identity, submission, expires, socket, brokerClaims: claims });
          return admitted;
        });
      } finally { socket.removeListener("close", abort); }
    } catch { throw new PrivateIdentityError(); }
  }
  return Object.freeze({ origin: endpoint.origin, challenge, admit });
}

function closeResourceOnAbort(signal: AbortSignal, dispose: () => void): () => void {
  let closed = false;
  let cleanupFailed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    try { dispose(); }
    catch { cleanupFailed = true; }
  };
  if (signal.aborted) close();
  else signal.addEventListener("abort", close, { once: true });
  return () => {
    signal.removeEventListener("abort", close);
    close();
    insist(!cleanupFailed);
  };
}

/** Fixed audit-only storage. A successful result is verified storage evidence, not a signed acknowledgment. */
export async function persistPrivateRoleAuditEvent(identity: PrivateRoleIdentity, admission: PrivateAuditAdmission,
  signal?: AbortSignal): Promise<VerifiedPrivateAuditStorage> {
  try {
    const { session, binding, broker, endpoint } = auditContext(identity);
    const admitted = auditAdmissions.get(admission);
    insist(admitted && admitted.identity === identity && Date.now() < admitted.expires);
    auditAdmissions.delete(admission); // Do not retry an ambiguous immutable write.
    const { submission, expires, socket, brokerClaims } = admitted;
    requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
    const { eventBytes, event } = submission;
    const bucket = binding.aws.buckets.audit;
    const object = { Bucket: bucket, Key: `events/${event.eventId}.json`, ExpectedBucketOwner: binding.aws.accountId };
    const checksum = createHash("sha256").update(eventBytes).digest("base64");
    // Safe HTTP values; the state version and digest are private audit evidence.
    const metadata = { "state-version": Buffer.from(submission.stateVersionId, "utf8").toString("base64url"),
      "state-sha256": submission.stateSha256, "state-key": submission.stateKey };
    const closed = new AbortController();
    const close = () => closed.abort();
    socket.once("close", close);
    try { return await bounded([closed.signal, session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
      const now = () => {
        const time = Date.now();
        insist(!abortSignal.aborted && !socket.destroyed && time < expires && Date.parse(event.at) <= time
          && time - Date.parse(event.at) <= binding.policy.clockSkewSeconds * 1000);
        return time;
      };
      await fresh(session, abortSignal);
      const recordedAt = new Date(now()).toISOString();
      const retain = new Date(Date.parse(recordedAt) + binding.policy.auditDays * 86_400_000);
      const retainUntil = retain.toISOString();
      const write = await exchange(session, immutableObjectPolicy(session, bucket, object.Key, undefined, retainUntil), abortSignal);
      const closeWrite = closeResourceOnAbort(abortSignal, () => write.s3.destroy());
      let versionId: string;
      try {
        insist(!abortSignal.aborted);
        const scoped = { ...session, ...write }; await pointer(scoped, abortSignal);
        await nativeContext({ ...session, claims: brokerClaims, runId: String(brokerClaims.run_id),
          attempt: String(brokerClaims.run_attempt) }, abortSignal, broker.id);
        await pointer(scoped, abortSignal); now();
        const result = await write.s3.send(new PutObjectCommand({ ...object, IfNoneMatch: "*", Body: eventBytes,
          ContentType: "application/json", ContentLength: eventBytes.byteLength, ChecksumAlgorithm: "SHA256", ChecksumSHA256: checksum,
          ServerSideEncryption: "aws:kms", SSEKMSKeyId: binding.aws.keys.serviceArn, BucketKeyEnabled: false,
          ObjectLockMode: "GOVERNANCE", ObjectLockRetainUntilDate: retain, Metadata: metadata }), { abortSignal });
        versionId = stateMetadata(result, scoped, checksum).versionId;
        // Exact version subsequently becomes part of an IAM policy.
        insist(!versionId.includes("${"));
        now();
      } finally { closeWrite(); }
      await fresh(session, abortSignal);
      const read = await exchange(session, immutableObjectPolicy(session, bucket, object.Key, versionId), abortSignal);
      const closeRead = closeResourceOnAbort(abortSignal, () => read.s3.destroy());
      try {
        insist(!abortSignal.aborted);
        const scoped = { ...session, ...read }; await pointer(scoped, abortSignal); now();
        const reference = { ...object, VersionId: versionId };
        const result = await read.s3.send(new GetObjectCommand({ ...reference, ChecksumMode: "ENABLED" }), { abortSignal });
        const body = result.Body;
        const closeBody = closeResourceOnAbort(abortSignal, () => {
          if (body && "destroy" in body && typeof body.destroy === "function") body.destroy();
        });
        try {
          insist(!abortSignal.aborted && stateMetadata(result, scoped, checksum).versionId === versionId
            && result.ContentLength === eventBytes.byteLength && result.Metadata
            && Object.keys(result.Metadata).length === Object.keys(metadata).length
            && Object.entries(metadata).every(([key, value]) => result.Metadata?.[key] === value)
            && body && Symbol.asyncIterator in body);
          const parts: Buffer[] = []; let length = 0;
          for await (const chunk of body as AsyncIterable<Uint8Array>) {
            now(); insist(chunk instanceof Uint8Array && chunk.byteLength > 0);
            length += chunk.byteLength; insist(length <= eventBytes.byteLength); parts.push(Buffer.from(chunk));
          }
          insist(Buffer.concat(parts).equals(eventBytes)); now();
        } finally { closeBody(); }
        now();
        const retention = await read.s3.send(new GetObjectRetentionCommand(reference), { abortSignal });
        insist(retention.$metadata.httpStatusCode === 200 && retention.Retention?.Mode === "GOVERNANCE"
          && retention.Retention.RetainUntilDate?.getTime() === retain.getTime());
        await fresh(scoped, abortSignal);
      } finally { closeRead(); }
      now();
      requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
      now();
      const evidence = Object.freeze({ eventId: event.eventId, eventSha256: controlHash(eventBytes),
        operationId: event.operationId, phase: event.phase, recordedAt, retainUntil, configEpoch: event.configEpoch,
        storage: Object.freeze({ region: REGION, bucket, key: object.Key, versionId }) });
      auditStorageEvidence.set(evidence, { identity, expires, socket, brokerClaims, eventAt: event.at });
      return evidence;
    }, 30_000); }
    finally { socket.removeListener("close", close); }
  } catch { throw new PrivateIdentityError(); }
}

/** The enrolled audit worker may sign only a recent, locally verified and unused storage result. */
export async function signPrivateRoleAuditAck(identity: PrivateRoleIdentity, evidence: VerifiedPrivateAuditStorage,
  signal?: AbortSignal): Promise<Buffer> {
  try {
    const { session, binding, workload, broker, endpoint, keys } = auditContext(identity);
    const stored = auditStorageEvidence.get(evidence);
    insist(stored && stored.identity === identity);
    auditStorageEvidence.delete(evidence);
    const { socket, brokerClaims, eventAt, expires } = stored;
    const confirm = () => {
      const time = Date.now();
      requirePinnedLocalTlsSocket(socket, endpoint.tlsSpkiSha256);
      insist(time < expires && Date.parse(eventAt) <= time && time - Date.parse(eventAt) <= binding.policy.clockSkewSeconds * 1000
        && evidence.configEpoch === binding.epoch && evidence.storage.bucket === binding.aws.buckets.audit
        && evidence.storage.key === `events/${evidence.eventId}.json` && Date.parse(evidence.recordedAt) <= time
        && Date.parse(evidence.retainUntil) === Date.parse(evidence.recordedAt) + binding.policy.auditDays * 86_400_000
        && time < Date.parse(evidence.retainUntil));
    };
    confirm();
    const custody = signingCustody(session, "audit-ack");
    const closed = new AbortController();
    const close = () => closed.abort();
    socket.once("close", close);
    try {
      return await bounded([closed.signal, session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
        await fresh(session, abortSignal); confirm();
        const lease = await exchange(session, custodyPolicy(session, custody), abortSignal, true);
        try {
          const { privateKey } = await unwrapSigningKey(session, { ...session, ...lease }, lease.kms, custody, abortSignal);
          await nativeContext({ ...session, claims: brokerClaims, runId: String(brokerClaims.run_id),
            attempt: String(brokerClaims.run_attempt) }, abortSignal, broker.id);
          await fresh(session, abortSignal); confirm();
          insist(!abortSignal.aborted && Date.now() < lease.expires);
          signingCustody(session, "audit-ack");
          const payload = privateAuditAckSchema.parse({
            domain: "bootstrap-private-audit-ack", version: 1, canonicalization: "sorted-json-v1", ...evidence
          });
          const acknowledged = controlWire({ payload, signature: { keyFingerprint: custody.key.fingerprint,
            value: sign(null, controlWire(payload), privateKey).toString("base64") } });
          const verified = verifyPrivateControl(acknowledged, privateAuditAckSchema, "audit-ack", keys, new Date());
          insist(verified.ownerId === workload.id && verified.fingerprint === custody.key.fingerprint);
          return acknowledged;
        } finally {
          lease.kms?.destroy();
          lease.s3.destroy();
        }
      }, 30_000);
    } finally { socket.removeListener("close", close); }
  } catch { throw new PrivateIdentityError(); }
}

const auditChallengeSchema = z.object({
  challengeId: controlId, nonce: z.string().regex(/^[A-Za-z0-9+/]{43}=$/).refine((value) => Buffer.from(value, "base64").toString("base64") === value),
  origin: controlText(512), audience: controlText(1024)
}).strict();

function requirePinnedAuditPeer(socket: TLSSocket, expectedPin: string) {
  insist(socket.authorized && !socket.destroyed && socket.getProtocol());
  const certificate = socket.getPeerX509Certificate();
  insist(certificate && createHash("sha256").update(certificate.publicKey.export({ type: "spki", format: "der" }))
    .digest("hex") === expectedPin);
}

async function readAuditHttpResponse(response: IncomingMessage, socket: TLSSocket, signal: AbortSignal, challenge: boolean) {
  const headers = response.headersDistinct;
  const lengths = headers["content-length"];
  insist(response.socket === socket && response.statusCode === 200 && response.httpVersion === "1.1"
    && headers["content-type"]?.length === 1 && headers["content-type"][0] === "application/json"
    && headers["transfer-encoding"] === undefined && headers["content-encoding"] === undefined
    && headers["trailer"] === undefined && (!challenge || !headers.connection?.some((value) => /(?:^|,)\s*close\s*(?:,|$)/i.test(value)))
    && lengths?.length === 1 && /^[1-9][0-9]{0,4}$/.test(lengths[0]!));
  const length = Number(lengths[0]);
  insist(length <= MAX_DOCUMENT);
  const bytes = Buffer.alloc(length);
  let offset = 0;
  for await (const chunk of response) {
    insist(!signal.aborted && Buffer.isBuffer(chunk) && chunk.byteLength > 0 && offset + chunk.byteLength <= bytes.length);
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  insist(!signal.aborted && response.complete && response.rawTrailers.length === 0 && offset === bytes.length);
  return bytes;
}

type AuditHttpSend =
  | { path: "/challenge"; body: Buffer }
  | { path: "/audit"; body: Buffer; token: string; proof: Buffer; socket: TLSSocket; expires: number };

function postPrivateAudit(endpoint: URL, pin: string, agent: HttpsAgent, input: AuditHttpSend,
  signal: AbortSignal): Promise<{ socket: TLSSocket; bytes: Buffer }> {
  return new Promise((resolve, reject) => {
    let socket: TLSSocket | undefined;
    let response: IncomingMessage | undefined;
    const req = httpsRequest({ protocol: "https:", hostname: endpoint.hostname.replace(/^\[|\]$/g, ""), port: endpoint.port || 443,
      path: input.path, method: "POST", agent, signal, rejectUnauthorized: true,
      headers: { Host: endpoint.host, "Content-Length": input.body.byteLength,
        ...(input.path === "/audit" ? { "Content-Type": "application/json" } : {}) }
    }, (message) => {
      response = message;
      const peer = socket;
      if (!peer) { fail(); return; }
      void readAuditHttpResponse(message, peer, signal, input.path === "/challenge").then(
        (bytes) => resolve({ socket: peer, bytes }), fail
      );
    });
    function fail() {
      response?.destroy();
      req.destroy();
      reject(new PrivateIdentityError());
    }
    req.once("error", fail);
    req.once("socket", (candidate) => {
      if (!(candidate instanceof TLSSocket) || signal.aborted || candidate.destroyed
        || (input.path === "/audit" && candidate !== input.socket)) { fail(); return; }
      socket = candidate;
      const write = () => {
        try {
          insist(!signal.aborted);
          requirePinnedAuditPeer(candidate, pin);
          if (input.path === "/audit") {
            // Do not attach credentials or send bytes on a replacement or unverified TLS connection.
            insist(Date.now() < input.expires);
            req.setHeader("Authorization", `Bearer ${input.token}`);
            req.setHeader("X-Bootstrap-Workload-Proof", input.proof.toString("base64"));
          }
          req.end(input.body);
        } catch { fail(); }
      };
      if (candidate.authorized && candidate.getProtocol()) write();
      else candidate.once("secureConnect", write);
    });
  });
}

/** Fixed audit port for the enrolled broker. It accepts no target, trust override or arbitrary signing callback. */
export function createPrivateRoleReadBrokerAudit(identity: PrivateRoleIdentity, signal?: AbortSignal): PrivateReadPorts["audit"] {
  const { session, binding } = stateSession(identity);
  const { workload } = enrollment(session.installed);
  const audit = binding.workloads.find((item) => item.purpose === "audit");
  const endpoint = binding.endpoints.find((item) => item.purpose === "audit");
  insist(audit && endpoint);
  const target = new URL(endpoint.origin);
  const audience = `${endpoint.origin}/audit`;
  const keys = controlKeyring(session.installed);
  signingCustody(session, "workload-transport");

  return async (event, evidence) => {
    try {
      const body = encodePrivateReadAuditSubmission(event, evidence);
      const { observation, submission } = verifyAuditScope(body, binding, audit.id, workload.id, keys);
      const custody = signingCustody(session, "workload-transport");
      return await bounded([session.controller.signal, ...(signal ? [signal] : [])], async (abortSignal) => {
        await fresh(session, abortSignal);
        const agent = new HttpsAgent({ keepAlive: true, maxSockets: 1, maxFreeSockets: 1, maxCachedSessions: 0 });
        try {
          const challengedAt = Date.now();
          const challengeReply = await postPrivateAudit(target, endpoint.tlsSpkiSha256, agent,
            { path: "/challenge", body: Buffer.alloc(0) }, abortSignal);
          const challenge = auditChallengeSchema.parse(parsePrivateControl(challengeReply.bytes));
          insist(challenge.origin === endpoint.origin && challenge.audience === audience);
          const challengeDeadline = Math.min(challengedAt + binding.policy.challengeMaxSeconds * 1000, session.expires);
          const stillAdmitted = () => {
            insist(!abortSignal.aborted && Date.now() < challengeDeadline);
            requirePinnedAuditPeer(challengeReply.socket, endpoint.tlsSpkiSha256);
          };
          stillAdmitted();
          const inputs = runtime(audience);
          insist(inputs.runId === session.runId && inputs.attempt === session.attempt && inputs.githubToken === session.githubToken);
          const tokenResponse = await json(inputs.tokenUrl, inputs.requestToken, abortSignal, MAX_DOCUMENT + 1024);
          const token = tokenResponse.value;
          insist(text(token, MAX_DOCUMENT));
          const claims = await verifyToken(token, session.installed, abortSignal, { runId: session.runId, attempt: session.attempt, audience });
          await nativeContext({ ...session, claims }, abortSignal);
          await fresh(session, abortSignal);
          stillAdmitted();
          const lease = await exchange(session, custodyPolicy(session, custody), abortSignal, true);
          let sendDeadline = Math.min(challengeDeadline, claims.exp! * 1000, lease.expires, Date.parse(custody.key.notAfter));
          let proof: Buffer;
          try {
            const { privateKey } = await unwrapSigningKey(session, { ...session, ...lease }, lease.kms, custody, abortSignal);
            const current = await fresh(session, abortSignal);
            sendDeadline = Math.min(sendDeadline, Date.parse(current.pointer.validUntil));
            stillAdmitted();
            signingCustody(session, "workload-transport");
            insist(Date.now() < sendDeadline);
            const payload = workloadProof.parse({ domain: "bootstrap-workload-proof", version: 1, canonicalization: "sorted-json-v1",
              workloadId: workload.id, challengeId: challenge.challengeId, nonce: challenge.nonce,
              origin: challenge.origin, audience: challenge.audience, bodySha256: controlHash(body) });
            proof = controlWire({ payload, signature: { keyFingerprint: custody.key.fingerprint,
              value: sign(null, controlWire(payload), privateKey).toString("base64") } });
          } finally { lease.kms?.destroy(); lease.s3.destroy(); }
          stillAdmitted();
          insist(Date.now() < sendDeadline);
          const reply = await postPrivateAudit(target, endpoint.tlsSpkiSha256, agent,
            { path: "/audit", body, token, proof, socket: challengeReply.socket, expires: sendDeadline }, abortSignal);
          await fresh(session, abortSignal);
          const ack = verifyPrivateReadAuditAck(reply.bytes, submission.eventBytes, observation, new Date());
          insist(!abortSignal.aborted && ack.storage.key === `events/${submission.event.eventId}.json`
            && text(ack.storage.versionId, 1024) && ack.storage.versionId !== "null"
            && Date.parse(ack.retainUntil) === Date.parse(ack.recordedAt) + binding.policy.auditDays * 86_400_000);
          return reply.bytes;
        } finally { agent.destroy(); }
      }, 60_000);
    } catch { throw new PrivateIdentityError(); }
  };
}
