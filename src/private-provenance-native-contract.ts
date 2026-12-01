import { z } from "zod";
import { controlBase, controlCounter, controlDigest, controlId, controlSubject, controlText, controlTime } from "./private-provenance-control.js";
import { publicProvenanceSchema } from "./provenance.js";

export const NATIVE_STAGE = "fleet-native-prepublication-v1";
export const NATIVE_REVIEW_MARKER = "bootstrap-fleet-native-review-v1";
export const NATIVE_SIGNING_ROUTE = "/signing-intent";
export const NATIVE_INTENT = "bootstrap-fleet-native-public-signing-intent";
export const NATIVE_CAPTURE_ADMISSION_ROUTE = "/native-admission";
export const NATIVE_ADMISSION = "bootstrap-fleet-native-capture-admission";
export const NATIVE_EXPORT = "bootstrap-fleet-native-export-authorization";
export const nativeDomains = [NATIVE_INTENT, NATIVE_ADMISSION, NATIVE_EXPORT] as const;

const sha = z.string().regex(/^[0-9a-f]{40}$/);
const numericId = z.string().regex(/^[1-9][0-9]{0,19}$/);
const reviewerLogin = z.string().regex(/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$/);
const targetPolicy = z.object({
  ref: z.string().regex(/^(?:[0-9a-f]{40}|refs\/tags\/v[0-9]+\.[0-9]+\.[0-9]+)$/),
  commit: sha, sha256: controlDigest, canonicalization: z.enum(["legacy", "sorted-utf16-v1"])
}).strict();
const publisher = z.object({
  workloadId: controlId, appId: numericId, installationId: numericId, actorId: numericId,
  workflowId: numericId, workflowSha: sha
}).strict();

export const nativeStageEnrollment = z.object({
  contract: z.literal(NATIVE_STAGE), capture: z.literal("required"),
  controllerId: controlId, signerId: controlId,
  controllerDomains: z.array(z.enum(nativeDomains)).length(nativeDomains.length)
    .refine((domains) => new Set(domains).size === nativeDomains.length),
  reviewer: z.object({ principal: controlId, login: reviewerLogin }).strict(),
  targets: z.array(z.object({ repositoryId: numericId, targetPolicy, publisher, captureProducerId: controlId.optional() }).strict()).min(1).max(16)
}).strict();

const branch = controlText(255).refine((value) => /^refs\/heads\/[A-Za-z0-9_./-]+$/.test(value)
  && !value.includes("..") && !value.endsWith(".")
  && value.split("/").every((part) => part.length > 0 && !part.startsWith(".") && !part.endsWith(".lock")));
const issued = { issuedAt: controlTime, expiresAt: controlTime };
const controllerRun = z.object({ id: numericId, attempt: controlCounter.refine((value) => value > 0), workflowSha: sha }).strict();

// The queue's opaque S3 version is carried as literal SDK data. The same shape is
// never used to select a private payload or receipt object.
export const publicReadyVersion = controlText(1024).refine((value) => value !== "null" && !/[\x00-\x1f\x7f-\x9f]/.test(value));
const operation = {
  configEpoch: controlCounter, nativeStageContractId: z.literal(NATIVE_STAGE), controllerId: controlId,
  operationId: controlDigest, operationContextSha256: controlDigest, repositoryId: numericId,
  subject: controlSubject, baseSha: sha, branch, controllerCommit: sha, controllerProjectionDigest: controlDigest,
  targetPolicy, nativeCompletionSha256: controlDigest,
  controllerRun, runId: controlId, ...issued
};

export const nativeSigningIntentSchema = z.object({
  ...controlBase(NATIVE_INTENT), ...operation,
  intentId: controlId, plannedNativeAdmissionId: controlId, recipientNativeSignerId: controlId,
  effect: z.literal("sign-and-private-queue"), manifest: publicProvenanceSchema, manifestSha256: controlDigest
}).strict();

export const nativeCaptureAdmissionSchema = z.object({
  ...controlBase(NATIVE_ADMISSION), ...operation,
  admissionId: controlId, recipientCaptureId: controlId, producerId: controlId, categoryPolicyId: controlId,
  generator: z.object({ commit: sha, sourceSha256: controlDigest }).strict(),
  governingIssue: z.object({ repositoryId: numericId, number: controlCounter.refine((value) => value > 0) }).strict(),
  nativeReview: z.object({
    principal: controlId, login: reviewerLogin, helperSha256: controlDigest, model: z.literal("gpt-6.1-sol"),
    profile: z.literal("fleet-native-sol-high-v1"), reportSha256: controlDigest, statusSha256: controlDigest,
    execution: z.literal("distinct"), githubApproval: z.literal("not-issued")
  }).strict(),
  publicEnvelopeSha256: controlDigest
}).strict();

export const nativeExportAuthorizationSchema = z.object({
  ...controlBase(NATIVE_EXPORT), ...operation, authorizationId: controlId,
  publisher, admission: z.object({ domain: z.literal(NATIVE_ADMISSION), id: controlId, sha256: controlDigest }).strict(),
  receiptSha256: controlDigest, captureControlSha256: controlDigest,
  publicEnvelopeSha256: controlDigest, publicKeyFingerprint: controlDigest, publicReadyVersionId: publicReadyVersion,
  correlationNonce: z.string().regex(/^[A-Za-z0-9_-]{32,128}$/)
}).strict();
