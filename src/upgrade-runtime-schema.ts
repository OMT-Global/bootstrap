import path from "node:path";
import { z } from "zod";
import { containsCredential, provenanceSigningKeyFingerprint } from "./provenance.js";

const positive = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const slug = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/);
const reference = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/);
export const governanceRole = z.enum(["cohort", "pilot", "exception", "major"]);
const identity = z.object({ repository: slug, id: positive }).strict();

const oid = z.string().regex(/^[0-9a-f]{40}$/);
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const immutableRef = z.string().max(128).regex(/^(?:[0-9a-f]{40}|refs\/tags\/v[0-9]+\.[0-9]+\.[0-9]+)$/);
export const NATIVE_PREPUBLICATION_CONTRACT = "fleet-native-prepublication-v1";
const nativePublicKey = z.object({ kty: z.literal("OKP"), crv: z.literal("Ed25519"),
  x: z.string().regex(/^[A-Za-z0-9_-]{43}$/).refine((value) => Buffer.from(value, "base64url").toString("base64url") === value) }).strict();
const nativeProvenance = z.object({
  contractId: z.literal(NATIVE_PREPUBLICATION_CONTRACT),
  targets: z.array(identity.extend({
    policy: z.object({ ref: immutableRef, commit: oid, sha256: digest,
      canonicalization: z.enum(["legacy", "sorted-utf16-v1"]) }).strict(),
    publisher: z.object({ workloadId: reference, workflowId: positive, workflowSha: oid, appId: positive,
      installationId: positive, actorId: positive }).strict()
  }).strict()).min(1).max(16),
  nativeSigner: z.object({ principal: reference, keyReference: reference, trustedPublicKeys: z.array(nativePublicKey).min(1).max(8) }).strict(),
  privateCapture: z.object({ requirement: z.literal("required"), admissionDomain: z.literal("bootstrap-fleet-native-capture-admission"),
    configurationId: reference, categoryPolicyId: reference }).strict(),
  artifact: z.object({ transport: z.literal("github-actions-artifact-v1"), namespace: z.literal("provenance/runs") }).strict(),
  reviewer: z.object({ principal: reference, login: z.string().regex(/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:\[bot\])?$/) }).strict()
}).strict();

export const runtimePolicyProjectionSchema = z.object({
  schemaVersion: z.literal(1),
  organization: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/),
  repositories: z.array(identity).min(1).max(500),
  governance: identity.extend({ issue: positive }),
  actors: z.array(z.object({
    id: positive,
    login: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/),
    roles: z.array(governanceRole).min(1).max(4)
  }).strict()).min(1).max(100),
  signing: z.object({
    principal: reference,
    publicKey: z.string().regex(/^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$/),
    keyReference: reference
  }).strict().optional(),
  review: z.object({
    profile: z.literal("fleet-native-sol-high-v1"),
    authorSession: reference,
    reviewerPrincipal: reference
  }).strict().optional(),
  app: z.object({
    appId: positive,
    installationId: positive,
    keyReference: reference,
    profile: z.enum(["fleet-publication-v1", "fleet-workflow-publication-v1"])
  }).strict().optional(),
  provenance: nativeProvenance.optional(),
  attemptDirectory: z.string().max(4096).refine(path.isAbsolute).optional()
}).strict();

export type RuntimePolicyProjection = z.infer<typeof runtimePolicyProjectionSchema>;

export function runtimePolicyProjectionConflict(projection: RuntimePolicyProjection): string | undefined {
  const { actors, repositories } = projection;
  if (new Set(repositories.map(({ id }) => id)).size !== repositories.length ||
      new Set(repositories.map(({ repository }) => repository.toLowerCase())).size !== repositories.length) {
    return "duplicate-repository";
  }
  if (new Set(actors.map(({ id }) => id)).size !== actors.length ||
      new Set(actors.map(({ login }) => login.toLowerCase())).size !== actors.length) {
    return "duplicate-actor";
  }
  if (actors.some(({ roles }) => new Set(roles).size !== roles.length)) return "duplicate-role";
  if (!projection.provenance) return;
  const { targets, nativeSigner, reviewer } = projection.provenance;
  if (new Set(targets.map(({ id }) => id)).size !== targets.length ||
      !targets.every((target) => repositories.some((repo) => repo.id === target.id && repo.repository === target.repository))) {
    return "native-provenance-targets";
  }
  if (reviewer.principal !== projection.review?.reviewerPrincipal || containsCredential(reviewer.login)) {
    return "native-provenance-reviewer";
  }
  if (targets.some(({ publisher }) => publisher.appId === projection.app?.appId ||
      publisher.installationId === projection.app?.installationId)) {
    return "native-provenance-publisher";
  }
  const fingerprints = nativeSigner.trustedPublicKeys.map(provenanceSigningKeyFingerprint);
  if (new Set(fingerprints).size !== fingerprints.length) return "native-provenance-keys";
}
