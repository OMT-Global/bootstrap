import type { PublicationAttemptIntent } from "./upgrade-publication-state.js";

export type UpgradePrReadbackExpected = Readonly<Pick<PublicationAttemptIntent,
  "repository" | "repositoryId" | "baseCommit" | "candidateCommit" | "branch"> & { defaultBranch: string }>;

const oid = /^[a-f0-9]{40}$/;
// Same repository/ID/branch bounds as publication intent; refs here must be short.
const repositoryName = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;
const fullMatch = (value: unknown, pattern: RegExp): value is string =>
  typeof value === "string" && pattern.exec(value)?.[0] === value;
const positive = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
function shortBranch(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 240 &&
    !value.startsWith("refs/") && !value.startsWith("/") && !value.endsWith("/") && !value.endsWith(".") &&
    !value.includes("..") && !value.includes("@{") && !/[\x00-\x20\x7f~^:?*\[\\]/.test(value) &&
    value !== "@" && value.split("/").every((part) => part && !part.startsWith(".") && !part.endsWith(".lock"));
}
// Decoded JSON requires own data properties, not inherited fields or accessors.
function field(value: unknown, key: string): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return Object.getOwnPropertyDescriptor(value, key)?.value;
}

// One intent validator and one record validator shared by both public APIs.
function inspectorFor(expected: UpgradePrReadbackExpected) {
  const repository = field(expected, "repository"), repositoryId = field(expected, "repositoryId");
  const baseCommit = field(expected, "baseCommit"), candidateCommit = field(expected, "candidateCommit");
  const branch = field(expected, "branch"), defaultBranch = field(expected, "defaultBranch");
  if (!fullMatch(repository, repositoryName) || !positive(repositoryId) || !fullMatch(baseCommit, oid) ||
      !fullMatch(candidateCommit, oid) || !shortBranch(branch) || !shortBranch(defaultBranch) || branch === defaultBranch) return undefined;
  const repoMatches = (repo: unknown) => field(repo, "id") === repositoryId && field(repo, "full_name") === repository &&
    field(repo, "visibility") === "public" && field(repo, "private") === false && field(repo, "fork") === false &&
    field(repo, "default_branch") === defaultBranch;
  return (value: unknown) => {
    const id = field(value, "id"), number = field(value, "number");
    if (!positive(id) || !positive(number)) return undefined;
    const url = `https://github.com/${repository}/pull/${number}`;
    const head = field(value, "head"), base = field(value, "base");
    if (field(value, "html_url") !== url || field(value, "state") !== "open" || field(value, "merged") !== false ||
        field(value, "closed_at") !== null || field(value, "merged_at") !== null ||
        field(head, "ref") !== branch || field(head, "sha") !== candidateCommit ||
        field(base, "ref") !== defaultBranch || field(base, "sha") !== baseCommit ||
        !repoMatches(field(head, "repo")) || !repoMatches(field(base, "repo"))) return undefined;
    return { id, number, url };
  };
}

/**
 * Pure creation observation for reconciliation only, not verified publication,
 * retry permission or provenance. The frozen snapshot survives later failures
 * and caller-side input changes; retain it independently of the readback result.
 */
export function inspectUpgradePrCreation(
  expected: UpgradePrReadbackExpected, created: unknown
): Readonly<{ number: number; url: string }> | undefined {
  try {
    const result = inspectorFor(expected)?.(created);
    return result ? Object.freeze({ number: result.number, url: result.url }) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Pure structural agreement only: neither provenance nor publication authority.
 * Callers retain an independently validated creation URL on any later failure;
 * undefined never authorizes a retry. No transport independence is proved here.
 */
export function compareUpgradePrReadback(
  expected: UpgradePrReadbackExpected, created: unknown, readback: unknown
): Readonly<{ number: number; url: string }> | undefined {
  try {
    const inspect = inspectorFor(expected);
    if (!inspect) return undefined;
    const first = inspect(created), second = inspect(readback);
    if (!first || !second || first.id !== second.id || first.number !== second.number) return undefined;
    return Object.freeze({ number: first.number, url: first.url });
  } catch {
    return undefined;
  }
}
