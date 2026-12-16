import { z } from "zod";
import { controlHash, controlWire } from "./private-provenance-control.js";
import { ObservationFailure, objectId, positiveId, PublicObservationRead, record, repositoryPath } from "./upgrade-public-read.js";

const PAGE_SIZE = 100;
const MAX_PAGES = 10;
const numericId = z.string().regex(/^[1-9][0-9]{0,19}$/);
const nodeId = z.string().regex(/^[A-Za-z0-9_+/=-]{1,128}$/);
const sha = z.string().regex(/^[0-9a-f]{40}$/);
const branch = z.string().max(255).refine((value) => value.startsWith("refs/heads/") &&
  Buffer.byteLength(value) <= 255 && Buffer.from(value).toString("utf8") === value &&
  !/[\x00-\x20\x7f~^:?*\\]/.test(value) && !value.includes("[") && !value.includes("..") &&
  !value.includes("@{") && !value.endsWith(".") &&
  value.slice("refs/heads/".length).split("/").every((part) => part && !part.startsWith(".") && !part.endsWith(".lock")));

export const gateInventoryRequest = z.object({
  repositoryId: numericId, pullNumber: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  pullId: numericId, pullNodeId: nodeId, baseRef: branch, baseSha: sha, headSha: sha, headRepositoryId: numericId
}).strict();
type Request = z.output<typeof gateInventoryRequest>;
type Target = Readonly<{ id: string; ownerId: string; nameWithOwner: string }>;
type Relation = "next" | "prev" | "first" | "last";

function pullFacts(value: unknown, target: Target) {
  const pull = record(value);
  const base = record(pull.base);
  const head = record(pull.head);
  const baseRepo = record(base.repo);
  const headRepo = record(head.repo);
  if (pull.state !== "open" || typeof pull.draft !== "boolean" || typeof base.ref !== "string" ||
    typeof head.ref !== "string" || typeof headRepo.full_name !== "string" ||
    String(positiveId(baseRepo.id)) !== target.id || baseRepo.full_name !== target.nameWithOwner ||
    String(positiveId(record(baseRepo.owner).id)) !== target.ownerId) throw new ObservationFailure("invalid-response");
  repositoryPath(headRepo.full_name);
  return {
    repositoryId: target.id, pullNumber: positiveId(pull.number), pullId: String(positiveId(pull.id)),
    pullNodeId: nodeId.parse(pull.node_id), baseRef: branch.parse(`refs/heads/${base.ref}`), baseSha: objectId(base.sha),
    headSha: objectId(head.sha), headRepositoryId: String(positiveId(headRepo.id)), headRepository: headRepo.full_name,
    headRef: branch.parse(`refs/heads/${head.ref}`), draft: pull.draft
  };
}

function pagination(link: string | null, base: URL, target: Target, page: number) {
  const links = new Map<Relation, number>();
  const query = JSON.stringify([...base.searchParams.entries()].sort());
  for (const segment of link?.split(/,\s*(?=<)/) ?? []) {
    const match = /^\s*<([^<>]+)>;\s*rel="(next|prev|first|last)"\s*$/.exec(segment);
    if (!match) throw new ObservationFailure("pagination");
    const relation = match[2] as Relation;
    const url = new URL(match[1]!);
    const pageString = url.searchParams.get("page") ?? "";
    const number = Number(pageString);
    if (links.has(relation) || url.origin !== base.origin || url.username || url.password || url.hash ||
      (url.pathname.toLowerCase() !== base.pathname.toLowerCase() && url.pathname !== `/repositories/${target.id}/pulls`) ||
      url.searchParams.getAll("page").length !== 1 || !/^[1-9][0-9]*$/.test(pageString) ||
      !Number.isSafeInteger(number) || number > MAX_PAGES) throw new ObservationFailure("pagination");
    url.searchParams.delete("page");
    if (JSON.stringify([...url.searchParams.entries()].sort()) !== query) throw new ObservationFailure("pagination");
    if ((relation === "next" && number !== page + 1) || (relation === "prev" && number !== page - 1) ||
      (relation === "first" && number !== 1)) throw new ObservationFailure("pagination");
    links.set(relation, number);
  }
  return links;
}

async function readInventory(read: PublicObservationRead, target: Target, prefix: string) {
  const base = new URL(`${prefix}/pulls?state=open&sort=created&direction=asc&per_page=${PAGE_SIZE}`, "https://api.github.com");
  const pulls: ReturnType<typeof pullFacts>[] = [];
  const numbers = new Set<number>();
  const ids = new Set<string>();
  const nodes = new Set<string>();
  const repositories = new Map<string, string>([[target.id, target.nameWithOwner]]);
  const repositoryIds = new Map<string, string>([[target.nameWithOwner.toLowerCase(), target.id]]);
  let knownLast: number | undefined;
  let terminalProbe = false;
  for (let page = 1; page <= MAX_PAGES; page++) {
    const response = await read.json(`${base.pathname}${base.search}&page=${page}`, true);
    if (!Array.isArray(response.value) || response.value.length > PAGE_SIZE) throw new ObservationFailure("pagination");
    const links = pagination(response.link, base, target, page);
    const last = links.get("last");
    const next = links.has("next");
    // A full page without a terminal Link can be ambiguous. Check for an empty next page
    // within the same bound, and never treat its contents as evidence of completeness.
    if (terminalProbe) {
      if (response.value.length !== 0 || next || (last !== undefined && last !== page - 1)) throw new ObservationFailure("pagination");
      return pulls;
    }
    if ((page > 1 && response.value.length === 0) || (next && response.value.length !== PAGE_SIZE) ||
      (knownLast !== undefined && last !== undefined && knownLast !== last) || (page > 1 && !links.has("prev"))) {
      throw new ObservationFailure("pagination");
    }
    knownLast ??= last;
    if (knownLast !== undefined && (page > knownLast || next !== (page < knownLast))) throw new ObservationFailure("pagination");
    for (const item of response.value) {
      const pull = pullFacts(item, target);
      const seenHeadRepository = repositories.get(pull.headRepositoryId);
      const seenHeadId = repositoryIds.get(pull.headRepository.toLowerCase());
      if (numbers.has(pull.pullNumber) || ids.has(pull.pullId) || nodes.has(pull.pullNodeId) ||
        (seenHeadRepository !== undefined && seenHeadRepository !== pull.headRepository) ||
        (seenHeadId !== undefined && seenHeadId !== pull.headRepositoryId)) throw new ObservationFailure("invalid-response");
      repositories.set(pull.headRepositoryId, pull.headRepository);
      repositoryIds.set(pull.headRepository.toLowerCase(), pull.headRepositoryId);
      numbers.add(pull.pullNumber);
      ids.add(pull.pullId);
      nodes.add(pull.pullNodeId);
      pulls.push(pull);
    }
    if (!next) {
      if (response.value.length < PAGE_SIZE || knownLast === page) return pulls;
      terminalProbe = true;
    }
  }
  throw new ObservationFailure("pagination");
}

async function verifyRepository(read: PublicObservationRead, prefix: string, target: Target) {
  const value = record((await read.json(prefix)).value);
  if (String(positiveId(value.id)) !== target.id || value.full_name !== target.nameWithOwner ||
    value.private !== false || value.visibility !== "public" || String(positiveId(record(value.owner).id)) !== target.ownerId) {
    throw new ObservationFailure("changed-repository");
  }
}

/** Public GitHub facts only. The enrolled worker must establish and refresh its own authority. */
export async function readGateSharedHeadInventory(target: Target, expected: Request, freshClockSkewMs: number, signal: AbortSignal,
  reviewedHead?: Readonly<{ repository: string; ref: string }>) {
  if (target.id !== expected.repositoryId) throw new ObservationFailure("invalid-input");
  const prefix = repositoryPath(target.nameWithOwner);
  const read = new PublicObservationRead(signal, target.nameWithOwner, undefined, freshClockSkewMs);
  try {
    await verifyRepository(read, prefix, target);
    const before = controlHash(controlWire(await readInventory(read, target, prefix)));
    const after = await readInventory(read, target, prefix);
    const inventorySha256 = controlHash(controlWire(after));
    if (before !== inventorySha256) throw new ObservationFailure("changed-evidence");
    await verifyRepository(read, prefix, target);
    read.check();
    const matching = after.filter((pull) => pull.headSha === expected.headSha);
    const [match] = matching;
    const unique = matching.length === 1 && match?.pullNumber === expected.pullNumber && match.pullId === expected.pullId &&
      match.pullNodeId === expected.pullNodeId && match.baseRef === expected.baseRef && match.baseSha === expected.baseSha &&
      match.headRepositoryId === expected.headRepositoryId && !match.draft &&
      (!reviewedHead || (match.headRepository === reviewedHead.repository && match.headRef === reviewedHead.ref));
    return Object.freeze({ status: unique ? "unique" as const : "shared-head-blocked" as const,
      expected: Object.freeze({ ...expected }), openPullRequests: after.length, sameHeadPullRequests: matching.length, inventorySha256 });
  } finally { await read.close(); }
}
