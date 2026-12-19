import { expect, it } from "vitest";
import { compareUpgradePrReadback, type UpgradePrReadbackExpected } from "../src/upgrade-pr-readback.js";

function expected(): UpgradePrReadbackExpected {
  return { repository: "acme/example", repositoryId: 123, baseCommit: "a".repeat(40), candidateCommit: "b".repeat(40), branch: "upgrade/reviewed", defaultBranch: "main" };
}
function response(e = expected()) {
  const repo = () => ({ id: e.repositoryId, full_name: e.repository, visibility: "public", private: false, fork: false, default_branch: e.defaultBranch });
  return { id: 700, number: 17, html_url: `https://github.com/${e.repository}/pull/17`, state: "open", merged: false, closed_at: null, merged_at: null,
    head: { ref: e.branch, sha: e.candidateCommit, repo: repo() }, base: { ref: e.defaultBranch, sha: e.baseCommit, repo: repo() },
    draft: true, body: "PRIVATE-RESPONSE-BODY", unrelated: { token: "PRIVATE-METADATA" } };
}
function at(object: any, path: string[]) { return path.reduce((value, key) => value[key], object); }
function freeze(value: any): any { if (value && typeof value === "object") { Object.values(value).forEach(freeze); Object.freeze(value); } return value; }

it("returns only frozen number/url on agreement, ignoring draft and unrelated metadata without mutation", () => {
  const e = expected(), created = response(e), readback = response(e); readback.draft = false;
  const before = JSON.stringify([e, created, readback]); freeze(e); freeze(created); freeze(readback);
  const result = compareUpgradePrReadback(e, created, readback);
  expect(result).toEqual({ number: 17, url: "https://github.com/acme/example/pull/17" });
  expect(Object.isFrozen(result)).toBe(true);
  expect(Object.keys(result!)).toEqual(["number", "url"]);
  expect(JSON.stringify(result)).not.toContain("PRIVATE");
  expect(JSON.stringify([e, created, readback])).toBe(before);
});

it.each(["created", "readback"] as const)("rejects absent/malformed/mismatched required PR fields in %s", (side) => {
  const fields: Record<string, unknown[]> = {
    id: [undefined, null, "700", 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, 701],
    number: [undefined, null, "17", 0, -1, 1.5, 18],
    html_url: [undefined, "http://github.com/acme/example/pull/17", "https://github.com/acme/example/pull/017", "https://github.com/acme/example/pull/17/", "https://github.com/acme/example/pull/17?x", "https://github.com/acme/example/pull/17#x", "https://evil.example/acme/example/pull/17", "https://github.com/acme/other/pull/17", "https://github.com/acme/example/pull/17\n"],
    state: [undefined, null, "closed"], merged: [undefined, null, true],
    closed_at: [undefined, "2026-01-01"], merged_at: [undefined, "2026-01-01"]
  };
  for (const [field, values] of Object.entries(fields)) for (const value of values) {
    const created = response(), readback = response(); const target: any = side === "created" ? created : readback;
    if (value === undefined) delete target[field]; else target[field] = value;
    const snapshot = JSON.stringify([created, readback]);
    expect(compareUpgradePrReadback(expected(), created, readback), `${side}.${field}=${String(value)}`).toBeUndefined();
    expect(JSON.stringify([created, readback])).toBe(snapshot);
  }
  for (const value of [undefined, null, [], "record", 1, false]) {
    expect(compareUpgradePrReadback(expected(), side === "created" ? value : response(), side === "readback" ? value : response())).toBeUndefined();
  }
});

it.each(["created", "readback"] as const)("validates both head/base refs and all nested repository identity fields in %s", (side) => {
  for (const end of ["head", "base"]) {
    for (const field of ["ref", "sha", "repo"]) {
      const created = response(), readback = response(); const target: any = side === "created" ? created : readback;
      delete target[end][field];
      expect(compareUpgradePrReadback(expected(), created, readback)).toBeUndefined();
    }
    for (const [field, value] of [["ref", "wrong-branch"], ["sha", "c".repeat(40)], ["ref", "refs/heads/main"]]) {
      const created = response(), readback = response(); const target: any = side === "created" ? created : readback;
      target[end][field!] = value;
      expect(compareUpgradePrReadback(expected(), created, readback)).toBeUndefined();
    }
    for (const [field, bad] of Object.entries({ id: "123", full_name: "acme/other", visibility: "private", private: true, fork: true, default_branch: "develop" })) {
      for (const value of [undefined, bad]) {
        const created = response(), readback = response(); const target: any = side === "created" ? created : readback;
        const repo = at(target, [end, "repo"]);
        if (value === undefined) delete repo[field]; else repo[field] = value;
        expect(compareUpgradePrReadback(expected(), created, readback), `${side}.${end}.repo.${field}`).toBeUndefined();
      }
    }
  }
});

it("rejects agreeing observations that both contradict independently supplied intent", () => {
  for (const mutate of [
    (v: any) => { v.head.sha = "c".repeat(40); }, (v: any) => { v.base.sha = "c".repeat(40); },
    (v: any) => { v.head.repo.id = 456; v.base.repo.id = 456; },
    (v: any) => { v.head.repo.full_name = "acme/other"; v.base.repo.full_name = "acme/other"; },
    (v: any) => { v.head.ref = "other"; }, (v: any) => { v.base.ref = "develop"; }
  ]) { const created = response(); mutate(created); expect(compareUpgradePrReadback(expected(), created, structuredClone(created))).toBeUndefined(); }
});

it("validates the intent projection independently, including short distinct branch refs", () => {
  for (const [field, values] of Object.entries({
    repository: ["acme/..", "../example", "acme/example\n", "acme/a/b", "a".repeat(40) + "/repo", "acme/" + "r".repeat(101)],
    repositoryId: [0, -1, "123", 1.5, Number.MAX_SAFE_INTEGER + 1],
    baseCommit: ["A".repeat(40), "a".repeat(40) + "\n"], candidateCommit: ["B".repeat(40), "b".repeat(39)],
    branch: ["main", "refs/heads/topic", "", "a".repeat(241), "a..b", "a@{b", ".hidden", "a.lock", "a/", "a ", "a\n"],
    defaultBranch: ["upgrade/reviewed", "refs/heads/main", "", "a".repeat(241), "a..b", "@", "a.lock"]
  })) for (const value of values) {
    const e: any = { ...expected(), [field]: value };
    expect(compareUpgradePrReadback(e, response(), response()), `${field}=${String(value)}`).toBeUndefined();
  }
});

it("supports maximum safe IDs and supported maximum branch/slug lengths", () => {
  const e = { ...expected(), repository: `${"a".repeat(39)}/${"r".repeat(100)}`, repositoryId: Number.MAX_SAFE_INTEGER,
    branch: "feature/" + "a".repeat(232), defaultBranch: "release/" + "b".repeat(232) };
  const created = { ...response(e), id: Number.MAX_SAFE_INTEGER, number: Number.MAX_SAFE_INTEGER, html_url: `https://github.com/${e.repository}/pull/${Number.MAX_SAFE_INTEGER}` };
  expect(compareUpgradePrReadback(e, created, structuredClone(created))).toEqual({ number: Number.MAX_SAFE_INTEGER, url: created.html_url });
});

it("rejects different PR numbers even when each observation has its own canonical URL", () => {
  const created = response(), readback = response();
  readback.number = 18; readback.html_url = "https://github.com/acme/example/pull/18";
  expect(compareUpgradePrReadback(expected(), created, readback)).toBeUndefined();
});

it("rejects malformed or wrong numeric nested repos on either end of either record", () => {
  for (const side of [0, 1]) for (const end of ["head", "base"]) for (const repo of [null, [], {}, "repo", { ...response().head.repo, id: 456 }]) {
    const records: any[] = [response(), response()]; records[side][end].repo = repo;
    expect(compareUpgradePrReadback(expected(), records[0], records[1])).toBeUndefined();
  }
});

it("rejects inherited/accessor required fields without executing accessors or exposing data", () => {
  const created = response(); let executed = false;
  Object.defineProperty(created.head.repo, "id", { get() { executed = true; throw new Error("PRIVATE-ACCESSOR"); } });
  expect(compareUpgradePrReadback(expected(), created, response())).toBeUndefined();
  expect(executed).toBe(false);
  expect(compareUpgradePrReadback(expected(), Object.create(response()), response())).toBeUndefined();
  expect(compareUpgradePrReadback(null as any, response(), response())).toBeUndefined();
});

import { inspectUpgradePrCreation } from "../src/upgrade-pr-readback.js";

it.each(["lost", "conflict", "stale", "malformed", "changed-input"] as const)("retains immutable creation evidence after %s readback failure", (kind) => {
  const e = { ...expected() }, created = response(e);
  const before = JSON.stringify([e, created]);
  const evidence = inspectUpgradePrCreation(e, created);
  expect(evidence).toEqual({ number: 17, url: "https://github.com/acme/example/pull/17" });
  expect(Object.isFrozen(evidence)).toBe(true);
  expect(Object.keys(evidence!)).toEqual(["number", "url"]);
  expect(JSON.stringify([e, created])).toBe(before);
  let readback: any = response(e);
  if (kind === "lost") readback = undefined;
  if (kind === "conflict") { readback.id = 701; readback.number = 18; readback.html_url = "https://github.com/acme/example/pull/18"; }
  if (kind === "stale") readback.head.sha = "c".repeat(40);
  if (kind === "malformed") delete readback.merged_at;
  if (kind === "changed-input") { e.repository = "acme/later"; created.number = 19; created.html_url = "https://github.com/acme/example/pull/19"; }
  expect(compareUpgradePrReadback(e, created, readback)).toBeUndefined();
  expect(evidence).toEqual({ number: 17, url: "https://github.com/acme/example/pull/17" });
  expect(JSON.stringify(evidence)).not.toContain("PRIVATE");
});

it("rejects invalid creation records and mismatched intent without retaining raw claims", () => {
  const paths = [["id"], ["number"], ["html_url"], ["state"], ["merged"], ["closed_at"], ["merged_at"],
    ["head", "ref"], ["head", "sha"], ["base", "ref"], ["base", "sha"]];
  for (const end of ["head", "base"]) for (const key of ["id", "full_name", "visibility", "private", "fork", "default_branch"]) paths.push([end, "repo", key]);
  for (const keys of paths) {
    const created: any = response(); const target = at(created, keys.slice(0, -1)); delete target[keys.at(-1)!];
    const snapshot = JSON.stringify(created);
    expect(inspectUpgradePrCreation(expected(), created), keys.join(".")).toBeUndefined();
    expect(JSON.stringify(created)).toBe(snapshot);
  }
  for (const mutate of [
    (v: any) => { v.id = 0; }, (v: any) => { v.id = "700"; }, (v: any) => { v.number = 1.5; },
    (v: any) => { v.html_url += "?claim=PRIVATE"; }, (v: any) => { v.state = "closed"; }, (v: any) => { v.merged = true; },
    (v: any) => { v.closed_at = "now"; }, (v: any) => { v.merged_at = "now"; },
    (v: any) => { v.head.sha = "c".repeat(40); }, (v: any) => { v.base.sha = "c".repeat(40); },
    (v: any) => { v.head.repo.fork = true; }, (v: any) => { v.base.repo.private = true; }
  ]) { const created = response(); mutate(created); expect(inspectUpgradePrCreation(expected(), created)).toBeUndefined(); }
  for (const value of [undefined, null, [], "PRIVATE", 1]) expect(inspectUpgradePrCreation(expected(), value)).toBeUndefined();
  for (const e of [{ ...expected(), repositoryId: 456 }, { ...expected(), branch: "other" },
    { ...expected(), defaultBranch: "develop" }, { ...expected(), baseCommit: "A".repeat(40) }]) {
    expect(inspectUpgradePrCreation(e, response())).toBeUndefined();
  }
});

it("does not execute creation or expected-input accessors and still requires PR-id agreement", () => {
  let executed = false; const created = response();
  Object.defineProperty(created, "id", { get() { executed = true; throw new Error("PRIVATE"); } });
  expect(inspectUpgradePrCreation(expected(), created)).toBeUndefined();
  const e = expected(); Object.defineProperty(e, "repository", { get() { executed = true; throw new Error("PRIVATE"); } });
  expect(inspectUpgradePrCreation(e, response())).toBeUndefined();
  expect(executed).toBe(false);
  const valid = response(), different = response(); different.id = 701;
  expect(inspectUpgradePrCreation(expected(), valid)).toBeDefined();
  expect(inspectUpgradePrCreation(expected(), different)).toBeDefined();
  expect(compareUpgradePrReadback(expected(), valid, different)).toBeUndefined();
});
