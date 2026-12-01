import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { chmod, copyFile, mkdir, mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { controlWire } from "../src/private-provenance-control.js";
import { brokeredRepositoryRead, withFleetReadBroker } from "../src/upgrade-read-channel.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const worker = join(root, "dist/fleet-read-worker.cjs");
const controllerSha256 = "f".repeat(64);
const appId = 3;
const organizationId = 500;
const owner = generateKeyPairSync("ed25519");
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const pem = rsa.privateKey.export({ type: "pkcs8", format: "pem" });
let directory: string;
let client: Socket;
let broker: Socket;

function brokerInput() {
  const now = Date.now();
  const enrollment = controlWire({
    domain: "bootstrap-fleet-public-read", version: 1, canonicalization: "sorted-json-v1", epoch: 3,
    issuedAt: new Date(now - 10_000).toISOString(),
    expiresAt: new Date(now + 60_000).toISOString(),
    controllerSha256,
    app: { appId, installationId: 4, organizationId, organization: "OMT-Global",
      permissions: { metadata: "read", contents: "read" } },
    repositories: [
      { id: 1194768990, repository: "OMT-Global/bootstrap", inventory: true, pilot: false },
      { id: 1232476439, repository: "OMT-Global/flow", inventory: true, pilot: false }
    ]
  });
  return {
    enrollment: enrollment.toString("base64"),
    signature: sign(null, enrollment, owner.privateKey).toString("base64"),
    ownerPublicKey: owner.publicKey.export({ type: "spki", format: "pem" }),
    minimumEpoch: 3, organizationId, controllerSha256, appId
  };
}

function start(args: string[], input: object, socket: Socket, keyFd?: number, nodeArgs = [worker]) {
  const child = spawn(process.execPath, [...nodeArgs, ...args], {
    cwd: directory, env: {}, stdio: ["pipe", "pipe", "pipe", socket, ...(keyFd === undefined ? [] : [keyFd])],
    timeout: 5000, killSignal: "SIGKILL"
  });
  const output: Buffer[] = [], errors: Buffer[] = [];
  child.stdout!.on("data", (chunk: Buffer) => output.push(chunk));
  child.stderr!.on("data", (chunk: Buffer) => errors.push(chunk));
  const done = once(child, "close").then(([code, signal]) => ({
    code, signal, stdout: Buffer.concat(output).toString("utf8"), stderr: Buffer.concat(errors).toString("utf8")
  }));
  // The child now owns its descriptor. A parent copy could buffer its peer's frames.
  socket.destroy();
  child.stdin!.end(JSON.stringify(input));
  return done;
}

beforeAll(() => {
  execFileSync(process.execPath, ["scripts/ci/build-fleet-read-worker.mjs"], { cwd: root });
});

beforeEach(async () => {
  // Short socket path also fits macOS's sockaddr_un.
  directory = await mkdtemp("/tmp/bootstrap-worker-");
  const socketPath = join(directory, "broker.sock");
  const listener = createServer({ pauseOnConnect: true });
  const listening = once(listener, "listening");
  listener.listen(socketPath);
  await listening;
  const connected = once(listener, "connection");
  client = createConnection(socketPath);
  const ready = once(client, "connect");
  [broker] = await connected as [Socket];
  await ready;
  listener.close();
  await writeFile(join(directory, "app.pem"), pem, { mode: 0o600 });
});

afterEach(async () => {
  client?.destroy();
  broker?.destroy();
  if (directory) await rm(directory, { recursive: true, force: true });
});

function controllerInput() {
  return { kind: "dry-run", requestPath: join(directory, "missing.json"), json: true };
}

describe("packaged fleet read workers", () => {
  it("signs an App JWT, uses one scoped grant and revokes it over the packaged channel", async () => {
    const installed = join(directory, "isolated");
    await mkdir(installed);
    const bundle = join(installed, "worker.cjs");
    await copyFile(worker, bundle);
    await writeFile(join(directory, "app-public.pem"), rsa.publicKey.export({ type: "spki", format: "pem" }));
    const key = await open(join(directory, "app.pem"), "r");
    const fixture = join(root, "tests/fixtures/fleet-read-worker-provider.cjs");
    const done = start(["broker"], brokerInput(), broker, key.fd, ["--require", fixture, bundle]);
    try {
      const signal = AbortSignal.timeout(5000);
      const read = await withFleetReadBroker(client, signal, async () =>
        brokeredRepositoryRead("/repos/OMT-Global/bootstrap", false, signal));
      expect(read?.value).toMatchObject({ id: 1194768990, full_name: "OMT-Global/bootstrap", private: false });
      expect(read?.value).not.toHaveProperty("temp_clone_token");
      expect(await done).toEqual({ code: 0, signal: null, stdout: "", stderr: "" });
      const routes = await readFile(join(directory, "requests.log"), "utf8");
      expect(routes.trimEnd().split("\n")).toEqual([
        "GET /app", "GET /app/installations/4", "POST /app/installations/4/access_tokens",
        "GET /installation/repositories?per_page=100&page=1",
        "GET /repos/OMT-Global/bootstrap", "GET /repos/OMT-Global/bootstrap", "DELETE /installation/token"
      ]);
    } finally { await key.close(); }
  });

  it("returns a blocked public report after both isolated workers finish normally", async () => {
    const key = await open(join(directory, "app.pem"), "r");
    try {
      const [left, right] = await Promise.all([
        start(["controller"], controllerInput(), client),
        start(["broker"], brokerInput(), broker, key.fd)
      ]);
      expect(right).toEqual({ code: 0, signal: null, stdout: "", stderr: "" });
      expect(left).toMatchObject({ code: 0, signal: null, stderr: "" });
      const result = JSON.parse(left.stdout);
      expect(result.exitCode).toBe(1);
      expect(JSON.parse(result.output)).toMatchObject({
        status: "blocked", reason: "request-unavailable", authority: "none", publication: "unavailable"
      });
    } finally { await key.close(); }
  });

  it("fails the broker process when its controller disappears before close", async () => {
    const key = await open(join(directory, "app.pem"), "r");
    try {
      const done = start(["broker"], brokerInput(), broker, key.fd);
      client.destroy();
      const failed = await done;
      expect(failed.signal).toBeNull();
      expect(failed.code).toBeGreaterThanOrEqual(2);
      expect(failed.stdout).toBe("");
    } finally { await key.close(); }
  });

  it("withholds the public report when the broker refuses cleanup", async () => {
    const closing = once(broker, "data");
    broker.resume();
    const done = start(["controller"], controllerInput(), client);
    const [frame] = await closing;
    expect(JSON.parse(frame.toString())).toEqual({ v: 1, seq: 1, op: "close" });
    broker.write('{"v":1,"seq":1,"op":"close","ok":false,"code":"broker-cleanup"}\n');
    const failed = await done;
    expect(failed.signal).toBeNull();
    expect(failed.code).toBeGreaterThanOrEqual(2);
    expect(failed.stdout).toBe("");
  });

  it.each([
    "unsigned enrollment", "mismatched App", "group-readable signing key", "writable key descriptor",
    "credential in configuration", "unexpected argument"
  ] as const)(
    "fails closed for %s without printing broker inputs", async (cause) => {
      const input = brokerInput(), args = ["broker"], keyPath = join(directory, "app.pem");
      if (cause === "unsigned enrollment") input.signature = Buffer.alloc(64).toString("base64");
      if (cause === "mismatched App") input.appId++;
      if (cause === "group-readable signing key") await chmod(keyPath, 0o640);
      if (cause === "credential in configuration") Object.assign(input, { privateKey: "unexpected-private-fixture-marker" });
      if (cause === "unexpected argument") args.push("unexpected-private-fixture-marker");
      const key = await open(keyPath, cause === "writable key descriptor" ? "r+" : "r");
      try {
        const failed = await start(args, input, broker, key.fd);
        expect(failed.signal).toBeNull();
        expect(failed.code).toBeGreaterThanOrEqual(2);
        expect(failed.stdout).toBe("");
        expect(failed.stderr).not.toContain("BEGIN PRIVATE KEY");
        expect(failed.stderr.includes(pem.toString().split("\n")[1]!)).toBe(false);
        expect(failed.stderr.includes(input.enrollment)).toBe(false);
        expect(failed.stderr.includes(input.signature)).toBe(false);
        expect(failed.stderr).not.toContain("unexpected-private-fixture-marker");
      } finally { await key.close(); }
    }
  );
});
