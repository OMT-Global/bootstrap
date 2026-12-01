import { createPrivateKey, createPublicKey } from "node:crypto";
import { closeSync, fstatSync, readSync, writeSync } from "node:fs";
import { Socket } from "node:net";
import { z } from "zod";
import { gitHubAppJwt } from "./github-app-jwt.js";
import { createFleetReadBroker } from "./upgrade-read-broker.js";
import { serveFleetReadBroker } from "./upgrade-read-channel.js";
import { runFleetReadCommand } from "./upgrade-read-entry.js";
import { parseBrokerJson } from "./upgrade-read-protocol.js";

const maximumInput = 192 * 1024;
const positiveId = z.number().int().positive().safe();
const commandFields = { requestPath: z.string().min(1).max(4096), json: z.boolean().optional() };
const commandSchema = z.discriminatedUnion("kind", [
  z.object({ ...commandFields, kind: z.literal("dry-run") }).strict(),
  z.object({ ...commandFields, kind: z.literal("pilot-ci"), mergedCommit: z.string().regex(/^[a-f0-9]{40}$/) }).strict()
]);
const brokerSchema = z.object({
  enrollment: z.base64().min(1).max(174764), signature: z.base64().length(88),
  ownerPublicKey: z.string().max(1024).regex(/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/),
  minimumEpoch: z.number().int().nonnegative().safe(), organizationId: positiveId, appId: positiveId,
  controllerSha256: z.string().length(64).regex(/^[a-f0-9]+$/)
}).strict();

function unavailable(): Error { return new Error("Fleet read worker unavailable."); }

async function readConfiguration(): Promise<unknown> {
  if (process.stdin.isTTY) throw unavailable();
  const parts: Buffer[] = [];
  let length = 0;
  const timeout = setTimeout(() => process.stdin.destroy(unavailable()), 10_000);
  try {
    for await (const chunk of process.stdin) {
      if (!Buffer.isBuffer(chunk) || (length += chunk.length) > maximumInput) throw unavailable();
      parts.push(chunk);
    }
    return parseBrokerJson(Buffer.concat(parts, length), maximumInput);
  } finally {
    clearTimeout(timeout);
  }
}

/** The broker child opens the fixed key read-only under its dedicated UID before exec. */
function readAppKey() {
  const fd = 4;
  let pem: Buffer | undefined;
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || !process.geteuid || BigInt(process.geteuid()) !== before.uid || before.nlink !== 1n ||
        ![0o400n, 0o600n].includes(before.mode & 0o7777n) || before.size < 1n || before.size > 16_384n) throw unavailable();
    // A zero-length write to a regular read-only descriptor must fail with EBADF; no key bytes are changed.
    try {
      writeSync(fd, Buffer.alloc(0), 0, 0, 0);
      throw unavailable();
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== "EBADF") throw unavailable(); }
    pem = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < pem.length) {
      const count = readSync(fd, pem, offset, pem.length - offset, offset);
      if (!count) throw unavailable();
      offset += count;
    }
    const after = fstatSync(fd, { bigint: true });
    if (after.dev !== before.dev || after.ino !== before.ino || after.size !== before.size || after.nlink !== before.nlink ||
        after.uid !== before.uid || after.mode !== before.mode || after.ctimeNs !== before.ctimeNs || after.mtimeNs !== before.mtimeNs) throw unavailable();
    if (!/^-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----\r?\n?$/.test(pem.toString("latin1"))) throw unavailable();
    const key = createPrivateKey(pem);
    if (key.asymmetricKeyType !== "rsa" || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw unavailable();
    return key;
  } finally {
    pem?.fill(0);
    closeSync(fd);
  }
}

async function run(): Promise<void> {
  const [role, ...extra] = process.argv.slice(2);
  if ((role !== "controller" && role !== "broker") || extra.length) throw unavailable();
  const raw = await readConfiguration();
  const socket = new Socket({ fd: 3, readable: true, writable: true });
  const signal = AbortSignal.timeout(300_000);
  try {
    if (role === "broker") {
      const config = brokerSchema.parse(raw);
      const bytes = Buffer.from(config.enrollment, "base64");
      const { app } = z.object({ app: z.object({ appId: positiveId }) }).parse(parseBrokerJson(bytes, 128 * 1024));
      if (app.appId !== config.appId) throw unavailable();
      const key = readAppKey();
      const broker = createFleetReadBroker(bytes, Buffer.from(config.signature, "base64"), {
        ownerSigningKey: createPublicKey(config.ownerPublicKey), minimumEpoch: config.minimumEpoch,
        verifiedControllerSha256: config.controllerSha256, organizationId: config.organizationId
      }, async (signerSignal) => { signerSignal.throwIfAborted(); return gitHubAppJwt(key, app.appId); }, signal);
      await serveFleetReadBroker(socket, broker, { requireClose: true });
    } else {
      const request = commandSchema.parse(raw);
      const options = { requestPath: request.requestPath, ...(request.json === undefined ? {} : { json: request.json }) };
      const command = request.kind === "dry-run" ? { ...options, kind: request.kind } :
        { ...options, kind: request.kind, mergedCommit: request.mergedCommit };
      const result = await runFleetReadCommand(socket, signal, command);
      if (result.exitCode !== 0 && result.exitCode !== 1) throw unavailable();
      const report = JSON.stringify(result) + "\n";
      if (Buffer.byteLength(report) > 1024 * 1024) throw unavailable();
      process.stdout.write(report);
    }
  } finally {
    socket.destroy();
  }
}

run().catch(() => {
  process.exitCode = 2;
  process.stderr.write("Fleet read worker unavailable.\n");
});
