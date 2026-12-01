import type { IncomingMessage, ServerResponse } from "node:http";
import { PrivateIdentityError } from "./private-provenance-identity.js";

export function requireRequest(value: unknown): asserts value {
  if (!value) throw new PrivateIdentityError();
}

export function header(request: IncomingMessage, name: string): string | undefined {
  const values = request.headersDistinct[name];
  requireRequest(values === undefined || values.length === 1);
  return values?.[0];
}

export function fixedLength(request: IncomingMessage, maximum: number): number {
  const value = header(request, "content-length");
  requireRequest(value !== undefined && /^(?:0|[1-9][0-9]{0,5})$/.test(value));
  const length = Number(value);
  requireRequest(length <= maximum);
  return length;
}

export function requestActive(signal: AbortSignal, deadline = Infinity): boolean {
  return !signal.aborted && performance.now() < deadline;
}

export async function exactBody(request: IncomingMessage, length: number, signal: AbortSignal, deadline = Infinity): Promise<Buffer> {
  const body = Buffer.alloc(length);
  let offset = 0;
  for await (const chunk of request) {
    requireRequest(requestActive(signal, deadline) && Buffer.isBuffer(chunk) && chunk.byteLength > 0
      && offset + chunk.byteLength <= length);
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  requireRequest(requestActive(signal, deadline) && request.complete && request.rawTrailers.length === 0 && offset === length);
  return body;
}

export function credentials(request: IncomingMessage, maximumProof: number) {
  const bearer = header(request, "authorization");
  const proofValue = header(request, "x-bootstrap-workload-proof");
  requireRequest(bearer && bearer.length <= 16_384 + "Bearer ".length
    && /^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(bearer)
    && proofValue && proofValue.length <= Math.ceil(maximumProof / 3) * 4);
  const proof = Buffer.from(proofValue, "base64");
  requireRequest(proof.byteLength > 0 && proof.byteLength <= maximumProof && proof.toString("base64") === proofValue);
  return { token: bearer.slice("Bearer ".length), proof };
}

export function send(response: ServerResponse, status: number, body: Buffer, close: boolean) {
  response.writeHead(status, {
    "content-type": "application/json", "content-length": body.byteLength,
    "cache-control": "no-store", "x-content-type-options": "nosniff",
    ...(close ? { connection: "close" } : {})
  });
  response.end(body);
}

export function deny(response: ServerResponse, denied: Buffer) {
  if (response.destroyed || response.writableEnded) return;
  if (response.headersSent) { response.destroy(); return; }
  try { send(response, 400, denied, true); }
  catch { response.destroy(); }
}
