import type { IncomingMessage, RequestListener, ServerResponse } from "node:http";
import { TLSSocket } from "node:tls";
import {
  createPrivateReadAuditIngress, persistPrivateRoleAuditEvent,
  signPrivateRoleAuditAck, type PrivateRoleIdentity
} from "./private-provenance-identity.js";
import { controlWire } from "./private-provenance-control.js";
import { credentials, deny, exactBody, fixedLength, header, requireRequest, send } from "./private-provenance-http-framing.js";

const MAX_BODY = 65_536;
const MAX_PROOF = 4_096;
const MAX_REQUESTS = 16;
const REQUEST_TIMEOUT_MS = 30_000;
const DENIED = controlWire({ error: "Private audit request unavailable or invalid." });

/** Use as the direct Node HTTPS listener of the enrolled audit worker. */
export function createPrivateReadAuditRequestListener(identity: PrivateRoleIdentity): RequestListener {
  const ingress = createPrivateReadAuditIngress(identity);
  const host = new URL(ingress.origin).host;
  const challenged = new WeakSet<TLSSocket>();
  const retired = new WeakSet<TLSSocket>();
  const active = new WeakSet<TLSSocket>();
  let count = 0;

  async function serve(request: IncomingMessage, response: ServerResponse) {
    const socket = request.socket;
    if (!(socket instanceof TLSSocket) || !socket.encrypted || socket.destroyed) {
      deny(response, DENIED); return;
    }
    // A pipelined request cannot share the active challenge or receive a second acknowledgment.
    if (active.has(socket)) { retired.add(socket); socket.destroy(); return; }
    if (retired.has(socket)) { deny(response, DENIED); return; }
    if (count >= MAX_REQUESTS) { retired.add(socket); deny(response, DENIED); return; }
    active.add(socket);
    count++;
    const controller = new AbortController();
    const abort = () => controller.abort();
    const incomingClose = () => { if (!request.complete) abort(); };
    const outgoingClose = () => { if (!response.writableFinished) abort(); };
    request.once("close", incomingClose);
    request.once("error", abort);
    response.once("close", outgoingClose);
    response.once("error", abort);
    socket.once("close", abort);
    const timer = setTimeout(() => {
      abort(); retired.add(socket); socket.destroy();
    }, REQUEST_TIMEOUT_MS);
    try {
      requireRequest(request.httpVersion === "1.1" && request.method === "POST" && header(request, "host") === host);
      for (const forbidden of ["transfer-encoding", "content-encoding", "trailer", "expect", "upgrade"]) {
        requireRequest(header(request, forbidden) === undefined);
      }
      const length = fixedLength(request, MAX_BODY);
      if (request.url === "/challenge") {
        requireRequest(length === 0 && !challenged.has(socket) && header(request, "authorization") === undefined
          && header(request, "x-bootstrap-workload-proof") === undefined);
        await exactBody(request, length, controller.signal);
        requireRequest(!socket.destroyed && !response.destroyed && !response.writableEnded);
        const challenge = ingress.challenge(socket);
        challenged.add(socket);
        send(response, 200, controlWire(challenge), false);
        return;
      }
      requireRequest(request.url === "/audit" && challenged.has(socket) && length > 0
        && header(request, "content-type") === "application/json");
      retired.add(socket);
      const { token, proof } = credentials(request, MAX_PROOF);
      const body = await exactBody(request, length, controller.signal);
      const admitted = await ingress.admit(socket, token, proof, body, controller.signal);
      requireRequest(!controller.signal.aborted);
      const evidence = await persistPrivateRoleAuditEvent(identity, admitted, controller.signal);
      const acknowledgment = await signPrivateRoleAuditAck(identity, evidence, controller.signal);
      requireRequest(!controller.signal.aborted && !socket.destroyed && !response.destroyed && !response.writableEnded);
      send(response, 200, acknowledgment, true);
    } catch {
      retired.add(socket);
      if (!controller.signal.aborted) deny(response, DENIED);
    } finally {
      clearTimeout(timer);
      request.removeListener("close", incomingClose);
      request.removeListener("error", abort);
      response.removeListener("close", outgoingClose);
      response.removeListener("error", abort);
      socket.removeListener("close", abort);
      active.delete(socket);
      count--;
    }
  }
  return (request, response) => { void serve(request, response); };
}
