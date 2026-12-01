import type { IncomingMessage, RequestListener, ServerResponse } from "node:http";
import { TLSSocket } from "node:tls";
import { controlWire } from "./private-provenance-control.js";
import { MAX_NATIVE_CAPTURE_DELIVERY } from "./private-provenance-capture-ingress.js";
import { createPrivateNativeCaptureAdmissionIngress, PrivateIdentityError,
  type PrivateNativeCaptureDelivery, type PrivateRoleIdentity } from "./private-provenance-identity.js";
import { NATIVE_CAPTURE_ADMISSION_ROUTE } from "./private-provenance-native-contract.js";
import { credentials, deny, exactBody, fixedLength, header, requestActive, requireRequest, send } from "./private-provenance-http-framing.js";

const CHALLENGE_ROUTE = `${NATIVE_CAPTURE_ADMISSION_ROUTE}/challenge`;
const MAX_DOCUMENT = 16_384;
const MAX_REQUESTS = 16;
const REQUEST_TIMEOUT_MS = 120_000;
const CAPTURE_DENIED = controlWire({ error: "Native capture admission unavailable or invalid." });

async function sendAndObserveFinish(response: ServerResponse, body: Buffer, signal: AbortSignal) {
  let finish: (() => void) | undefined;
  let abort: (() => void) | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      finish = () => resolve();
      abort = () => reject(new PrivateIdentityError());
      requireRequest(!signal.aborted);
      response.once("finish", finish);
      signal.addEventListener("abort", abort, { once: true });
      send(response, 200, body, true);
    });
  } finally {
    if (finish) response.removeListener("finish", finish);
    if (abort) signal.removeEventListener("abort", abort);
  }
}

/** Deliver only the verified handle, after the acknowledgement finishes on the challenged HTTPS connection. */
export function createPrivateNativeCaptureAdmissionRequestListener(identity: PrivateRoleIdentity,
  onDelivery: (delivery: PrivateNativeCaptureDelivery) => undefined, signal?: AbortSignal): RequestListener {
  const ingress = createPrivateNativeCaptureAdmissionIngress(identity, signal);
  const host = new URL(ingress.origin).host;
  const challenged = new WeakSet<TLSSocket>();
  const retired = new WeakSet<TLSSocket>();
  const active = new WeakSet<TLSSocket>();
  let count = 0;

  async function serve(request: IncomingMessage, response: ServerResponse) {
    const socket = request.socket;
    if (!(socket instanceof TLSSocket) || !socket.encrypted || socket.destroyed) {
      deny(response, CAPTURE_DENIED); return;
    }
    if (active.has(socket)) { socket.destroy(); return; }
    if (retired.has(socket) || count >= MAX_REQUESTS) { retired.add(socket); deny(response, CAPTURE_DENIED); return; }
    active.add(socket);
    count++;
    const deadline = performance.now() + REQUEST_TIMEOUT_MS;
    const controller = new AbortController();
    const abort = () => controller.abort();
    const incomingClose = () => { if (!request.complete) abort(); };
    const outgoingClose = () => { if (!response.writableFinished) abort(); };
    request.once("close", incomingClose);
    request.once("error", abort);
    response.once("close", outgoingClose);
    response.once("error", abort);
    socket.once("close", outgoingClose);
    const timer = setTimeout(() => {
      abort(); retired.add(socket); socket.destroy();
    }, REQUEST_TIMEOUT_MS);
    timer.unref();
    try {
      requireRequest(request.httpVersion === "1.1" && request.method === "POST" && header(request, "host") === host);
      for (const forbidden of ["transfer-encoding", "content-encoding", "trailer", "expect", "upgrade"]) {
        requireRequest(header(request, forbidden) === undefined);
      }
      const length = fixedLength(request, MAX_NATIVE_CAPTURE_DELIVERY);
      if (request.url === CHALLENGE_ROUTE) {
        requireRequest(length === 0 && !challenged.has(socket) && header(request, "authorization") === undefined
          && header(request, "x-bootstrap-workload-proof") === undefined);
        await exactBody(request, length, controller.signal, deadline);
        requireRequest(requestActive(controller.signal, deadline) && request.socket === socket && !socket.destroyed
          && !response.destroyed && !response.writableEnded);
        const challenge = ingress.challenge(socket);
        requireRequest(requestActive(controller.signal, deadline));
        challenged.add(socket);
        send(response, 200, controlWire(challenge), false);
        return;
      }
      requireRequest(request.url === NATIVE_CAPTURE_ADMISSION_ROUTE && challenged.has(socket) && length > 0
        && header(request, "content-type") === "application/json");
      retired.add(socket);
      const { token, proof } = credentials(request, MAX_DOCUMENT);
      const body = await exactBody(request, length, controller.signal, deadline);
      requireRequest(requestActive(controller.signal, deadline) && request.socket === socket && !socket.destroyed
        && !response.destroyed && !response.writableEnded);
      const delivery = await ingress.receive(socket, token, proof, body, controller.signal);
      const bytes = await ingress.acknowledge(socket, delivery);
      requireRequest(requestActive(controller.signal, deadline) && request.socket === socket && !socket.destroyed
        && !response.destroyed && !response.writableEnded && bytes.byteLength > 0 && bytes.byteLength <= MAX_DOCUMENT);
      await sendAndObserveFinish(response, bytes, controller.signal);
      requireRequest(requestActive(controller.signal, deadline) && response.writableFinished);
      ingress.requireHandoff(delivery);
      onDelivery(delivery);
    } catch {
      retired.add(socket);
      if (requestActive(controller.signal, deadline) && !socket.destroyed) deny(response, CAPTURE_DENIED);
      else { abort(); socket.destroy(); }
    } finally {
      clearTimeout(timer);
      request.removeListener("close", incomingClose);
      request.removeListener("error", abort);
      response.removeListener("close", outgoingClose);
      response.removeListener("error", abort);
      socket.removeListener("close", outgoingClose);
      active.delete(socket);
      count--;
    }
  }
  return (request, response) => { void serve(request, response); };
}
