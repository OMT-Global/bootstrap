import { timingSafeEqual } from "node:crypto";
import { GenerateDataKeyCommand, type GenerateDataKeyCommandOutput } from "@aws-sdk/client-kms";
import { verifyNativeCaptureSource, type NativeCaptureSource } from "./private-provenance-capture-ingress.js";
import { encryptPrivateEnvelope, privateProvenanceKeyContext, PRIVATE_PROVENANCE_LIMITS } from "./private-provenance-codec.js";
import { PrivateControlError, requireControl } from "./private-provenance-control.js";
import { inspectCurrentDeployment, type CurrentDeployment } from "./private-provenance-deployment.js";
import { nativeCaptureEnvelopeBinding } from "./private-provenance-native-receipt.js";

function wipe(bytes: unknown): void {
  if (ArrayBuffer.isView(bytes) && bytes instanceof Uint8Array) {
    try { Uint8Array.prototype.fill.call(bytes, 0); }
    catch { throw new PrivateControlError(); }
  }
}

function aliasesOrCopies(wrapped: Uint8Array, clear: Uint8Array): boolean {
  return (wrapped.buffer === clear.buffer && wrapped.byteOffset < clear.byteOffset + clear.byteLength
    && clear.byteOffset < wrapped.byteOffset + wrapped.byteLength)
    || (wrapped.byteLength === clear.byteLength && timingSafeEqual(wrapped, clear));
}

/** Prepare request data and seal its response. The caller retains all provider, replay and category authority. */
export function prepareNativeCaptureKey(current: CurrentDeployment, source: NativeCaptureSource, now: Date) {
  try {
    let observed = Date.prototype.getTime.call(now);
    const at = new Date(observed);
    const { installed } = inspectCurrentDeployment(current, at);
    const { binding, localWorkloadId } = installed;
    requireControl(binding.workloads.some((workload) => workload.id === localWorkloadId && workload.purpose === "capture"));
    const { admission, expires } = verifyNativeCaptureSource(current, source, at);
    const base = nativeCaptureEnvelopeBinding(admission);
    Object.freeze(base.subject);
    Object.freeze(base);
    const context = privateProvenanceKeyContext(base);
    const { accountId, keys: { clientArn } } = binding.aws;
    const contextEntries = Object.entries(context);
    const sessionPolicy = JSON.stringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "kms:GenerateDataKey", Resource: clientArn,
      Condition: {
        StringEquals: { "kms:CallerAccount": accountId, ...Object.fromEntries(
          contextEntries.map(([key, value]) => [`kms:EncryptionContext:${key}`, value])) },
        "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": contextEntries.map(([key]) => key) }
      }
    }] });
    let phase: "ready" | "requested" | "spent" = "ready";

    function checkCurrent(at: Date, signal?: AbortSignal): void {
      const stamp = Date.prototype.getTime.call(at);
      requireControl(!signal?.aborted && stamp >= observed && stamp < expires);
      inspectCurrentDeployment(current, new Date(stamp));
      requireControl(!signal?.aborted);
      observed = stamp;
    }

    function takeRequest(at: Date, signal?: AbortSignal): GenerateDataKeyCommand {
      try {
        requireControl(phase === "ready");
        phase = "spent";
        checkCurrent(at, signal);
        const command = new GenerateDataKeyCommand(Object.freeze({ KeyId: clientArn, KeySpec: "AES_256", EncryptionContext: context }));
        Object.defineProperty(command, "input", { writable: false, configurable: false });
        phase = "requested";
        return command;
      } catch { throw new PrivateControlError(); }
    }

    function seal(response: GenerateDataKeyCommandOutput, ownedEvidence: Buffer, at: Date, signal?: AbortSignal): Buffer {
      const requested = phase === "requested";
      if (requested) phase = "spent";
      let plaintext: Uint8Array | undefined;
      let wrappedKey: Uint8Array | undefined;
      try {
        try { plaintext = response?.Plaintext; }
        finally { wrappedKey = response?.CiphertextBlob; }
        requireControl(requested);
        const { $metadata, CiphertextForRecipient, KeyId } = response;
        requireControl($metadata?.httpStatusCode === 200 && ($metadata.attempts === undefined || $metadata.attempts === 1)
          && KeyId === clientArn && CiphertextForRecipient === undefined && plaintext instanceof Uint8Array && plaintext.byteLength === 32
          && wrappedKey instanceof Uint8Array && wrappedKey.byteLength > 0 && wrappedKey.byteLength <= PRIVATE_PROVENANCE_LIMITS.wrappedKey
          && Buffer.isBuffer(ownedEvidence) && ownedEvidence.byteLength > 0 && ownedEvidence.byteLength <= PRIVATE_PROVENANCE_LIMITS.input);
        requireControl(!aliasesOrCopies(wrappedKey, plaintext) && !aliasesOrCopies(wrappedKey, ownedEvidence));
        checkCurrent(at, signal);
        const key = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
        const sealed = encryptPrivateEnvelope(base, clientArn, key, wrappedKey, ownedEvidence);
        requireControl(!signal?.aborted);
        return sealed;
      } catch { throw new PrivateControlError(); }
      finally {
        try { wipe(plaintext); }
        finally {
          try { wipe(wrappedKey); }
          finally { wipe(ownedEvidence); }
        }
      }
    }

    return Object.freeze({ sessionPolicy, takeRequest, seal });
  } catch { throw new PrivateControlError(); }
}
