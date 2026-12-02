import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import type { ProvenanceSigningKeyPair } from "../../src/provenance.js";

// A random encoded public key can resemble a credential and change which validation a test exercises.
export function fixtureSigningKey(label: string): ProvenanceSigningKeyPair {
  const seed = createHash("sha256").update(label).digest();
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const key = createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seed]), format: "der", type: "pkcs8" });
  const publicJwk = createPublicKey(key).export({ format: "jwk" });
  return { publicKey: { kty: "OKP", crv: "Ed25519", x: publicJwk.x! }, privateKey: key.export({ format: "jwk" }) };
}
