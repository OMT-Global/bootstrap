import { sign, type KeyObject } from "node:crypto";

/** Sign a short-lived GitHub App JWT with the caller's own App key. */
export function gitHubAppJwt(key: KeyObject, appId: number, now = Date.now()): string {
  if (key.asymmetricKeyType !== "rsa" || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 ||
      !Number.isSafeInteger(appId) || appId < 1 || !Number.isFinite(now)) throw new Error("Release App key unavailable.");
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const seconds = Math.floor(now / 1000);
  const content = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({ iat: seconds - 60, exp: seconds + 540, iss: String(appId) })}`;
  return `${content}.${sign("RSA-SHA256", Buffer.from(content), key).toString("base64url")}`;
}
