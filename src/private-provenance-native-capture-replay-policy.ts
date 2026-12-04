import { requireControl } from "./private-provenance-control.js";
import { publicReadyVersion } from "./private-provenance-native-contract.js";

export interface NativeCaptureReplayStorage {
  readonly bucket: string;
  readonly accountId: string;
  readonly serviceKey: string;
}

const replayKey = /^capture-replay\/v1\/native\/(?:admission|submission)\/[0-9a-f]{64}\.json$/;
const stateBucket = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const kmsKeyId = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$/;

/** Candidate session policy for one exact phase and object. Effective AWS permissions require separate qualification. */
export function nativeCaptureReplayLeasePolicy(scope: NativeCaptureReplayStorage, key: string,
  versionId: string | undefined): string {
  const { bucket, accountId, serviceKey } = scope;
  const keyPrefix = `arn:aws:kms:us-east-2:${accountId}:key/`;
  requireControl(replayKey.test(key) && stateBucket.test(bucket) && !bucket.includes("..")
    && !/^\d+\.\d+\.\d+\.\d+$/.test(bucket) && !/^(xn--|sthree-|amzn-s3-demo-)/.test(bucket)
    && !/(-s3alias|--ol-s3|\.mrap|--x-s3|--table-s3)$/.test(bucket)
    && /^[0-9]{12}$/.test(accountId) && serviceKey.startsWith(keyPrefix)
    && kmsKeyId.test(serviceKey.slice(keyPrefix.length)));
  if (versionId !== undefined) {
    requireControl(publicReadyVersion.safeParse(versionId).success && !versionId.includes("${")
      && !/[^\x20-\xff]/u.test(versionId));
  }
  const resource = `arn:aws:s3:::${bucket}/${key}`;
  const statement = versionId === undefined ? {
    Effect: "Allow", Action: "s3:PutObject", Resource: resource,
    Condition: { StringEquals: {
      "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms",
      "s3:x-amz-server-side-encryption-aws-kms-key-id": serviceKey
    } }
  } : {
    Effect: "Allow", Action: "s3:GetObjectVersion", Resource: resource,
    Condition: { StringEquals: { "s3:VersionId": versionId } }
  };
  const policy = JSON.stringify({ Version: "2012-10-17", Statement: [statement, {
    Effect: "Allow", Action: versionId === undefined ? "kms:GenerateDataKey" : "kms:Decrypt", Resource: serviceKey,
    Condition: { StringEquals: {
      "kms:ViaService": "s3.us-east-2.amazonaws.com", "kms:CallerAccount": accountId,
      "kms:EncryptionContext:aws:s3:arn": resource
    } }
  }] });
  requireControl(Buffer.byteLength(policy) <= 2048);
  return policy;
}
