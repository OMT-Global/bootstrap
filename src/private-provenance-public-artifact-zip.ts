import { inflateRawSync } from "node:zlib";
import { PrivateControlError, requireControl } from "./private-provenance-control.js";
import { PRIVATE_PROVENANCE_LIMITS } from "./private-provenance-codec.js";

export const MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES = 256 * 1024;

const LOCAL_HEADER_BYTES = 30;
const CENTRAL_HEADER_BYTES = 46;
const END_RECORD_BYTES = 22;
const STORED = 0;
const DEFLATE = 8;
const DESCRIPTOR_FLAG = 0x0008;
const UTF8_FLAG = 0x0800;
const DEFLATE_LEVEL_FLAGS = 0x0006;
const ENTRY_PATH = /^provenance\/runs\/[0-9a-f]{40}\/gh-[1-9][0-9]{0,19}-[1-9][0-9]{0,19}\/public-envelope\.json$/;

function crc32(bytes: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ ((crc & 1) === 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function inflate(bytes: Buffer, size: number): Buffer {
  try {
    // Node's sync type declaration omits the documented info:true result.
    const result = inflateRawSync(bytes, { info: true, maxOutputLength: size }) as unknown as {
      buffer: Buffer;
      engine: { bytesWritten: number };
    };
    requireControl(result.engine.bytesWritten === bytes.length);
    return result.buffer;
  } catch {
    throw new PrivateControlError();
  }
}

/** Read the pinned uploader's single-file ZIP32 profile entirely in memory. */
export function readPublicProvenanceArtifactEntry(archive: Uint8Array, expectedPath: string): Buffer {
  requireControl(archive instanceof Uint8Array && archive.byteLength >= LOCAL_HEADER_BYTES + CENTRAL_HEADER_BYTES + END_RECORD_BYTES
    && archive.byteLength <= MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES && typeof expectedPath === "string" && ENTRY_PATH.test(expectedPath));
  const bytes = Buffer.from(archive);
  const name = Buffer.from(expectedPath, "ascii");
  const end = bytes.length - END_RECORD_BYTES;
  const central = bytes.readUInt32LE(end + 16);
  const centralSize = bytes.readUInt32LE(end + 12);
  // Exact layout admits one local record at byte zero and one terminal directory record.
  requireControl(bytes.readUInt32LE(end) === 0x06054b50 && bytes.readUInt32LE(end + 4) === 0
    && bytes.readUInt16LE(end + 8) === 1 && bytes.readUInt16LE(end + 10) === 1
    && bytes.readUInt16LE(end + 20) === 0 && central >= LOCAL_HEADER_BYTES
    && centralSize === CENTRAL_HEADER_BYTES + name.length && central + centralSize === end);

  const platform = bytes.readUInt8(central + 5);
  const version = bytes.readUInt16LE(central + 6);
  const flags = bytes.readUInt16LE(central + 8);
  const method = bytes.readUInt16LE(central + 10);
  const checksum = bytes.readUInt32LE(central + 16);
  const compressedSize = bytes.readUInt32LE(central + 20);
  const size = bytes.readUInt32LE(central + 24);
  const attributes = bytes.readUInt32LE(central + 38);
  const usesDescriptor = (flags & DESCRIPTOR_FLAG) !== 0;
  const supportedFlags = UTF8_FLAG | DESCRIPTOR_FLAG | (method === DEFLATE ? DEFLATE_LEVEL_FLAGS : 0);
  requireControl(bytes.readUInt32LE(central) === 0x02014b50 && (method === STORED || method === DEFLATE)
    && (flags & ~supportedFlags) === 0
    && (version === 20 || (version === 10 && method === STORED && !usesDescriptor))
    && size > 0 && size <= PRIVATE_PROVENANCE_LIMITS.publicEnvelope && compressedSize > 0
    && bytes.readUInt16LE(central + 28) === name.length
    && bytes.readUInt16LE(central + 30) === 0 && bytes.readUInt16LE(central + 32) === 0
    && bytes.readUInt16LE(central + 34) === 0 && (bytes.readUInt16LE(central + 36) & ~1) === 0
    && bytes.readUInt32LE(central + 42) === 0 && bytes.subarray(central + CENTRAL_HEADER_BYTES, end).equals(name));
  const mode = attributes >>> 16;
  requireControl((attributes & 0xffdc) === 0
    && ((platform === 0 && mode === 0) || (platform === 3 && (mode & 0xf000) === 0x8000)));

  const data = LOCAL_HEADER_BYTES + name.length;
  const dataEnd = data + compressedSize;
  requireControl(dataEnd <= central && bytes.readUInt32LE(0) === 0x04034b50
    && bytes.readUInt16LE(4) === version && bytes.readUInt16LE(6) === flags
    && bytes.readUInt16LE(8) === method && bytes.readUInt32LE(10) === bytes.readUInt32LE(central + 12)
    && bytes.readUInt16LE(26) === name.length && bytes.readUInt16LE(28) === 0
    && bytes.subarray(LOCAL_HEADER_BYTES, data).equals(name));
  if (usesDescriptor) {
    requireControl(bytes.readUInt32LE(14) === 0 && bytes.readUInt32LE(18) === 0 && bytes.readUInt32LE(22) === 0);
    const width = central - dataEnd;
    requireControl(width === 12 || (width === 16 && bytes.readUInt32LE(dataEnd) === 0x08074b50));
    const descriptor = central - 12;
    requireControl(bytes.readUInt32LE(descriptor) === checksum
      && bytes.readUInt32LE(descriptor + 4) === compressedSize && bytes.readUInt32LE(descriptor + 8) === size);
  } else {
    requireControl(dataEnd === central && bytes.readUInt32LE(14) === checksum
      && bytes.readUInt32LE(18) === compressedSize && bytes.readUInt32LE(22) === size);
  }

  const compressed = bytes.subarray(data, dataEnd);
  const payload = method === STORED ? compressed : inflate(compressed, size);
  requireControl(payload.length === size && crc32(payload) === checksum);
  return payload;
}
