import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { buildPublicArtifactZipFixture } from "./helpers/public-provenance-artifact-zip.js";
import {
  MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES, readPublicProvenanceArtifactEntry
} from "../src/private-provenance-public-artifact-zip.js";

const entryPath = `provenance/runs/${"a".repeat(40)}/gh-100-2/public-envelope.json`;
const envelope = Buffer.from('{"fabricated":true}');
const denied = "Private provenance control unavailable or invalid.";

function singleEntryZip(options: Partial<Parameters<typeof buildPublicArtifactZipFixture>[0]> = {}) {
  return buildPublicArtifactZipFixture({ name: entryPath, data: envelope, ...options });
}

describe("ordinary PR public artifact ZIP", () => {
  it.each([
    { method: 0, descriptor: false }, { method: 0, descriptor: "signed" }, { method: 8, descriptor: false },
    { method: 8, descriptor: "signed" }, { method: 8, descriptor: "unsigned" }
  ] as const)("reads a single intact ZIP32 file ($method, $descriptor)", (options) => {
    const { archive } = singleEntryZip(options);
    const bytes = readPublicProvenanceArtifactEntry(archive, entryPath);
    expect(bytes).toEqual(envelope);
    bytes.fill(0);
    expect(readPublicProvenanceArtifactEntry(archive, entryPath)).toEqual(envelope);
  });

  it("reads an actual pinned upload-artifact archive from a dedicated staging directory", () => {
    // Generated offline by actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02,
    // using its file discovery, ZIP specification and default compression on the staging directory.
    const archive = Buffer.from(
      "UEsDBBQACAAIAAAAIVwAAAAAAAAAAAAAAABWAAAAcHJvdmVuYW5jZS9ydW5zL2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh" +
      "YWFhYWFhYWFhYWFhYWEvZ2gtMTAwLTIvcHVibGljLWVudmVsb3BlLmpzb26rVkpLTCrKTE4sSU1RsiopKk2tBQBQSwcIDC1G" +
      "XBUAAAATAAAAUEsBAi0DFAAIAAgAAAAhXAwtRlwVAAAAEwAAAFYAAAAAAAAAAAAgAKSBAAAAAHByb3ZlbmFuY2UvcnVucy9h" +
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhL2doLTEwMC0yL3B1YmxpYy1lbnZlbG9wZS5qc29uUEsF" +
      "BgAAAAABAAEAhAAAAJkAAAAAAA==", "base64");
    expect(createHash("sha256").update(archive).digest("hex")).toBe(
      "0cd14a90c8b607a2937b674d5baa70831f5778723c46d15e0f0b1a96a2cf3ab5");
    expect(readPublicProvenanceArtifactEntry(archive, entryPath)).toEqual(envelope);
  });

  it("reads an archive produced independently by Python zipfile", () => {
    // ZIP_DEFLATED with a Unix regular-file entry and the complete artifact path.
    const archive = Buffer.from(
      "UEsDBBQAAAAIAAAAIVwMLUZcFQAAABMAAABWAAAAcHJvdmVuYW5jZS9ydW5zL2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh" +
      "YWFhYWFhYWFhYWFhYWEvZ2gtMTAwLTIvcHVibGljLWVudmVsb3BlLmpzb26rVkpLTCrKTE4sSU1RsiopKk2tBQBQSwECFAMU" +
      "AAAACAAAACFcDC1GXBUAAAATAAAAVgAAAAAAAAAAAAAApIEAAAAAcHJvdmVuYW5jZS9ydW5zL2FhYWFhYWFhYWFhYWFhYWFh" +
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEvZ2gtMTAwLTIvcHVibGljLWVudmVsb3BlLmpzb25QSwUGAAAAAAEAAQCEAAAAiQAA" +
      "AAAA", "base64");
    expect(readPublicProvenanceArtifactEntry(archive, entryPath)).toEqual(envelope);
  });

  it("enforces the archive budget independently of the inflated envelope size", () => {
    // Empty DEFLATE stored blocks leave the output intact and add five bytes each.
    const encoded = deflateRawSync(envelope);
    const baseSize = singleEntryZip({ compressed: encoded }).archive.length;
    const emptyBlock = Buffer.from([0, 0, 0, 255, 255]);
    const blockCount = Math.floor((256 * 1024 - baseSize) / emptyBlock.length);
    const padding = Buffer.alloc(blockCount * emptyBlock.length, emptyBlock);
    const inside = singleEntryZip({ compressed: Buffer.concat([padding, encoded]) }).archive;
    const outside = singleEntryZip({ compressed: Buffer.concat([padding, emptyBlock, encoded]) }).archive;
    expect(MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES).toBe(256 * 1024);
    expect(inside.length).toBeLessThanOrEqual(MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES);
    expect(outside.length).toBeGreaterThan(MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES);
    expect(readPublicProvenanceArtifactEntry(inside, entryPath)).toEqual(envelope);
    expect(() => readPublicProvenanceArtifactEntry(outside, entryPath)).toThrow(denied);
  });

  it("accepts the maximum envelope size", () => {
    const data = Buffer.alloc(65_536, "a");
    expect(readPublicProvenanceArtifactEntry(singleEntryZip({ data }).archive, entryPath)).toEqual(data);
  });

  it.each([
    "public-envelope.json", `./${entryPath}`, `../${entryPath}`, `/${entryPath}`,
    `C:/${entryPath}`, entryPath.replaceAll("/", "\\"), `${entryPath}\0suffix`, `${entryPath}\n`,
    entryPath.replace("gh-100-2", "gh-0100-2"), entryPath.replace("gh-100-2", "gh-100-3")
  ])("rejects a filename other than the exact expected path", (name) => {
    expect(() => readPublicProvenanceArtifactEntry(singleEntryZip({ name }).archive, entryPath)).toThrow(denied);
  });

  it("rejects an invalid expected path even when both archive names match it", () => {
    const name = `../${entryPath}`;
    expect(() => readPublicProvenanceArtifactEntry(singleEntryZip({ name }).archive, name)).toThrow(denied);
  });

  it("rejects invalid outer length or any bytes before or after the records", () => {
    const { archive, trailer } = singleEntryZip();
    for (const altered of [
      archive.subarray(0, -1), Buffer.concat([archive, Buffer.from([0])]),
      Buffer.concat([Buffer.from([0]), archive]), Buffer.concat([archive, archive.subarray(trailer)]),
      Buffer.alloc(MAX_PUBLIC_ARTIFACT_ARCHIVE_BYTES + 1)
    ]) {
      expect(() => readPublicProvenanceArtifactEntry(altered, entryPath)).toThrow(denied);
    }
  });

  const corruptions: [string, (fixture: ReturnType<typeof singleEntryZip>) => void][] = [
    ["extra entries", ({ archive, trailer }) => { archive.writeUInt16LE(2, trailer + 8); archive.writeUInt16LE(2, trailer + 10); }],
    ["nonzero disk", ({ archive, trailer }) => archive.writeUInt16LE(1, trailer + 4)],
    ["comment", ({ archive, trailer }) => archive.writeUInt16LE(1, trailer + 20)],
    ["ZIP64 extraction version", ({ archive, directory }) => {
      archive.writeUInt16LE(45, directory + 6); archive.writeUInt16LE(45, 4);
    }],
    ["ZIP64 size sentinel", ({ archive, directory }) => archive.writeUInt32LE(0xffffffff, directory + 20)],
    ["central extra field", ({ archive, directory }) => archive.writeUInt16LE(1, directory + 30)],
    ["local extra field", ({ archive }) => archive.writeUInt16LE(1, 28)],
    ["nonzero local offset", ({ archive, directory }) => archive.writeUInt32LE(1, directory + 42)],
    ["local name mismatch", ({ archive }) => archive.writeUInt8(0, 30)],
    ["local timestamp mismatch", ({ archive }) => archive.writeUInt16LE(1, 10)],
    ["local flags mismatch", ({ archive }) => archive.writeUInt16LE(0, 6)],
    ["descriptor/local size ambiguity", ({ archive }) => archive.writeUInt32LE(envelope.length, 22)],
    ["bad descriptor signature", ({ archive, descriptorOffset }) => archive.writeUInt32LE(0, descriptorOffset)],
    ["wrong descriptor checksum", ({ archive, descriptorOffset }) => archive.writeUInt32LE(0, descriptorOffset + 4)],
    ["symbolic link", ({ archive, directory }) => archive.writeUInt32LE(0xa1ff0020, directory + 38)],
    ["directory DOS attribute", ({ archive, directory }) => archive.writeUInt32LE(0x81a40010, directory + 38)],
    ["encrypted", ({ archive, directory }) => { archive.writeUInt16LE(0x0809, 6); archive.writeUInt16LE(0x0809, directory + 8); }],
    ["unsupported method", ({ archive, directory }) => { archive.writeUInt16LE(14, 8); archive.writeUInt16LE(14, directory + 10); }]
  ];

  it.each(corruptions)("rejects %s", (_name, corrupt) => {
    const fixture = singleEntryZip();
    corrupt(fixture);
    expect(() => readPublicProvenanceArtifactEntry(fixture.archive, entryPath)).toThrow(denied);
  });

  it("rejects an unaccounted gap before the central directory", () => {
    const { archive, directory, trailer } = singleEntryZip();
    const altered = Buffer.concat([archive.subarray(0, directory), Buffer.from([0]), archive.subarray(directory)]);
    altered.writeUInt32LE(directory + 1, trailer + 1 + 16);
    expect(() => readPublicProvenanceArtifactEntry(altered, entryPath)).toThrow(denied);
  });

  it("rejects a stored file with bad CRC even when both records agree", () => {
    const { archive, content } = singleEntryZip({ method: 0, descriptor: false });
    archive.writeUInt8(0, content);
    expect(() => readPublicProvenanceArtifactEntry(archive, entryPath)).toThrow(denied);
  });

  it.each([
    deflateRawSync(envelope).subarray(0, -1),
    Buffer.concat([deflateRawSync(envelope), Buffer.from([0])]),
    Buffer.concat([deflateRawSync(envelope), deflateRawSync(Buffer.from("hidden"))])
  ])("rejects a truncated or padded deflate stream", (compressed) => {
    const { archive } = singleEntryZip({ compressed });
    expect(() => readPublicProvenanceArtifactEntry(archive, entryPath)).toThrow(denied);
  });

  it.each([65_536, 65_537, 5])("rejects expansion above the declared or maximum byte count (%d)", (declaredSize) => {
    const { archive } = singleEntryZip({ data: Buffer.alloc(65_537, "a"), declaredSize });
    expect(() => readPublicProvenanceArtifactEntry(archive, entryPath)).toThrow(denied);
  });
});
