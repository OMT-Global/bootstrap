import { deflateRawSync, gzipSync } from "node:zlib";

type Options = {
  name: string;
  data: Buffer;
  method?: 0 | 8;
  descriptor?: false | "unsigned" | "signed";
  compressed?: Buffer;
  declaredSize?: number;
};

export function buildPublicArtifactZipFixture({
  name, data, method = 8, descriptor = "signed",
  compressed = method === 0 ? data : deflateRawSync(data),
  declaredSize = data.length
}: Options) {
  const filename = Buffer.from(name);
  const gzip = gzipSync(data, { level: 0 });
  const crc = gzip.readUInt32LE(gzip.length - 8);
  const local = Buffer.alloc(30);
  const central = Buffer.alloc(46);
  const end = Buffer.alloc(22);
  // The local and central records agree on method, version, flags, and DOS date.
  local.writeUInt32LE(0x04034b50, 0);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(0x032d, 4);
  const version = method === 0 && !descriptor ? 10 : 20;
  const flags = descriptor ? 0x0808 : 0x0800;
  local.writeUInt16LE(version, 4);
  central.writeUInt16LE(version, 6);
  local.writeUInt16LE(flags, 6);
  central.writeUInt16LE(flags, 8);
  local.writeUInt16LE(method, 8);
  central.writeUInt16LE(method, 10);
  local.writeUInt32LE(0x00210000, 10);
  central.writeUInt32LE(0x00210000, 12);
  central.writeUInt32LE(0x81a40020, 38);
  local.writeUInt16LE(filename.length, 26);
  central.writeUInt16LE(filename.length, 28);
  const checkedSizes = Buffer.alloc(12);
  checkedSizes.writeUInt32LE(crc, 0);
  checkedSizes.writeUInt32LE(compressed.length, 4);
  checkedSizes.writeUInt32LE(declaredSize, 8);
  checkedSizes.copy(central, 16);
  if (!descriptor) checkedSizes.copy(local, 14);
  const descriptorBytes = descriptor === "signed"
    ? Buffer.concat([Buffer.from("504b0708", "hex"), checkedSizes])
    : descriptor ? checkedSizes : Buffer.alloc(0);
  const content = local.length + filename.length;
  const descriptorOffset = content + compressed.length;
  const directory = descriptorOffset + descriptorBytes.length;
  const trailer = directory + central.length + filename.length;
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + filename.length, 12);
  end.writeUInt32LE(directory, 16);
  const archive = Buffer.concat([local, filename, compressed, descriptorBytes, central, filename, end]);
  return { archive, content, descriptorOffset, directory, trailer };
}

export function makePublicArtifactZip(path: string, contents: Buffer): Buffer {
  return buildPublicArtifactZipFixture({ name: path, data: contents }).archive;
}
