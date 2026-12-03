import { deflateRawSync, crc32 } from 'node:zlib';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const srcDir = join(root, 'src');
const distDir = join(root, 'dist');
const zipName = 'vaultwarden-for-tarn.zip';
const DOS_TIME = 0;
const DOS_DATE = (0 << 9) | (1 << 5) | 1;
const FILE_MODE = 0o100644;

async function listFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFiles(full)));
    } else if (entry.isFile() && entry.name !== '.DS_Store') {
      files.push(full);
    }
  }
  return files;
}

function compareBytes(a, b) {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

export function buildZip(entries) {
  const sorted = [...entries].sort((a, b) => compareBytes(a.name, b.name));
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of sorted) {
    const nameBytes = Buffer.from(name, 'utf8');
    const body = deflateRawSync(data, { level: 9 });
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBytes, body);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE((FILE_MODE << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBytes);

    offset += local.length + nameBytes.length + body.length;
  }
  const centralSize = centrals.reduce((sum, part) => sum + part.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(sorted.length, 8);
  end.writeUInt16LE(sorted.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, ...centrals, end]);
}

async function runChecks(entries) {
  const path = join(root, 'scripts', 'check-manifest.mjs');
  if (!existsSync(path)) {
    console.warn('warning: scripts/check-manifest.mjs not found, skipping manifest and package checks');
    return;
  }
  const { checkManifest, checkPackage } = await import(pathToFileURL(path).href);
  const files = new Map(entries.map(({ name, data }) => [name, data]));
  const errors = [...checkPackage(files)];
  const manifest = files.get('manifest.json');
  if (manifest) {
    errors.push(...checkManifest(JSON.parse(manifest.toString('utf8')), { files }));
  }
  if (errors.length > 0) {
    for (const error of errors) {
      console.error(`error: ${error}`);
    }
    process.exit(1);
  }
}

async function main() {
  const files = await listFiles(srcDir);
  const entries = [];
  for (const file of files) {
    entries.push({ name: relative(srcDir, file).split(sep).join('/'), data: await readFile(file) });
  }
  await runChecks(entries);
  const zip = buildZip(entries);
  const sha256 = createHash('sha256').update(zip).digest('hex');
  await mkdir(distDir, { recursive: true });
  await writeFile(join(distDir, zipName), zip);
  await writeFile(join(distDir, 'SHA256SUMS'), `${sha256}  ${zipName}\n`);
  console.log(`${join('dist', zipName)}  ${zip.length} bytes  ${entries.length} files`);
  console.log(`sha256  ${sha256}`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
