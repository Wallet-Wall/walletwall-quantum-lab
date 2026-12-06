// Download official solc builds for linux-amd64 and accept each only if BOTH digests the official release list
// records (sha256 and keccak256) match the downloaded bytes. Keeps verified binaries; records their provenance.
//
// Usage: node fetch_solc.mjs OUT_DIR VERSION... ("latest" = the list's latestRelease)
// Writes OUT_DIR/list.json (as fetched), OUT_DIR/<build path> (mode 0555) and OUT_DIR/solc-record.json.
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { keccak_256 } from '@noble/hashes/sha3.js';

const BASE = 'https://binaries.soliditylang.org/linux-amd64/';
const hex = (u8) => Buffer.from(u8).toString('hex');
const sha = (alg, b) => createHash(alg).update(b).digest('hex');

// positive control of the keccak path: Keccak-256 of the empty string (not SHA3-256)
if (hex(keccak_256(new Uint8Array(0))) !== 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470') {
  throw new Error('keccak_256 self-test failed');
}

const [outDir, ...versions] = process.argv.slice(2);
if (!outDir || versions.length === 0) {
  console.error('usage: fetch_solc.mjs OUT_DIR VERSION...');
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
const fetchedAt = new Date().toISOString();
const listBytes = Buffer.from(await (await fetch(BASE + 'list.json')).arrayBuffer());
writeFileSync(join(outDir, 'list.json'), listBytes);
const list = JSON.parse(listBytes.toString('utf8'));
const builds = [];
for (const requested of versions) {
  const v = requested === 'latest' ? list.latestRelease : requested;
  const hits = list.builds.filter((b) => b.version === v && !b.prerelease);
  if (hits.length !== 1) throw new Error(`expected one release build of ${v}, found ${hits.length}`);
  const b = hits[0];
  const file = join(outDir, b.path);
  const bytes = existsSync(file) ? readFileSync(file) : Buffer.from(await (await fetch(BASE + b.path)).arrayBuffer());
  // digests are recorded as plain lowercase hex, like every other digest in the lab; the list writes them 0x-prefixed
  const got = { sha256: sha('sha256', bytes), keccak256: hex(keccak_256(bytes)) };
  if ('0x' + got.sha256 !== b.sha256) throw new Error(`${b.path}: sha256 ${got.sha256} != list ${b.sha256}`);
  if ('0x' + got.keccak256 !== b.keccak256) throw new Error(`${b.path}: keccak256 ${got.keccak256} != list ${b.keccak256}`);
  if (!existsSync(file)) writeFileSync(file, bytes);
  chmodSync(file, 0o555);
  const versionLine = execFileSync(file, ['--version']).toString().trim().split('\n').pop();
  builds.push({
    requested,
    version: v,
    longVersion: b.longVersion,
    path: b.path,
    url: BASE + b.path,
    bytes: String(bytes.length),
    sha256: got.sha256,
    keccak256: got.keccak256,
    sha512: sha('sha512', bytes),
    versionLine,
  });
  console.log(`${b.path}: sha256 and keccak256 match the release list; ${versionLine}`);
}
const record = {
  list: { url: BASE + 'list.json', fetchedAt, sha512: sha('sha512', listBytes), latestRelease: list.latestRelease },
  builds,
};
writeFileSync(join(outDir, 'solc-record.json'), JSON.stringify(record, null, 1) + '\n');
