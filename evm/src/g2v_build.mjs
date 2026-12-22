// Gen-2 verifier conformance: what the runners share. Which verifier build this is (the Vault's vendored sources
// against its build record and against the upstream build), the verified compilers, and small encoders. Moved out of
// g2v.mjs unchanged so that a second runner can use the same code; g2v.mjs imports it.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from 'ethers';
import { UPSTREAM, VENDOR_SETTINGS } from './impls.mjs';
import { splitCbor } from './compile.mjs';
import { keccakHex, sha256Hex, unhex } from './lib.mjs';
import { SPIKE_BUILD_RECORD, SPIKE_SOURCE_PINS, VENDORED_HELPER, VENDORED_JS, VENDORED_UNITS } from './g2v_rules.mjs';

export const plain = (h) => String(h).replace(/^0x/, '');
export const keccakPlain = (u8) => plain(keccakHex(u8));

export function solcPathIn(dir, version) {
  const rec = JSON.parse(readFileSync(join(dir, 'solc-record.json'), 'utf8'));
  const b = rec.builds.find((x) => x.version === version);
  if (!b) throw new Error(`no verified solc ${version} in ${dir}`);
  return { path: join(dir, b.path), record: b };
}

/** A plan's settings (decimal and boolean strings) as solc settings. */
export function settingsOf(s) {
  return { evmVersion: s.evmVersion, optimizer: { enabled: s.optimizer.enabled === 'true', runs: Number(s.optimizer.runs) } };
}

export const word = (v) => ethers.zeroPadValue(ethers.toBeHex(BigInt(v)), 32).slice(2);
export const u64 = (v) => ethers.zeroPadValue(ethers.toBeHex(BigInt(v)), 8).slice(2);
export const addr = (a) => plain(a).toLowerCase();

const lf = (text) => text.replace(/\r\n/g, '\n');
const crLines = (text) => (text.match(/\r\n/g) ?? []).length;

/** The verifier's sources as the Vault vendors them, under the vendor's source-unit names. */
export function vaultSources(vaultRoot) {
  return Object.fromEntries(Object.entries(VENDORED_UNITS).map(([unit, rel]) => [unit, readFileSync(join(vaultRoot, rel), 'utf8')]));
}

/**
 * Which verifier this is. Two builds by the same compiler and settings: one from the sources the Vault vendors (the
 * build under test: it must reproduce the build the Vault records, digest for digest) and one from the lab's pinned
 * upstream checkout (the build EVM ML-DSA conformance 01 ran). What relates them is measured, not assumed: whether
 * the sources are the same bytes, whether they are the same text once line endings are set aside, and whether the
 * two builds are the same code once the compiler's metadata tail is set aside.
 */
export function buildIdentity({ zknoxRoot, vaultRoot, upstreamSources, vaultSrc, upstreamBuild, vaultBuild, helperHex }) {
  const record = JSON.parse(readFileSync(join(vaultRoot, SPIKE_BUILD_RECORD), 'utf8')).comparable;
  const pins = JSON.parse(readFileSync(join(vaultRoot, SPIKE_SOURCE_PINS), 'utf8'));
  const pinned = new Set();
  for (const up of Object.values(pins.upstreams)) for (const f of Object.values(up.files)) pinned.add(f.sha256);
  const units = Object.keys(vaultSrc).sort();
  const perUnit = units.map((unit) => {
    const up = upstreamSources[unit] ?? '';
    const v = vaultSrc[unit];
    return {
      unit,
      upstreamSha256: sha256Hex(up),
      vaultVendoredSha256: sha256Hex(v),
      vaultBuildRecordSha256: record.sourceUnits[unit] ?? '',
      vaultSourcePinListed: pinned.has(sha256Hex(v)),
      vaultCrLfLines: crLines(v),
      upstreamCrLfLines: crLines(up),
      byteEqual: up === v,
      equalOnceLineEndingsAreSetAside: lf(up) === lf(v),
    };
  });
  const js = Object.entries(VENDORED_JS).map(([rel, vendored]) => {
    const up = readFileSync(join(zknoxRoot, rel), 'utf8');
    const v = readFileSync(join(vaultRoot, vendored), 'utf8');
    return { file: rel, upstreamSha256: sha256Hex(up), vaultVendoredSha256: sha256Hex(v), vaultCrLfLines: crLines(v), byteEqual: up === v, equalOnceLineEndingsAreSetAside: lf(up) === lf(v) };
  });
  const vaultHelper = readFileSync(join(vaultRoot, VENDORED_HELPER), 'utf8').trim();
  const digests = (c) => {
    const creation = unhex(c.bytecode);
    const runtime = unhex(c.deployedBytecode);
    const split = splitCbor(c.deployedBytecode);
    return { creationBytecodeBytes: creation.length, creationBytecodeSha256: sha256Hex(creation), runtimeBytes: runtime.length, runtimeSha256: sha256Hex(runtime), runtimeSansCborSha256: sha256Hex(unhex(split.code)), cborTailBytes: split.cborBytes };
  };
  const dv = digests(vaultBuild);
  const du = digests(upstreamBuild);
  const labSettings = { ...VENDOR_SETTINGS, remappings: UPSTREAM.remappings };
  const checks = {
    sourceUnitsSameSet: JSON.stringify(units) === JSON.stringify(Object.keys(record.sourceUnits).sort()) && JSON.stringify(units) === JSON.stringify(Object.keys(upstreamSources).sort()),
    vaultSourcesAreWhatItsRecordsName: perUnit.every((u) => u.vaultVendoredSha256 === u.vaultBuildRecordSha256 && u.vaultSourcePinListed),
    vaultBuildRecordDetailsEqual: record.cborTailBytes + 2 === dv.cborTailBytes && JSON.stringify(record.immutableReferences) === JSON.stringify(vaultBuild.immutableReferences),
    sourcesEqualOnceLineEndingsAreSetAside: perUnit.every((u) => u.equalOnceLineEndingsAreSetAside),
    expansionModulesEqualOnceLineEndingsAreSetAside: js.every((f) => f.equalOnceLineEndingsAreSetAside),
    helperEqual: vaultHelper === helperHex,
    compilerEqual: vaultBuild.compilerVersion.startsWith(`${record.solc}+commit.${record.solcCommit}`) && vaultBuild.compilerVersion === upstreamBuild.compilerVersion,
    settingsEqual: JSON.stringify(labSettings) === JSON.stringify({ evmVersion: record.settings.evmVersion, viaIR: record.settings.viaIR, optimizer: record.settings.optimizer, remappings: record.settings.remappings }),
    vaultBuildReproduced: dv.creationBytecodeSha256 === record.creationBytecodeSha256 && dv.creationBytecodeBytes === record.creationBytecodeBytes && dv.runtimeSha256 === record.runtimeSha256 && dv.runtimeBytes === record.runtimeBytes && dv.runtimeSansCborSha256 === record.runtimeSansCborSha256,
    sameRuntimeCodeAsUpstreamBuildOnceMetadataIsSetAside: dv.runtimeSansCborSha256 === du.runtimeSansCborSha256 && dv.runtimeBytes === du.runtimeBytes && dv.cborTailBytes === du.cborTailBytes,
  };
  return {
    checks,
    allHold: Object.values(checks).every(Boolean),
    observations: {
      sourcesByteEqualToUpstream: perUnit.every((u) => u.byteEqual),
      expansionModulesByteEqualToUpstream: js.every((f) => f.byteEqual),
      runtimeByteEqualToUpstreamBuild: dv.runtimeSha256 === du.runtimeSha256,
      creationByteEqualToUpstreamBuild: dv.creationBytecodeSha256 === du.creationBytecodeSha256,
    },
    compiler: vaultBuild.compilerVersion,
    vaultRecord: { solc: record.solc, solcCommit: record.solcCommit, creationBytecodeBytes: record.creationBytecodeBytes, creationBytecodeSha256: record.creationBytecodeSha256, runtimeBytes: record.runtimeBytes, runtimeSha256: record.runtimeSha256, runtimeSansCborSha256: record.runtimeSansCborSha256 },
    vaultBuild: dv,
    upstreamBuild: du,
    helper: { sha256: sha256Hex(helperHex), bytes: helperHex.length / 2 },
    sourceUnits: perUnit,
    expansionModules: js,
  };
}
