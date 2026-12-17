// Derive the sealed subset, then pin the harness's semver security update offline.
// npm ci verifies each tarball against its recorded SHA-512.
// Resolve by walking up node_modules from the dependent. The subset's root declares every root as a regular dependency,
// so the source project's dev/devOptional flags are dropped (a devOptional entry becomes optional: it may still
// be skipped on a platform it does not support). Nothing is resolved from the network.
//
// Usage:
//   node lock_subset.mjs --lock SRC_LOCK --pkg SRC_PACKAGE_JSON --out DIR --name NAME root1 root2 ...
//   node lock_subset.mjs ... --check     # exit 1 unless DIR/package.json and DIR/package-lock.json equal a fresh derivation
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

// GHSA-rfgr-cjwv-66j6. Refuse to carry this change over to a different source graph.
export function patchSemver(lock) {
  const digest = createHash('sha512').update(JSON.stringify(lock, null, 2) + '\n').digest('hex');
  if (digest !== '50d8348d641f8a23e76dc088408b0df130f27eed8b0a57460678ade6ce8b21112ac43bf0e95c24ff653eebff3997edf88e22d9a4876092bbdf79b3c98f0a7984') {
    throw new Error('unexpected pre-patch harness lockfile');
  }
  Object.assign(lock.packages['node_modules/semver'], {
    version: '7.8.6',
    resolved: 'https://registry.npmjs.org/semver/-/semver-7.8.6.tgz',
    integrity: 'sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==',
  });
}

function parseArgs(argv) {
  const o = { roots: [], check: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--lock') o.lock = argv[++i];
    else if (a === '--pkg') o.pkg = argv[++i];
    else if (a === '--out') o.out = argv[++i];
    else if (a === '--name') o.name = argv[++i];
    else if (a === '--check') o.check = true;
    else o.roots.push(a);
  }
  if (!o.lock || !o.pkg || !o.out || !o.name || o.roots.length === 0) {
    console.error('usage: lock_subset.mjs --lock L --pkg P --out DIR --name NAME [--check] root...');
    process.exit(2);
  }
  return o;
}

/** Node resolution: from the directory of `from` (a lock key or ''), walk up looking for node_modules/<name>. */
function resolve(packages, from, name) {
  let base = from;
  for (;;) {
    const key = (base ? base + '/' : '') + 'node_modules/' + name;
    if (packages[key]) return key;
    if (!base) return null;
    const i = base.lastIndexOf('/node_modules/');
    base = i < 0 ? '' : base.slice(0, i);
  }
}

export function derive(lock, srcPkg, name, roots) {
  if (lock.lockfileVersion !== 3) throw new Error(`lockfile v3 expected, got ${lock.lockfileVersion}`);
  const packages = lock.packages;
  const keep = new Set();
  const missing = [];
  const queue = [];
  const rootDeps = {};
  for (const r of roots) {
    const key = 'node_modules/' + r;
    const e = packages[key];
    if (!e) throw new Error(`root ${r} is not installed at the top level of the source lock`);
    rootDeps[r] = e.version;
    queue.push(key);
  }
  while (queue.length) {
    const key = queue.shift();
    if (keep.has(key)) continue;
    keep.add(key);
    const e = packages[key];
    const peerMeta = e.peerDependenciesMeta ?? {};
    const edges = [
      ...Object.keys(e.dependencies ?? {}).map((d) => [d, false]),
      ...Object.keys(e.optionalDependencies ?? {}).map((d) => [d, true]),
      ...Object.keys(e.peerDependencies ?? {}).map((d) => [d, Boolean(peerMeta[d]?.optional)]),
    ];
    for (const [d, optional] of edges) {
      const hit = resolve(packages, key, d);
      if (hit) queue.push(hit);
      else if (!optional) missing.push(`${key} -> ${d}`);
    }
  }
  if (missing.length) throw new Error('unresolvable required dependencies:\n' + missing.join('\n'));
  const outPackages = {
    '': { name, license: 'MIT', dependencies: Object.fromEntries(Object.entries(rootDeps).sort()), engines: srcPkg.engines },
  };
  for (const key of Object.keys(packages)) {
    if (!key || !keep.has(key)) continue;
    const e = { ...packages[key] };
    delete e.dev;
    if (e.devOptional) {
      delete e.devOptional;
      e.optional = true;
    }
    outPackages[key] = e;
  }
  const pkgJson = {
    name,
    version: '0.0.0',
    private: true,
    type: 'module',
    license: 'MIT',
    description:
      'Research-only EVM measurement harness of the WalletWall Quantum Lab. Its lockfile is derived from a pinned public lockfile (see README.md).',
    engines: srcPkg.engines,
    dependencies: Object.fromEntries(Object.entries(rootDeps).sort()),
  };
  // keep the source project's overrides that target a kept package, verbatim (they explain pinned nested versions)
  const overrides = {};
  for (const [k, v] of Object.entries(srcPkg.overrides ?? {})) {
    const target = k.replace(/@[^@/]+$/, '');
    if (keep.has('node_modules/' + target)) overrides[k] = v;
  }
  if (Object.keys(overrides).length) pkgJson.overrides = overrides;
  const lockOut = { name, version: '0.0.0', lockfileVersion: 3, requires: true, packages: outPackages };
  outPackages[''].version = '0.0.0';
  if (name === 'walletwall-quantum-lab-evm') patchSemver(lockOut);
  return { pkgJson, lockOut, kept: keep.size };
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const o = parseArgs(process.argv.slice(2));
  const lock = JSON.parse(readFileSync(o.lock, 'utf8'));
  const srcPkg = JSON.parse(readFileSync(o.pkg, 'utf8'));
  const { pkgJson, lockOut, kept } = derive(lock, srcPkg, o.name, o.roots);
  const pkgText = JSON.stringify(pkgJson, null, 2) + '\n';
  const lockText = JSON.stringify(lockOut, null, 2) + '\n';
  const pPath = join(o.out, 'package.json');
  const lPath = join(o.out, 'package-lock.json');
  if (o.check) {
    const same = existsSync(pPath) && existsSync(lPath) && readFileSync(pPath, 'utf8') === pkgText && readFileSync(lPath, 'utf8') === lockText;
    console.log(same ? `CHECK OK: ${kept} packages` : 'CHECK FAILED: committed files differ from a fresh derivation');
    process.exit(same ? 0 : 1);
  }
  writeFileSync(pPath, pkgText);
  writeFileSync(lPath, lockText);
  console.log(`wrote ${pPath} and ${lPath}: ${kept} packages`);
}
