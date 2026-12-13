// Offline tests of the pin list of EVM ML-DSA conformance 01 (src/emc_upstream.mjs against emc-upstream.lock.json). No
// simulated EVM, no network, no compiler and no installed package: the module under test is free of imports.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { A_PARTS, EMC_REMAPPINGS, EMC_UPSTREAM, EMC_VENDOR_COMPILER, EMC_VENDOR_SETTINGS, ENTRIES, PARAM_SET } from '../src/emc_upstream.mjs';

const lock = JSON.parse(readFileSync(new URL('../emc-upstream.lock.json', import.meta.url), 'utf8'));

test('the pin lock was written from these pins, and every pinned file belongs to one of their commits', () => {
  assert.deepEqual(lock.upstream, EMC_UPSTREAM);
  const commits = new Set(Object.values(EMC_UPSTREAM).map((u) => u.commit));
  for (const c of commits) assert.match(c, /^[0-9a-f]{40}$/);
  for (const [path, digest] of Object.entries(lock.files)) {
    assert.ok(commits.has(path.split('/')[0]), path);
    assert.match(digest, /^[0-9a-f]{128}$/, path);
  }
  for (const u of Object.values(EMC_UPSTREAM)) {
    assert.equal(u.license, 'MIT');
    for (const r of u.records) assert.ok(`${u.commit}/${r}` in lock.files, `${u.commit}/${r}`);
  }
  for (const unit of ['src/MLDSA.sol', 'src/MLDSAVerifier.sol', 'src/MLDSAKeyFactory.sol', 'src/IMLDSAVerifier.sol']) {
    assert.ok(`${EMC_UPSTREAM.verifier.commit}/${unit}` in lock.files, unit);
  }
});

test('the vendor profile and the remappings are the published ones', () => {
  assert.equal(EMC_VENDOR_COMPILER, '0.8.37');
  assert.deepEqual(EMC_VENDOR_SETTINGS, { evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 200 } });
  assert.deepEqual(EMC_REMAPPINGS.map((r) => r.split('=')[0]), ['@openzeppelin/contracts/', 'pq-verifier-interface/']);
});

test('the entries are distinct, and the parameter-set ids are the interface\'s', () => {
  assert.equal(new Set(ENTRIES.map((e) => e.id)).size, ENTRIES.length);
  assert.deepEqual(PARAM_SET, { 'ML-DSA-65': 1, 'ML-DSA-87': 2 });
  assert.deepEqual(A_PARTS, { 'ML-DSA-65': 1, 'ML-DSA-87': 2 });
  // only the harness entry is not a vendor contract; the empty-context entries say so
  assert.deepEqual(ENTRIES.filter((e) => e.build === 'harness').map((e) => e.id), ['skale-library-full']);
  assert.deepEqual(ENTRIES.filter((e) => !e.ctx).map((e) => e.id), ['skale-verifier-full', 'skale-verifier-registered']);
});
