// The bench's arithmetic against the lab's sealed QL-01 artifact (evidence/ql-foundation-01).
// The artifact file is first checked against the package's own SHA512SUMS line, so these tests
// compare with the sealed bytes, not with a copy.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const require = createRequire(import.meta.url);
const QSim = require('../src/qsim.js');
const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const pkg = path.join(repo, 'evidence', 'ql-foundation-01');
const rel = 'ql01/ql01-entanglement-grover.json';

function sealed() {
  const bytes = readFileSync(path.join(pkg, rel));
  const sums = readFileSync(path.join(pkg, 'SHA512SUMS'), 'ascii').split('\n');
  const line = sums.find((l) => l.endsWith('  ' + rel));
  assert.ok(line, 'SHA512SUMS lists the QL-01 artifact');
  assert.equal(createHash('sha512').update(bytes).digest('hex'), line.slice(0, 128));
  return JSON.parse(bytes.toString('utf8'));
}

const art = sealed();

test('Grover: k iterations reproduce the sealed exact and theoretical success', () => {
  for (const g of art.results.grover) {
    const n = Number(g.qubits);
    const N = Number(g.searchSpace);
    const k = Number(g.iterations);
    assert.equal(QSim.grover.optimal(N), k, 'k = floor(pi/4 sqrt N)');
    let s = QSim.grover.start(n, parseInt(g.marked, 2));
    for (let i = 0; i < k; i++) s = QSim.grover.step(s);
    const p = QSim.grover.success(s);
    assert.ok(Math.abs(p - Number(g.exactStatevectorSuccess)) < 1e-12, `n=${n}: ${p}`);
    assert.ok(Math.abs(p - Number(g.theoreticalSuccess)) < 1e-12, `n=${n} theory`);
    assert.ok(Math.abs(QSim.grover.theory(N, k) - p) < 1e-12);
    assert.equal(QSim.grover.classical(N, k), Number(g.classicalRandomQueriesSuccess));
  }
});

test('Grover: amplitudes stay normalised and over-rotation lowers success', () => {
  let s = QSim.grover.start(4, 6);
  const seen = [];
  for (let i = 0; i < 6; i++) {
    s = QSim.grover.step(s);
    const norm = s.a.reduce((t, v) => t + v * v, 0);
    assert.ok(Math.abs(norm - 1) < 1e-12);
    seen.push(QSim.grover.success(s));
  }
  assert.ok(seen[2] > seen[3] && seen[3] > seen[4], 'past k = 3 the marked item fades');
  const o = QSim.grover.oracle(QSim.grover.start(2, 3));
  assert.ok(o.a[3] < 0 && o.k === 0, 'the oracle only flips a sign');
});

test('CHSH: QL-01 settings reproduce the sealed exact correlators and S', () => {
  const [a0, a1, b0, b1] = [0, Math.PI / 2, Math.PI / 4, -Math.PI / 4];
  const e = [QSim.chsh.corr(a0, b0), QSim.chsh.corr(a0, b1), QSim.chsh.corr(a1, b0), QSim.chsh.corr(a1, b1)];
  art.results.chsh.exactCorrelators.forEach((v, i) => assert.ok(Math.abs(e[i] - Number(v)) < 1e-12));
  const S = QSim.chsh.S(a0, a1, b0, b1);
  assert.ok(Math.abs(S - Number(art.results.chsh.exactS)) < 1e-12);
  assert.ok(Math.abs(S - Number(art.results.chsh.tsirelsonBound)) < 1e-12);
  assert.ok(Math.abs(QSim.chsh.S(0, Math.PI / 2, 0, 0) - 2) < 1e-12, 'aligned settings sit on the classical bound');
});
