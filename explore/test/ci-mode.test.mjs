// The CI mode keeps research lanes unblocked: when a cited research file changes after the pinned research
// commit, --ci reports it and checks the committed page against the committed bundle instead of failing; a
// tampered bundle still fails. Runs the build in a temporary copy of the repository layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, cpSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const EX = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO = path.resolve(EX, '..');
const pins = JSON.parse(readFileSync(path.join(EX, 'claims', 'pins.json'), 'utf8')).files;

function copy() {
  const root = mkdtempSync(path.join(tmpdir(), 'explore-ci-'));
  cpSync(EX, path.join(root, 'explore'), { recursive: true, filter: (p) => !p.includes(`${path.sep}node_modules`) });
  for (const rel of Object.keys(pins)) {
    const to = path.join(root, ...rel.split('/'));
    mkdirSync(path.dirname(to), { recursive: true });
    cpSync(path.join(REPO, ...rel.split('/')), to);
  }
  return root;
}
const run = (root) => {
  try { return { code: 0, out: execFileSync(process.execPath, [path.join(root, 'explore', 'tools', 'build.mjs'), '--ci'], { encoding: 'utf8', stdio: 'pipe' }) }; }
  catch (e) { return { code: e.status, out: String(e.stdout) + String(e.stderr) }; }
};

test('unchanged research: --ci verifies every claim', () => {
  const root = copy();
  try {
    const r = run(root);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /^CHECK PASS: .*every claim verified/m);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('research changed after the pinned commit: --ci reports it and still passes on the committed bundle', () => {
  const root = copy();
  try {
    const rel = 'docs/ROADMAP.md';
    const f = path.join(root, ...rel.split('/'));
    writeFileSync(f, readFileSync(f, 'utf8') + '\n| R-99 | a later roadmap item | | |\n');
    const r = run(root);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /^CHECK PASS \(pinned research\)/m);
    assert.match(r.out, new RegExp(`^  ${rel}$`, 'm'));
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('a tampered bundle fails even when research has moved on', () => {
  const root = copy();
  try {
    const f = path.join(root, 'docs', 'ROADMAP.md');
    writeFileSync(f, readFileSync(f, 'utf8') + '\nchanged\n');
    const b = path.join(root, 'explore', 'dist', 'exhibit-data.json');
    writeFileSync(b, readFileSync(b, 'utf8').replace('"display":"0.4607"', '"display":"0.4608"'));
    const r = run(root);
    assert.notEqual(r.code, 0, 'must fail');
    assert.match(r.out, /differs from dist\/SHA512SUMS/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
