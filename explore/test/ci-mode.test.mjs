// Provenance controls for the exhibit build. Each test runs the build in a temporary repository whose git objects
// come from this repository (an alternates link, read-only) and whose working tree holds the cited research files
// exactly as they are AT THE PINNED RESEARCH COMMIT, read with git cat-file. Nothing here reads the current checkout's
// research files, so the controls mean the same before and after later research changes are merged.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, cpSync, readFileSync, writeFileSync, mkdirSync, rmSync, unlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const EX = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REAL = path.resolve(EX, '..');
const ENV = { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0' };
const gitReal = (...a) => execFileSync('git', ['-C', REAL, ...a], { env: ENV, maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'pipe'] });
const COMMIT = String(execFileSync(process.execPath, [path.join(EX, 'tools', 'build.mjs'), '--research-commit'])).trim();
const PINS = JSON.parse(readFileSync(path.join(EX, 'claims', 'pins.json'), 'utf8')).files;
const OBJECTS = String(gitReal('rev-parse', '--path-format=absolute', '--git-common-dir')).trim() + '/objects';
const sha512 = (s) => createHash('sha512').update(typeof s === 'string' ? Buffer.from(s, 'utf8') : s).digest('hex');
// Every pinned file's bytes at the pinned commit, read once with one git process.
const PINNED = (() => {
  const rels = Object.keys(PINS);
  const raw = execFileSync('git', ['-C', REAL, 'cat-file', '--batch'], { input: rels.map((r) => `${COMMIT}:${r}`).join('\n') + '\n', env: ENV, maxBuffer: 1 << 28 });
  const out = [];
  let at = 0;
  for (const rel of rels) {
    const nl = raw.indexOf(0x0a, at);
    const head = raw.subarray(at, nl).toString('utf8').split(' ');
    at = nl + 1;
    assert.equal(head[1], 'blob', `${rel} at ${COMMIT}`);
    const size = Number(head[2]);
    out.push([rel, raw.subarray(at, at + size)]);
    at += size + 1;
  }
  return out;
})();

test('precondition: the pinned research commit is in this repository (CI fetches it into a shallow checkout)', () => {
  assert.match(COMMIT, /^[0-9a-f]{40}$/);
  assert.doesNotThrow(() => gitReal('cat-file', '-e', `${COMMIT}^{commit}`), `git fetch --no-tags --depth=1 origin ${COMMIT}`);
});

function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), 'explore-pinned-'));
  execFileSync('git', ['init', '-q', root], { env: ENV });
  writeFileSync(path.join(root, '.git', 'objects', 'info', 'alternates'), OBJECTS + '\n');
  cpSync(EX, path.join(root, 'explore'), { recursive: true });
  for (const [rel, bytes] of PINNED) {
    const to = path.join(root, ...rel.split('/'));
    mkdirSync(path.dirname(to), { recursive: true });
    writeFileSync(to, bytes);
  }
  return root;
}
function run(root) {
  try { return { code: 0, out: execFileSync(process.execPath, [path.join(root, 'explore', 'tools', 'build.mjs'), '--check'], { encoding: 'utf8', stdio: 'pipe', env: ENV }) }; }
  catch (e) { return { code: e.status, out: String(e.stdout) + String(e.stderr) }; }
}
function withFixture(fn) {
  const root = fixture();
  try { fn(root); } finally { rmSync(root, { recursive: true, force: true }); }
}
const edit = (root, rel, f) => { const p = path.join(root, ...rel.split('/')); writeFileSync(p, f(readFileSync(p, 'utf8'))); };

test('unchanged research: every claim verified against the pinned commit, nothing reported as changed', () => withFixture((root) => {
  const r = run(root);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`^CHECK PASS: .*every claim verified against research commit ${COMMIT}`, 'm'));
  assert.doesNotMatch(r.out, /Research changed after/);
}));

test('legitimate research changes do not break the exhibit check, and are reported', () => withFixture((root) => {
  edit(root, 'docs/ROADMAP.md', (t) => t.replace('| R-31 |', '| R-31 (in progress) |') + '\n| R-32 | a later roadmap item | | |\n');
  edit(root, 'research/evm-mldsa-conformance-01-results.md', (t) => t + '\nA later addendum.\n');
  unlinkSync(path.join(root, 'docs', 'EVIDENCE.md'));
  writeFileSync(path.join(root, 'research', 'A-LATER-STUDY.md'), '# A later study\n');
  const r = run(root);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`^CHECK PASS: .*every claim verified against research commit ${COMMIT}`, 'm'));
  assert.match(r.out, /^Research changed after [0-9a-f]{40} in 3 cited file\(s\)/m);
  assert.match(r.out, /^  docs\/ROADMAP\.md$/m);
  assert.match(r.out, /^  docs\/EVIDENCE\.md \(not in the working tree\)$/m);
}));

test('any later state of every cited file still checks against the pinned commit', () => withFixture((root) => {
  for (const rel of Object.keys(PINS)) writeFileSync(path.join(root, ...rel.split('/')), 'replaced by later research\n');
  const r = run(root);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, new RegExp(`in ${Object.keys(PINS).length} cited file\\(s\\)`));
}));

// A tamper that keeps the committed outputs self-consistent: the bundle, the page that embeds it and shows the
// figure, the recorded digest, SHA512SUMS and the provenance matrix all agree with one another.
function tamperConsistently(root) {
  const dist = path.join(root, 'explore', 'dist');
  const jp = path.join(dist, 'exhibit-data.json');
  const hp = path.join(dist, 'quantum-lab-exhibit.html');
  const pp = path.join(root, 'explore', 'PROVENANCE.md');
  const oldData = readFileSync(jp, 'utf8');
  const data = oldData.replace('"display":"0.4607"', '"display":"0.4608"');
  assert.notEqual(data, oldData, 'the tamper changes the figure');
  let html = readFileSync(hp, 'utf8').split(oldData).join(data).split('>0.4607<').join('>0.4608<');
  html = html.split(sha512(oldData)).join(sha512(data));
  writeFileSync(jp, data);
  writeFileSync(hp, html);
  writeFileSync(path.join(dist, 'SHA512SUMS'), `${sha512(html)}  quantum-lab-exhibit.html\n${sha512(data)}  exhibit-data.json\n`);
  writeFileSync(pp, readFileSync(pp, 'utf8').split(sha512(oldData)).join(sha512(data)).split('| 0.4607 |').join('| 0.4608 |'));
  // positive control: the tampered outputs pass every self-consistency test a bundle-trusting check would apply
  const sums = readFileSync(path.join(dist, 'SHA512SUMS'), 'ascii');
  assert.ok(sums.includes(`${sha512(data)}  exhibit-data.json`) && sums.includes(`${sha512(html)}  quantum-lab-exhibit.html`));
  assert.ok(html.includes(`<script type="application/json" id="exhibit-data">${data}</script>`));
  assert.ok(html.includes(`id="l-built">${sha512(data)}<`));
}

test('a modified figure with regenerated checksums, page and matrix is rejected', () => withFixture((root) => {
  tamperConsistently(root);
  const r = run(root);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /CHECK FAILED: the committed files differ from what the research at [0-9a-f]{40} produces: .*explore\/dist\/exhibit-data\.json/);
}));

test('the same tamper is rejected while research has also moved on', () => withFixture((root) => {
  edit(root, 'docs/ROADMAP.md', (t) => t + '\n| R-32 | a later roadmap item | | |\n');
  tamperConsistently(root);
  const r = run(root);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /CHECK FAILED/);
}));

test('a figure changed in the registry itself is refused against the pinned source', () => withFixture((root) => {
  edit(root, 'explore/claims/registry.mjs', (t) => t.replace("noisy: '0.4607'", "noisy: '0.4608'"));
  const r = run(root);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /figure ql01-g4-noisy: fixed:4\(0\.460693359375\) = 0\.4607, page shows 0\.4608/);
}));

test('a pinned research commit that is not available is refused', () => withFixture((root) => {
  edit(root, 'explore/claims/registry.mjs', (t) => t.replace(COMMIT, 'f'.repeat(40)));
  const r = run(root);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /BUILD REFUSED: research commit f{40} is not in this repository's objects/);
}));

test('a cited file missing from the pinned commit is refused', () => withFixture((root) => {
  edit(root, 'explore/claims/registry.mjs', (t) => t.replace("{ id: 'ev-trusted', file: EV,", "{ id: 'ev-trusted', file: 'docs/NOT-AT-THIS-COMMIT.md',"));
  const r = run(root);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /BUILD REFUSED: the pinned commit lacks 1 cited file\(s\): docs\/NOT-AT-THIS-COMMIT\.md/);
}));

test('an incorrect pin is refused', () => withFixture((root) => {
  edit(root, 'explore/claims/pins.json', (t) => t.replace(PINS['docs/ROADMAP.md'], '0'.repeat(128)));
  const r = run(root);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /docs\/ROADMAP\.md: the bytes at [0-9a-f]{40} do not match their pin in pins\.json/);
}));

test('pins written for another research commit are refused', () => withFixture((root) => {
  edit(root, 'explore/claims/pins.json', (t) => t.replace(`"commit": "${COMMIT}"`, `"commit": "${'e'.repeat(40)}"`));
  const r = run(root);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /pins\.json was written for research commit e{40}/);
}));
