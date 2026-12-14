// Invariants of the built page and its data bundle. Run after `node explore/tools/build.mjs`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const EX = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(path.join(EX, 'dist', 'quantum-lab-exhibit.html'), 'utf8');
const dataText = readFileSync(path.join(EX, 'dist', 'exhibit-data.json'), 'utf8');
const sums = readFileSync(path.join(EX, 'dist', 'SHA512SUMS'), 'ascii');
const sha512 = (s) => createHash('sha512').update(Buffer.from(s, 'utf8')).digest('hex');
const markup = html.replace(/<script\b[\s\S]*?<\/script>/g, '').replace(/<style\b[\s\S]*?<\/style>/g, '');

function jcs(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') throw new Error('number');
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
}

test('the committed dist/ is exactly what the build produces, and every claim verifies', () => {
  const out = execFileSync(process.execPath, [path.join(EX, 'tools', 'build.mjs'), '--ci'], { encoding: 'utf8' });
  assert.match(out, /^CHECK PASS/m);
});

test('the data bundle is canonical JCS-WW text with no JSON numbers, fingerprinted in SHA512SUMS', () => {
  const data = JSON.parse(dataText);
  assert.equal(jcs(data), dataText, 'canonical form, no final LF');
  assert.ok(sums.includes(`${sha512(dataText)}  exhibit-data.json`));
  assert.ok(sums.includes(`${sha512(html)}  quantum-lab-exhibit.html`));
  const embedded = /<script type="application\/json" id="exhibit-data">([^<]*)<\/script>/.exec(html);
  assert.ok(embedded, 'the page embeds the bundle');
  assert.equal(embedded[1], dataText, 'the embedded text is the bundle, byte for byte');
  assert.ok(html.includes(`id="l-built">${sha512(dataText)}<`), 'the page records the bundle digest');
});

test('the page is one self-contained ASCII document that loads nothing', () => {
  assert.ok(html.startsWith('<!DOCTYPE html>'));
  assert.doesNotMatch(html, /[^\x09\x0a\x20-\x7e]/, 'ASCII only');
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
  assert.match(html, /<title>Quantum Lab exhibit<\/title>\s*<meta name="claude:search" content="[^"]{80,599}">/);
  for (const m of html.matchAll(/\s(src|srcset|poster|data)=["']([^"']*)["']/g)) assert.match(m[2], /^(data:|#)/, `loads ${m[2]}`);
  for (const m of html.matchAll(/url\(([^)]*)\)/g)) assert.match(m[1], /^["']?data:/, `loads ${m[1]}`);
  assert.doesNotMatch(html, /<(iframe|object|embed)\b/i);
  for (const m of html.matchAll(/<link\b[^>]*>/g)) assert.equal(m[0], '<link rel="icon" href="data:,">', 'only an empty inline icon, so no browser asks for /favicon.ico');
  assert.doesNotMatch(html, /\b(fetch|XMLHttpRequest|WebSocket|localStorage|sessionStorage|indexedDB|window\.open|alert|confirm|prompt)\s*\(/, 'no network, storage or modal calls');
  for (const m of markup.matchAll(/<a\b[^>]*href="([^"]+)"/g)) assert.match(m[1], /^(#[a-z0-9-]+|https:\/\/github\.com\/Wallet-Wall\/walletwall-quantum-lab\/)/, `link ${m[1]}`);
});

test('every figure on the page is in the bundle, and ids are unique', () => {
  const data = JSON.parse(dataText);
  for (const m of html.matchAll(/data-fig="([a-z0-9-]+)"/g)) assert.ok(data.figures[m[1]], `figure ${m[1]}`);
  for (const m of html.matchAll(/data-ds="([a-z0-9-]+)"/g)) assert.ok(data.datasets[m[1]], `dataset ${m[1]}`);
  const ids = [...markup.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  const dup = ids.filter((x, i) => ids.indexOf(x) !== i);
  assert.deepEqual(dup, [], 'duplicate ids');
  for (const [id, f] of Object.entries(data.figures)) {
    assert.ok(data.classes.some((c) => c.id === f.class), `${id} has a known class`);
    assert.ok(f.pointer !== undefined || (f.line && f.quote), `${id} names its source`);
  }
});

test('controls are labelled and motion respects reduced-motion', () => {
  for (const m of markup.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)) {
    const name = m[2].replace(/<[^>]+>/g, '').trim() || (/aria-label="([^"]+)"/.exec(m[1]) || [])[1];
    assert.ok(name, `button without a name: ${m[0].slice(0, 80)}`);
    assert.match(m[1], /type="button"/, 'buttons do not submit');
  }
  for (const m of markup.matchAll(/<(select|input)\b[^>]*id="([^"]+)"/g)) assert.ok(markup.includes(`for="${m[2]}"`), `${m[2]} has a label`);
  assert.match(html, /@media \(prefers-reduced-motion: reduce\)\{\s*\*,\*::before,\*::after\{transition:none!important;animation:none!important/);
  assert.doesNotMatch(html, /@keyframes|animation:\s*(?!none)[a-z]/i, 'nothing loops or animates on its own');
});

test('the copy avoids the words WalletWall\'s messaging rules forbid', () => {
  const text = html.replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<[^>]+>/g, ' ').toLowerCase();
  for (const w of ['quantum-proof', 'quantum-secure', 'quantum-safe', 'q-day', 'hacked', 'guaranteed protection', 'unsafe wallet', 'production-ready'])
    assert.ok(!text.includes(w), `uses "${w}"`);
});

test('every element the page script looks up exists in the page or is created by the script', () => {
  const app = readFileSync(path.join(EX, 'src', 'app.js'), 'utf8');
  const ids = [...new Set([...app.matchAll(/\$\('([a-z0-9-]+)'\)/g)].map((m) => m[1]))];
  assert.ok(ids.length > 20, 'the lookup pattern still matches (positive control)');
  for (const id of ids) assert.ok(html.includes(`id="${id}"`), `#${id} is looked up but never defined`);
});

// The Living Exhibit's interaction tests. Imported here because the CI workflow names its test files one by one.
import './ui.test.mjs';
