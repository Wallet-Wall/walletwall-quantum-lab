#!/usr/bin/env node
// Build the Quantum Lab exhibit: one self-contained, ASCII-only HTML page.
//
//   node explore/tools/build.mjs                    verify every claim, then write explore/dist/ and explore/PROVENANCE.md
//   node explore/tools/build.mjs --check            verify every claim and compare with the committed dist/ (no writes);
//                                                   --ci is the same check
//   node explore/tools/build.mjs --pin              record the SHA-512 of every cited file at the pinned research commit
//   node explore/tools/build.mjs --research-commit  print the pinned research commit (for CI) and exit
//
// The exhibit presents one research commit, named in claims/registry.mjs. Every figure the page shows is checked
// against the research file it cites AT THAT COMMIT, read from the repository's git objects (git cat-file, offline):
// a JSON pointer into a sealed evidence artifact (whose SHA-512 must appear in its package's SHA512SUMS), or an exact
// quote on a numbered line of a research document. The bytes read must equal their SHA-512 pins in claims/pins.json,
// and the committed explore/dist/ must be exactly what those bytes produce; a self-consistent but altered bundle is
// refused. Later research changes in the working tree never enter the check: they are only reported. If the pinned
// commit or one of its files is not available here (a shallow clone), the build refuses with exit code 2; fetch the
// commit (git fetch --no-tags --depth=1 origin COMMIT) and run again. No dependencies beyond Node.js 24 and git.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EX = path.resolve(HERE, '..');
const REPO = path.resolve(EX, '..');
const args = new Set(process.argv.slice(2));
const CHECK = args.has('--check') || args.has('--ci');
const PIN = args.has('--pin');
const errors = [];
const fail = (m) => errors.push(m);

const sha512 = (b) => createHash('sha512').update(b).digest('hex');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const md = (s) => esc(s).replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/\*([^*]+)\*/g, '<em>$1</em>').replace(/`([^`]+)`/g, '<code>$1</code>');
const readRepo = (rel) => readFileSync(path.join(REPO, ...rel.split('/')));
const reg = (await import(pathToFileURL(path.join(EX, 'claims', 'registry.mjs')).href)).default;
if (args.has('--research-commit')) { console.log(reg.meta.commit); process.exit(0); }
const COMMIT = reg.meta.commit;
const blobUrl = (rel, line) => `https://github.com/${reg.meta.repository}/blob/${reg.meta.commit}/${rel}${line ? '#L' + String(line).replace('-', '-L') : ''}`;
const pinsPath = path.join(EX, 'claims', 'pins.json');
const pins = existsSync(pinsPath) ? JSON.parse(readFileSync(pinsPath, 'utf8')) : { files: {} };
const distPath = (f) => path.join(EX, 'dist', f);

// ---------------------------------------------------------------- JCS-WW (RFC 8785, no numbers)
function jcs(v, at = '') {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') throw new Error(`JSON number at ${at || '/'} (the lab's contract refuses numbers)`);
  if (Array.isArray(v)) return '[' + v.map((x, i) => jcs(x, `${at}/${i}`)).join(',') + ']';
  const keys = Object.keys(v).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcs(v[k], `${at}/${k}`)).join(',') + '}';
}

// ---------------------------------------------------------------- the pinned research files
// Git is asked for objects already present; it must never fetch (a partial clone could otherwise fetch lazily).
const GIT_ENV = { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0' };
const git = (gitArgs) => execFileSync('git', ['-C', REPO, ...gitArgs], { env: GIT_ENV, maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'pipe'] });
function refuse(message) {
  console.error(`BUILD REFUSED: ${message}`);
  console.error(`The exhibit is verified only against its pinned research commit ${COMMIT}. Fetch it and run again:`);
  console.error(`  git fetch --no-tags --depth=1 origin ${COMMIT}`);
  process.exit(2);
}
if (!/^[0-9a-f]{40}$/.test(COMMIT)) refuse('registry.mjs names no full 40-hex research commit');
try { git(['cat-file', '-e', `${COMMIT}^{commit}`]); } catch { refuse(`research commit ${COMMIT} is not in this repository's objects`); }
// Read many blobs of the pinned commit with one git process: git cat-file --batch answers each "COMMIT:path" line
// with "<oid> <type> <size>", the bytes and a newline, or with "<spec> missing".
function readAtCommit(paths) {
  const out = new Map();
  if (!paths.length) return out;
  const raw = execFileSync('git', ['-C', REPO, 'cat-file', '--batch'], { input: paths.map((p) => `${COMMIT}:${p}`).join('\n') + '\n', env: GIT_ENV, maxBuffer: 1 << 28 });
  let at = 0;
  for (const p of paths) {
    const nl = raw.indexOf(0x0a, at);
    const head = raw.subarray(at, nl).toString('utf8').split(' ');
    at = nl + 1;
    if (head[head.length - 1] === 'missing' || head[1] !== 'blob') { out.set(p, null); continue; }
    const size = Number(head[2]);
    out.set(p, raw.subarray(at, at + size));
    at += size + 1;
  }
  return out;
}
const cited = new Map(); // rel -> Buffer, the bytes at the pinned commit
const unavailable = [];
const prefetched = readAtCommit([...new Set([
  ...reg.figures.map((f) => f.source.file), ...reg.quotes.map((q) => q.file), ...reg.datasets.map((d) => d.file),
  ...(reg.tables || []).map((t) => t.file), ...reg.packages.flatMap((p) => [`${p.dir}/MANIFEST.wwip.identity.txt`, `${p.dir}/SHA512SUMS`])
])]);
function cite(rel) {
  if (cited.has(rel)) return cited.get(rel);
  let b = prefetched.get(rel);
  if (b === undefined) b = readAtCommit([rel]).get(rel);
  if (!b) { unavailable.push(rel); b = Buffer.alloc(0); }
  cited.set(rel, b);
  return b;
}
// Research that changed in the working tree after the pinned commit: reported, never used.
function drifted() {
  const out = [];
  for (const [rel, b] of cited) {
    let w = null;
    try { w = readRepo(rel); } catch { /* removed or renamed later */ }
    if (!w) out.push(`${rel} (not in the working tree)`);
    else if (!w.equals(b)) out.push(rel);
  }
  return out;
}
function pkgOf(rel) {
  const m = /^evidence\/([^/]+)\/(.+)$/.exec(rel);
  return m ? { dir: `evidence/${m[1]}`, inner: m[2] } : null;
}
function pointer(doc, ptr, where) {
  if (ptr === '') return doc;
  let cur = doc;
  for (const raw of ptr.split('/').slice(1)) {
    const k = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (cur === null || typeof cur !== 'object' || !(k in cur)) { fail(`${where}: pointer ${ptr} does not resolve`); return undefined; }
    cur = cur[k];
  }
  return cur;
}
const grouped = (s) => s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
function format(raw, form) {
  const [kind, arg] = form.split(':');
  const n = Number(raw);
  switch (kind) {
    case 'exact': return raw;
    case 'fixed': return n.toFixed(Number(arg));
    case 'int': return /^-?\d+$/.test(raw) ? grouped(raw) : null;
    case 'percent': return (n * 100).toFixed(Number(arg)) + '%';
    case 'round': return grouped(String(Math.round(n)));
    case 'sig': return Number(n.toPrecision(Number(arg))).toString();
    default: return null;
  }
}
const jsonCache = new Map();
function jsonOf(rel) {
  if (!jsonCache.has(rel)) {
    try { jsonCache.set(rel, JSON.parse(cite(rel).toString('utf8'))); } catch (e) { fail(`${rel}: ${e.message}`); jsonCache.set(rel, null); }
  }
  return jsonCache.get(rel);
}
// A line, or a range "a-b" of wrapped lines joined by single spaces (prose wraps at 100 columns).
function lineOf(rel, n) {
  const lines = cite(rel).toString('utf8').split('\n');
  const [a, b] = String(n).split('-').map(Number);
  if (!b) return lines[a - 1];
  if (b < a || b - a > 6 || b > lines.length) return undefined;
  return lines.slice(a - 1, b).map((l) => l.trim()).join(' ');
}

// Verify every registered claim against the research files and assemble the data bundle.
function fromSources() {
  const packages = {};
  for (const p of reg.packages) {
    const idLine = cite(`${p.dir}/MANIFEST.wwip.identity.txt`).toString('ascii').trim();
    const m = /^([0-9a-f]{128})  MANIFEST\.wwip\.json$/.exec(idLine);
    if (!m) fail(`${p.dir}: identity line not in the expected form`);
    packages[p.dir] = { identity: m ? m[1] : '', research: p.research, title: p.title, record: p.record, results: p.results || '', pr: p.pr };
  }
  const CLASSES = new Set(reg.classes.map((c) => c.id));
  const figures = {};
  for (const f of reg.figures) {
    const where = `figure ${f.id}`;
    if (figures[f.id]) fail(`${where}: duplicate id`);
    if (!CLASSES.has(f.class)) fail(`${where}: unknown class ${f.class}`);
    for (const k of ['display', 'meaning', 'labLabel']) if (!f[k]) fail(`${where}: missing ${k}`);
    const s = f.source;
    const out = { display: f.display, unit: f.unit || '', class: f.class, labLabel: f.labLabel, meaning: f.meaning, caveat: f.caveat || '', file: s.file };
    if (s.pointer !== undefined) {
      const raw = pointer(jsonOf(s.file), s.pointer, where);
      if (typeof raw !== 'string') fail(`${where}: ${s.pointer} is not a string value`);
      else if (format(raw, s.form || 'exact') !== f.display) fail(`${where}: ${s.form || 'exact'}(${raw}) = ${format(raw, s.form || 'exact')}, page shows ${f.display}`);
      Object.assign(out, { pointer: s.pointer, raw: raw ?? '', form: s.form || 'exact' });
    } else {
      const line = lineOf(s.file, s.line);
      if (line === undefined) fail(`${where}: ${s.file} has no line ${s.line}`);
      else if (!line.includes(s.quote)) fail(`${where}: line ${s.line} of ${s.file} does not contain the quote`);
      if (!s.quote.includes(f.valueInQuote || f.display)) fail(`${where}: quote does not contain ${f.valueInQuote || f.display}`);
      Object.assign(out, { line: String(s.line), quote: s.quote });
    }
    const p = pkgOf(s.file);
    out.package = f.package || (p ? p.dir : '');
    if (out.package && !packages[out.package]) fail(`${where}: package ${out.package} not registered`);
    figures[f.id] = out;
  }
  const quotes = {};
  for (const q of reg.quotes) {
    const line = lineOf(q.file, q.line);
    if (line === undefined || !line.includes(q.quote)) fail(`quote ${q.id}: not found verbatim at ${q.file}:${q.line}`);
    quotes[q.id] = { file: q.file, line: String(q.line), quote: q.quote, package: q.package || '' };
  }
  const datasets = {};
  for (const d of reg.datasets) {
    const v = pointer(jsonOf(d.file), d.pointer, `dataset ${d.id}`);
    try { jcs(v); } catch (e) { fail(`dataset ${d.id}: ${e.message}`); }
    const p = pkgOf(d.file);
    datasets[d.id] = { class: d.class, labLabel: d.labLabel, meaning: d.meaning, file: d.file, pointer: d.pointer, package: d.package || (p ? p.dir : ''), data: v ?? null };
  }
  // markdown table rows, verified verbatim and split into cells
  for (const t of reg.tables || []) {
    const rowsOut = [];
    for (const n of t.lines) {
      const line = lineOf(t.file, n);
      if (line === undefined || !line.startsWith('|')) { fail(`table ${t.id}: ${t.file}:${n} is not a table row`); continue; }
      const cells = line.split('|').slice(1, -1).map((c) => c.trim());
      if (cells.every((c) => /^-*$/.test(c))) { fail(`table ${t.id}: ${t.file}:${n} is a separator row`); continue; }
      rowsOut.push({ line: String(n), cells });
    }
    if (t.header && rowsOut.length) rowsOut[0].header = true;
    datasets[t.id] = { class: t.class, labLabel: t.labLabel, meaning: t.meaning, file: t.file, pointer: '', package: t.package || '', data: rowsOut };
  }
  // evidence files: the bytes must be the sealed bytes
  for (const [rel, b] of cited) {
    const p = pkgOf(rel);
    if (!p || p.inner === 'SHA512SUMS' || p.inner.startsWith('MANIFEST.wwip')) continue;
    const sums = cite(`${p.dir}/SHA512SUMS`).toString('ascii').split('\n');
    const line = sums.find((l) => l.endsWith('  ' + p.inner));
    if (!line) fail(`${rel}: not listed in ${p.dir}/SHA512SUMS`);
    else if (line.slice(0, 128) !== sha512(b)) fail(`${rel}: SHA-512 differs from the sealed package`);
  }
  const files = {};
  for (const [rel, b] of [...cited].sort((a, b) => (a[0] < b[0] ? -1 : 1))) files[rel] = sha512(b);
  return { type: 'walletwall.quantum-lab.explore-data', version: '0.1', research: reg.meta, classes: reg.classes, packages, figures, quotes, datasets, files };
}

// ---------------------------------------------------------------- verify against the pinned commit
let bundle = fromSources();
if (unavailable.length) refuse(`the pinned commit lacks ${unavailable.length} cited file(s): ${unavailable.join(', ')}`);
if (PIN) {
  writeFileSync(pinsPath, JSON.stringify({ note: `SHA-512 of every research file the exhibit cites, read at research commit ${COMMIT}. Written by build.mjs --pin.`, commit: COMMIT, files: bundle.files }, null, 2) + '\n');
  console.log(`pinned ${Object.keys(bundle.files).length} files at ${COMMIT}`);
} else {
  if (pins.commit !== COMMIT) fail(`pins.json was written for research commit ${pins.commit || '(none)'}, registry.mjs presents ${COMMIT}; re-pin deliberately`);
  for (const [rel, h] of Object.entries(bundle.files)) {
    if (!pins.files[rel]) fail(`${rel}: cited but not pinned (run --pin after reviewing it)`);
    else if (pins.files[rel] !== h) fail(`${rel}: the bytes at ${COMMIT} do not match their pin in pins.json`);
  }
  for (const rel of Object.keys(pins.files)) if (!bundle.files[rel]) fail(`${rel}: pinned but no longer cited`);
}
const moved = drifted();

let canonical = '';
try { canonical = jcs(bundle); } catch (e) { fail(`bundle: ${e.message}`); }
// Render from the canonical form in both modes, so the page never depends on the order claims were registered in.
if (canonical) bundle = JSON.parse(canonical);
const { packages, figures, quotes, datasets } = bundle;
if (/[<]/.test(canonical)) fail('bundle contains "<", which cannot sit inside a script element unescaped');
if (/[^\x20-\x7e]/.test(canonical)) fail('bundle is not printable ASCII');
const bundleDigest = sha512(Buffer.from(canonical, 'utf8'));

// ---------------------------------------------------------------- the page
const src = (f) => readFileSync(path.join(EX, 'src', f), 'utf8');
let page = src('page.html');
for (let depth = 0; depth < 3 && /\{\{room:/.test(page); depth++) {
  page = page.replace(/\{\{room:([a-z]+)\}\}/g, (all, name) => {
    try { return src(`room-${name}.html`); } catch { fail(`template: missing src/room-${name}.html`); return ''; }
  });
}
page = page.replace(/\{\{list:([a-z0-9-]+)\}\}/g, (all, id) => {
  const d = datasets[id];
  if (!d || !Array.isArray(d.data) || d.data.some((x) => typeof x !== 'string')) { fail(`template: ${id} is not a dataset of strings`); return ''; }
  return '<!--n-->' + d.data.map((x) => `<li>${esc(x)}</li>`).join('') + '<!--/n-->';
});
page = page.replace(/\{\{unresolved:([a-z0-9-]+)\}\}/g, (all, id) => {
  const d = datasets[id];
  if (!d || !Array.isArray(d.data)) { fail(`template: ${id} is not a list dataset`); return ''; }
  return '<!--n-->' + d.data.map((u, i) => `<details><summary><span class="tag unresolved">${esc(u.id)}</span>&nbsp; ${esc(u.statement.split('. ')[0].replace(/\.$/, ''))}</summary><p>${esc(u.statement)}</p><p class="note"><button type="button" class="fig" data-ds="${id}" data-ptr="/${i}/statement">Source</button></p></details>`).join('') + '<!--/n-->';
});
page = page.replace(/\{\{table:([a-z0-9-]+)(?::([0-9,]+))?\}\}/g, (all, id, cols) => {
  const d = datasets[id];
  if (!d || !Array.isArray(d.data) || !d.data.length || !d.data[0].header) { fail(`template: ${id} is not a table with a header row`); return ''; }
  const pick = cols ? cols.split(',').map(Number) : d.data[0].cells.map((c, i) => i);
  const cell = (c) => esc(c).replace(/`([^`]*)`/g, '<code>$1</code>');
  const isNum = (c) => /^[0-9][0-9.,/% ]*$/.test(c);
  const head = '<tr>' + pick.map((i) => `<th scope="col">${cell(d.data[0].cells[i])}</th>`).join('') + '</tr>';
  const body = d.data.slice(1).map((r) => '<tr>' + pick.map((i) => `<td${isNum(r.cells[i] || '') ? ' class="num"' : ''}>${cell(r.cells[i] || '')}</td>`).join('') + '</tr>').join('\n');
  const link = `<a class="cite" href="${esc(blobUrl(d.file, d.data[1].line + '-' + d.data[d.data.length - 1].line))}">${esc(d.file)}</a>`;
  return `<!--n--><div class="scroll"><table class="tbl stack" data-table="${id}"><thead>${head}</thead><tbody>${body}</tbody></table></div><p class="note">Rows copied verbatim at build time from ${link}<!--/n--> {{tag:${d.class}}}.</p>`;
});
page = page.replace(/\{\{quotes\}\}/g, () => '<!--n-->' + Object.entries(quotes).map(([id, q]) => `<tr><td>${md(q.quote)}</td><td><a class="cite" href="${esc(blobUrl(q.file, q.line))}">${esc(q.file)}:${esc(String(q.line))}</a></td></tr>`).join('\n') + '<!--/n-->');
page = page.replace(/\{\{packages\}\}/g, () => '<!--n-->' + Object.entries(packages).map(([dir, p]) => {
  const pr = /#(\d+)$/.exec(p.pr || '');
  const prLink = pr ? `<a href="https://github.com/${reg.meta.repository}/pull/${pr[1]}">${esc(p.pr)}</a>` : esc(p.pr);
  return `<tr><td><code>${esc(dir.replace('evidence/', ''))}</code></td><td>${esc(p.research)}: ${esc(p.title)}<br><span class="note">${prLink}</span></td><td><code class="hash">${esc(p.identity)}</code></td></tr>`;
}).join('\n') + '<!--/n-->');
page = page.replace(/\{\{research-repo-link\}\}/g, () => `<a href="https://github.com/${reg.meta.repository}/tree/${reg.meta.commit}">${reg.meta.repository}</a>`);
page = page.replace(/\{\{count:(figures|quotes|packages)\}\}/g, (all, k) => `<!--n-->${Object.keys({ figures, quotes, packages }[k]).length}<!--/n-->`);

const used = new Set();
const classWord = Object.fromEntries(bundle.classes.map((c) => [c.id, c.word]));
page = page.replace(/\{\{(f|v|tag|q|cite):([a-z0-9-]+)\}\}/g, (all, kind, id) => {
  if (kind === 'tag') {
    if (!classWord[id]) { fail(`template: unknown class ${id}`); return all; }
    return `<span class="tag ${id}">${esc(classWord[id])}</span>`;
  }
  if (kind === 'q' || kind === 'cite') {
    const q = quotes[id];
    if (!q) { fail(`template: unknown quote ${id}`); return all; }
    if (kind === 'q') return `<!--n--><q class="lab" data-q="${id}">${md(q.quote)}</q><!--/n-->`;
    return `<a class="cite" href="${esc(blobUrl(q.file, q.line))}">${esc(q.file)}:${esc(q.line)}</a>`;
  }
  const f = figures[id];
  if (!f) { fail(`template: unknown figure ${id}`); return all; }
  used.add(id);
  if (kind === 'v') return `<!--n-->${esc(f.display)}<!--/n-->`;
  return `<button type="button" class="fig" data-fig="${id}">${esc(f.display)}</button>`;
});
const dynamic = new Set(reg.dynamic || []);
for (const id of Object.keys(figures)) if (!used.has(id) && !dynamic.has(id)) fail(`figure ${id} is registered but never shown`);
for (const id of dynamic) if (!figures[id]) fail(`dynamic figure ${id} is not registered`);

// numerals typed into the page must be identifiers, never figures
{
  const text = page
    .replace(/<script[\s\S]*?<\/script>/g, ' ')
    .replace(/<style[\s\S]*?<\/style>/g, ' ')
    .replace(/<!--n-->[\s\S]*?<!--\/n-->/g, ' ')
    .replace(/<button type="button" class="fig"[^>]*>[^<]*<\/button>/g, ' ')
    .replace(/<a class="cite"[^>]*>[^<]*<\/a>/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&[a-z0-9#]+;/gi, ' ');
  const ok = [/\b(QL|R|D|U|VE|CR|DA|SM|KA|HBF|SHF|SHC|EMC|VE-U|CV|C|S|O)-\d+[a-z]?\b/g, /\bEIP-\d+\b/g, /\bFIPS \d+\b/g, /\bSP 800-\d+[A-Z]?\b/g,
    /\bRFC \d+\b/g, /\bML-DSA-\d+\b/g, /\bSLH-DSA-[A-Za-z0-9-]+/g, /\bSHA(3)?-\d+(\/\d+)?\b/g, /\bSHAKE\d+\b/g, /\bsecp256k1\b/g,
    /\bkeccak256\b/g, /\bP-\d+\b/g, /\bWWIP \d\.\d\b/g, /#\d+\b/g, /\b(19|20)\d\d\b/g, /\b0x[0-9a-f]+\b/g, /\b[0-9a-f]{8,}\b/g, /\bL[01]\b/g, /\bX\.509\b/g, /\blog2\b/g, /\b(explore\/dist\/)?SHA512SUMS\b/g];
  let t = text;
  for (const r of ok) t = t.replace(r, ' ');
  const bad = t.match(/[^\s]*\d[^\s]*/g) || [];
  for (const b of bad) fail(`template: numeral "${b}" typed into the page; make it a figure or an identifier`);
}

const fontCss = reg.fonts.map((f) => {
  const b = Buffer.from(readFileSync(path.join(EX, 'fonts', f.file), 'ascii').trim(), 'base64');
  if (sha512(b) !== f.sha512) fail(`font ${f.file}: SHA-512 of the decoded bytes differs from registry.mjs`);
  return `@font-face{font-family:"${f.family}";src:url(data:font/woff2;base64,${b.toString('base64')}) format("woff2");font-weight:${f.weight};font-style:normal;font-display:swap}`;
}).join('\n');
page = page
  .replace('{{fonts}}', () => fontCss)
  .replace('{{style}}', () => src('style.css'))
  .replace('{{qsim}}', () => src('qsim.js'))
  .replace('{{app}}', () => src('app.js'))
  .replace('{{data}}', () => canonical)
  .replace(/\{\{digest\}\}/g, () => bundleDigest)
  .replace(/\{\{research-commit\}\}/g, () => reg.meta.commit)
  .replace(/\{\{research-short\}\}/g, () => reg.meta.commit.slice(0, 8))
  .replace(/\{\{ledger\}\}/g, () => ledgerRows());
if (/\{\{[^}]*\}\}/.test(page)) fail(`template: unresolved placeholder ${page.match(/\{\{[^}]*\}\}/)[0]}`);
if (/[^\x09\x0a\x20-\x7e]/.test(page)) {
  const i = page.search(/[^\x09\x0a\x20-\x7e]/);
  fail(`page is not ASCII near: ${JSON.stringify(page.slice(Math.max(0, i - 40), i + 10))}`);
}
for (const s of page.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)) if (/<\/script/i.test(s[1])) fail('script body closes early');
for (const m of page.matchAll(/\b(src|srcset|data|poster)=["']([^"']+)["']/g)) if (!/^(data:|#)/.test(m[2])) fail(`page loads ${m[2]}`);
for (const m of page.matchAll(/url\(([^)]+)\)/g)) if (!/^["']?data:/.test(m[1])) fail(`page loads ${m[1]}`);
for (const m of page.matchAll(/<link\b[^>]*>/g)) if (m[0] !== '<link rel="icon" href="data:,">') fail(`page links ${m[0]}`);

function ledgerRows() {
  return Object.entries(figures).map(([id, f]) => {
    const where = f.pointer !== undefined ? `${f.file} ${f.pointer}` : `${f.file}:${f.line}`;
    return `<tr id="src-${id}"><td class="num">${esc(f.display)}${f.unit ? ' <span class="u">' + esc(f.unit) + '</span>' : ''}</td><td>${esc(f.meaning)}</td><td><span class="tag ${f.class}">${esc(classWord[f.class])}</span></td><td><a href="${esc(blobUrl(f.file, f.line))}">${esc(where)}</a></td></tr>`;
  }).join('\n');
}

// ---------------------------------------------------------------- write or compare
const outHtml = page;
const outJson = canonical; // no final LF: its SHA-512 is the digest the page recomputes
const sumsText = `${sha512(Buffer.from(outHtml, 'utf8'))}  quantum-lab-exhibit.html\n${sha512(Buffer.from(outJson, 'utf8'))}  exhibit-data.json\n`;

if (errors.length) {
  console.error(`BUILD FAILED: ${errors.length} problem(s)`);
  for (const e of errors) console.error(' - ' + e);
  process.exit(1);
}
const outputs = [[distPath('quantum-lab-exhibit.html'), outHtml], [distPath('exhibit-data.json'), outJson], [distPath('SHA512SUMS'), sumsText], [path.join(EX, 'PROVENANCE.md'), provenanceMd()]];
const counts = `${Object.keys(figures).length} figures, ${Object.keys(quotes).length} quotes, ${Object.keys(datasets).length} datasets, ${Object.keys(bundle.files).length} pinned files`;
const report = () => {
  if (!moved.length) return;
  console.log(`Research changed after ${COMMIT} in ${moved.length} cited file(s); the exhibit keeps presenting that commit:`);
  for (const m of moved) console.log(`  ${m}`);
};
if (CHECK) {
  const stale = outputs.filter(([p, c]) => !existsSync(p) || readFileSync(p, 'utf8') !== c).map(([p]) => path.relative(REPO, p).split(path.sep).join('/'));
  if (stale.length) { console.error(`CHECK FAILED: the committed files differ from what the research at ${COMMIT} produces: ${stale.join(', ')}`); process.exit(1); }
  console.log(`CHECK PASS: ${counts}; every claim verified against research commit ${COMMIT}; explore/dist matches`);
  report();
} else if (!PIN) {
  mkdirSync(path.join(EX, 'dist'), { recursive: true });
  for (const [p, c] of outputs) writeFileSync(p, c);
  console.log(`BUILD PASS: ${counts}; every claim verified against research commit ${COMMIT}`);
  console.log(`page ${Buffer.byteLength(outHtml)} bytes; data bundle SHA-512 ${bundleDigest}`);
  report();
}

function provenanceMd() {
  const L = [];
  L.push('# Provenance matrix (generated)', '');
  L.push(`Generated by \`explore/tools/build.mjs\` from \`explore/claims/registry.mjs\`. Research sources: ${reg.meta.repository} at commit \`${reg.meta.commit}\`, read from git objects at that commit for every check. Do not edit by hand.`, '');
  L.push(`Data bundle (JCS-WW canonical text of \`dist/exhibit-data.json\`, which has no final LF) SHA-512: \`${bundleDigest}\`.`, '');
  L.push('## Classes', '', '| Class | Meaning |', '| --- | --- |');
  for (const c of reg.classes) L.push(`| ${c.word} | ${c.meaning} |`);
  L.push('', '## Evidence packages', '', '| Package | Research | Manifest identity (SHA-512) |', '| --- | --- | --- |');
  for (const [dir, p] of Object.entries(packages)) L.push(`| \`${dir}\` | ${p.research}: ${p.title} | \`${p.identity}\` |`);
  L.push('', '## Figures', '', '| Id | Shown | Class | Source label | Source | Check |', '| --- | --- | --- | --- | --- | --- |');
  for (const [id, f] of Object.entries(figures)) {
    const s = f.pointer !== undefined ? `\`${f.file}\` \`${f.pointer}\`` : `\`${f.file}:${f.line}\``;
    const chk = f.pointer !== undefined ? `${f.form}(\`${f.raw}\`)` : 'quote on line';
    L.push(`| ${id} | ${f.display}${f.unit ? ' ' + f.unit : ''} | ${classWord[f.class]} | ${f.labLabel} | ${s} | ${chk} |`);
  }
  L.push('', '## Datasets (raw values the instruments format at run time)', '', '| Id | Class | Source |', '| --- | --- | --- |');
  for (const [id, d] of Object.entries(datasets)) L.push(`| ${id} | ${classWord[d.class]} | \`${d.file}\` \`${d.pointer || (Array.isArray(d.data) && d.data[0] && d.data[0].line ? 'lines ' + d.data.map((r) => r.line).join(', ') : '/')}\` |`);
  L.push('', '## Quoted statements', '', '| Id | Source |', '| --- | --- |');
  for (const [id, q] of Object.entries(quotes)) L.push(`| ${id} | \`${q.file}:${q.line}\` |`);
  L.push('', '## Pinned research files (SHA-512)', '', '| File | SHA-512 |', '| --- | --- |');
  for (const [rel, h] of Object.entries(bundle.files)) L.push(`| \`${rel}\` | \`${h}\` |`);
  return L.join('\n') + '\n';
}
