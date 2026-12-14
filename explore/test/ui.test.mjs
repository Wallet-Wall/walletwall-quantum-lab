// Regression tests for the Living Exhibit's interactions. page.test.mjs imports this file, so the existing CI
// command runs it without a workflow change. Pure logic is tested here; what needs a browser (focus, layout,
// timing on screen) is checked by the browser matrix recorded in READINESS.md, which these tests supplement.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const EX = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const UI = require('../src/app.js');
const html = readFileSync(path.join(EX, 'dist', 'quantum-lab-exhibit.html'), 'utf8');
const markup = html.replace(/<script\b[\s\S]*?<\/script>/g, '').replace(/<style\b[\s\S]*?<\/style>/g, '');
const appSource = readFileSync(path.join(EX, 'src', 'app.js'), 'utf8');
const css = readFileSync(path.join(EX, 'src', 'style.css'), 'utf8');

test('registration keeps the site\'s timings and goes outer piece first', () => {
  assert.deepEqual(UI.T, { hold: 140, settle: 280, fast: 140, brick: 112, set: 55, setCap: 500, flip: 170 });
  const p = UI.registrationPlan(4, { per: UI.T.brick, cap: 448, outerFirst: true });
  assert.deepEqual(p.map((x) => x.index), [0, 1, 2, 3]);
  assert.deepEqual(p.map((x) => x.delay), [336, 224, 112, 0]);
  assert.deepEqual(UI.registrationPlan(3, { per: 112, cap: 448, outerFirst: false }).map((x) => x.delay), [0, 112, 224]);
  assert.ok(UI.registrationPlan(40, { per: UI.T.set, cap: UI.T.setCap, outerFirst: true }).every((x) => x.delay <= 500));
  assert.deepEqual(UI.registrationPlan(0, { per: 112, cap: 448, outerFirst: true }), []);
});

test('no motion under reduced motion, in a hidden page, or without Web Animations', () => {
  assert.equal(UI.motionAllowed({ reduced: false, hidden: false, canAnimate: true }), true);
  for (const o of [{ reduced: true }, { hidden: true }, { canAnimate: false }])
    assert.equal(UI.motionAllowed({ reduced: false, hidden: false, canAnimate: true, ...o }), false);
});

test('a digest comparison counts bytes and never calls a partial match agreement', () => {
  const a = 'ab'.repeat(64), b = 'ab'.repeat(63) + 'ac';
  assert.deepEqual([UI.compareDigests(a, a).equal, UI.compareDigests(a, a).agree], [64, true]);
  const d = UI.compareDigests(a, b);
  assert.deepEqual([d.equal, d.agree, d.bytes.length, d.bytes[63].equal, d.bytes[63].record, d.bytes[63].computed], [63, false, 64, false, 'ab', 'ac']);
  assert.throws(() => UI.compareDigests(a, 'ab'), RangeError);
  assert.throws(() => UI.compareDigests(a, 'AB'.repeat(64)), RangeError);
  assert.throws(() => UI.compareDigests(a, undefined), RangeError);
});

test('the words of a result claim agreement with the embedded digest and nothing more', () => {
  const agree = UI.verdictText('agree', { equal: 64 });
  assert.match(agree, /^The two agree: 64 of 64 bytes\./);
  assert.match(agree, /agreement with that embedded commitment and nothing more/);
  for (const limit of ['who built the page', 'that nothing was changed after it was built', 'that this is the latest version', 'that the research is correct'])
    assert.ok(agree.includes(limit), `the agreement text does not say it cannot show ${limit}`);
  assert.match(agree, /explore\/dist\/SHA512SUMS from a copy of the repository you trust/);
  for (const claim of ['authentic', 'the data it was built with'])
    assert.ok(!agree.toLowerCase().includes(claim), `the agreement text claims "${claim}"`);
  assert.match(UI.verdictText('differ', { equal: 12 }), /^The two differ: 52 of the 64 bytes\./);
  assert.match(UI.verdictText('unavailable', { name: 'NotSupportedError' }), /\(NotSupportedError\), so nothing was compared/);
  assert.throws(() => UI.verdictText('match', {}), RangeError);
});

test('the demonstration alters a copy by exactly one character', () => {
  for (const src of ['{"a":"0123"}', '{"a":"1111"}', 'abcdefgh']) {
    const out = UI.alterCopy(src);
    assert.equal(out.text.length, src.length);
    assert.equal([...src].filter((c, i) => c !== out.text[i]).length, 1);
    assert.equal(out.at, Math.floor(src.length / 2));
  }
});

test('the board of options follows the select-only combobox keys', () => {
  const s0 = { open: false, sel: 2, act: 2, count: 8 };
  const k = (s, key, altKey) => UI.comboReduce(s, { key, altKey });
  assert.deepEqual(k(s0, 'ArrowDown').state, { open: true, sel: 2, act: 2, count: 8 });
  assert.deepEqual(k(s0, 'End').state, { open: true, sel: 2, act: 7, count: 8 });
  const open = k(s0, 'ArrowDown').state;
  assert.equal(k(open, 'ArrowDown').state.act, 3);
  assert.equal(k({ ...open, act: 7 }, 'ArrowDown').state.act, 7);
  assert.equal(k({ ...open, act: 0 }, 'ArrowUp').state.act, 0);
  assert.equal(k(open, 'Home').state.act, 0);
  assert.equal(k(open, 'End').state.act, 7);
  const enter = k({ ...open, act: 5 }, 'Enter');
  assert.deepEqual([enter.state.open, enter.state.sel, enter.commit, enter.handled], [false, 5, true, true]);
  const esc = k({ ...open, act: 5 }, 'Escape');
  assert.deepEqual([esc.state.open, esc.state.sel, esc.state.act, esc.commit], [false, 2, 2, false]);
  const tab = k({ ...open, act: 5 }, 'Tab');
  assert.deepEqual([tab.commit, tab.handled, tab.state.sel], [true, false, 5]);
  assert.equal(k({ ...open, act: 5 }, 'ArrowUp', true).commit, true);
  assert.deepEqual([k(s0, 'a').handled, k(s0, 'Tab').handled, k(s0, 'Escape').handled], [false, false, false]);
  assert.equal(UI.comboType(['digest-then-sign', 'migration-window'], 'MI'), 1);
  assert.equal(UI.comboType(['digest-then-sign'], 'x'), -1);
});

test('a produced value turns through three shuffled cards, as on the site', () => {
  const faces = UI.flapFaces('128', '192', () => 0.5);
  assert.equal(faces.length, 5);
  assert.deepEqual([faces[0], faces[1], faces[4]], ['128', '555', '192']);
  assert.deepEqual(UI.flapFaces('Open', 'Match', Math.random), ['Open', 'Match']);
  assert.deepEqual(UI.flapFaces('7', '7', Math.random), []);
});

test('the demonstration cannot reach the integrity check', () => {
  const body = /async function demoRun\(\) \{([\s\S]*?)\n\}/.exec(appSource)[1];
  for (const id of ['l-cmp', 'l-verdict', 'l-now', 'l-count', 'l-ms', 'l-rule', 'l-built', 'l-hash'])
    assert.ok(!body.includes(`'${id}'`), `the demonstration touches #${id}`);
  assert.ok(!/\bcmp\b|cmpCells|checkRun/.test(body), 'the demonstration reads the check\'s state');
  assert.equal(appSource.split('LXUI.alterCopy(').length - 1, 1, 'a copy is altered in exactly one place');
  assert.ok(body.includes('LXUI.alterCopy(DATA_TEXT)'), 'and that place is the demonstration');
  assert.ok(!/DATA_TEXT\s*=[^=]/.test(appSource.replace(/const DATA_TEXT = /, '')), 'the page\'s own data is never reassigned');
});

test('the integrity check shows nothing as computed before it is, and counts only after comparing', () => {
  const body = /async function checkRunNow\(\) \{([\s\S]*?)\n\}/.exec(appSource)[1];
  assert.match(body, /await sha\(DATA_TEXT\)/);
  assert.ok(body.indexOf('LXUI.compareDigests(EMBEDDED, hex)') > body.indexOf('await sha(DATA_TEXT)'), 'compared after it is computed');
  assert.ok(body.indexOf("$('l-count').textContent = res.equal") > body.indexOf('LXUI.compareDigests('), 'counted after it is compared');
  assert.ok(body.indexOf('register(') > body.indexOf("$('l-verdict').textContent = LXUI.verdictText(res.agree"), 'bricks register after the words are written');
  assert.match(body, /if \(run !== checkRun\) return;/, 'a later press owns the result');
  assert.ok(!/Math\.random|setInterval|progress|percent/i.test(body), 'no invented progress');
});

test('the exhibit carries no review scaffolding', () => {
  for (const s of ['data-view', 'sheet-', 'st-sel', 'sha-unavail', 'Show the unavailable state'])
    assert.ok(!html.includes(s), `review control "${s}" is in the page`);
});

test('the board, the stops and the source dialog keep their semantics', () => {
  assert.match(appSource, /role="combobox" aria-haspopup="listbox" aria-expanded="false" aria-controls="/);
  assert.match(appSource, /setAttribute\('role', 'option'\)/);
  assert.match(appSource, /LXUI\.comboReduce\(/);
  const stops = [...markup.matchAll(/<button type="button" class="stop"[^>]*>/g)];
  assert.ok(stops.length >= 8, 'the stops are in the page (positive control)');
  for (const m of stops) assert.match(m[0], /aria-pressed="(true|false)"/);
  assert.match(markup, /<dialog id="prov" aria-labelledby="prov-h">/);
  assert.match(appSource, /dlg\.addEventListener\('close', \(\) => \{ if \(back && back\.focus\) back\.focus\(\); \}\)/);
});

test('every animation in the page script uses a token of the site', () => {
  const durations = [...appSource.matchAll(/duration: ([^,}]+)/g)].map((m) => m[1].trim());
  assert.ok(durations.length >= 8, 'animations were found (positive control)');
  for (const d of durations) assert.match(d, /^(T\.|total\b|half\b|480$|380$|760$)/, `duration ${d} is not a token`);
  assert.ok(!/cubic-bezier\(\.2,\.7,\.2,1\)/.test(appSource), 'no easing outside the tokens');
  assert.match(appSource, /a\.pause\(\);/, 'a registration is created paused and started on a painted frame');
  assert.match(appSource, /getAnimations\(\)\.forEach\(\(a\) => a\.cancel\(\)\)/, 'a new run ends the one before it');
  const timed = [...css.matchAll(/transition:([^;}]+)/g)].map((m) => m[1]);
  for (const t of timed) for (const ms of t.match(/\d+ms/g) || []) assert.ok(['140ms', '280ms'].includes(ms), `transition time ${ms} is not a token`);
});

test('the six kinds of figure keep six different marks', () => {
  const kinds = ['measured', 'simulated', 'published', 'derived', 'conditional', 'unresolved'];
  const rules = kinds.map((k) => (new RegExp('\\.tag\\.' + k + '::before\\{([^}]*)\\}').exec(css) || [])[1]);
  kinds.forEach((k, i) => assert.ok(rules[i], `no mark is drawn for ${k}`));
  assert.equal(new Set(rules).size, 6, 'two kinds share a mark');
  for (const k of kinds) assert.ok(markup.includes(`class="tag ${k}"`), `${k} is not used in the page`);
});

test('a table that scrolls sideways is a named, focusable region', () => {
  const body = /function scrollRegions\(\) \{([\s\S]*?)\n\}/.exec(appSource)[1];
  assert.match(body, /scrollWidth > box\.clientWidth/);
  for (const a of ["'tabindex', '0'", "'role', 'region'", "'aria-label'"]) assert.ok(body.includes(a), `the region lacks ${a}`);
  assert.match(appSource, /addEventListener\('toggle', scrollRegions\)/);
  assert.ok((markup.match(/<div class="scroll">/g) || []).length >= 5, 'the page has scrolling tables (positive control)');
});

test('the cap does not hide the brick that did not fit', () => {
  const z = (sel) => Number((new RegExp(sel.replace(/\./g, '\\.') + '\\{[^}]*z-index:(\\d+)').exec(css) || [])[1]);
  assert.ok(z('.vb.over') > z('.capline'), 'the unfitted brick is drawn over the cap, not under it');
});

test('the page describes a match as agreement with the embedded digest only', () => {
  const text = markup.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
  for (const over of ['was not changed after the build', 'the data it was built with', 'ecorded when the page was built'])
    assert.ok(!text.includes(over), `the page still says "${over}"`);
  assert.match(text, /compare it, byte by byte, with the digest embedded in this page/);
  assert.match(text, /agreement shows only that the data and the digest it carries correspond/);
  assert.match(text, /compare the digest with explore\/dist\/SHA512SUMS in a copy of the repository you trust/);
});

test('on a narrow screen the purpose comes before the claims, and the disclosure before any instrument', () => {
  const narrow = /@media \(max-width:1100px\)\{([\s\S]*?)\n\}/.exec(css)[1];
  const row = (sel) => Number((new RegExp(sel.replace(/\./g, '\\.') + '\\{[^}]*grid-row:(\\d+)').exec(narrow) || [])[1]);
  assert.equal(row('.deck'), 1, 'the deck is the first row of the opening');
  assert.ok(row('.jobs') > row('.deck'), 'the claims are laid after the deck');
  assert.ok(markup.indexOf('class="deck"') > 0 && markup.indexOf('class="notice"') < markup.indexOf('id="grover"'), 'the disclosure precedes the first instrument');
  assert.ok(markup.indexOf('class="notice"') < markup.indexOf('class="lb"') || !markup.includes('class="lb"'));
});

test('brickwork stands behind heading words only, never behind an instrument', () => {
  const users = [...css.matchAll(/([^{}]+)\{[^}]*var\(--wall(-dark)?\)[^}]*\}/g)].map((m) => m[1].trim());
  assert.ok(users.length >= 1, 'the wall is still drawn somewhere (positive control)');
  for (const sel of users) assert.match(sel, /\.wall(--hero)?::before/, `${sel} draws the wall`);
  for (const sel of ['.elev', '.gascourse', '.cmp', '.plate', '.bytes', '.dcourses']) assert.ok(!css.includes(sel + '::before{'), `${sel} has a ground layer`);
});
