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
});

test('brickwork stands behind heading words only, never behind an instrument', () => {
  const users = [...css.matchAll(/([^{}]+)\{[^}]*var\(--wall(-dark)?\)[^}]*\}/g)].map((m) => m[1].trim());
  assert.ok(users.length >= 1, 'the wall is still drawn somewhere (positive control)');
  for (const sel of users) assert.match(sel, /\.wall(--hero)?::before/, `${sel} draws the wall`);
  for (const sel of ['.elev', '.gascourse', '.cmp', '.plate', '.bytes', '.dcourses']) assert.ok(!css.includes(sel + '::before{'), `${sel} has a ground layer`);
});

// ---- added after the independent review: each of these was seen failing before its fix ----
const BUNDLE = JSON.parse(readFileSync(path.join(EX, 'dist', 'exhibit-data.json'), 'utf8'));

test('the gas course is scaled so that the brick that did not fit ends inside it, for every design', () => {
  const cap = Number(BUNDLE.figures['ve01-cap'].display.replace(/,/g, ''));
  const edges = ['65-code', '65-calldata', '87-calldata'].map((k) => {
    const b = BUNDLE.datasets['ve01-' + k].data, kmax = Number(b.batchAtCap.accepted), est = [0];
    b.batch.forEach((x) => { if (x.estimateGas) est[Number(x.k)] = Number(x.estimateGas); });
    return est[kmax] + (est[kmax] - est[kmax - 1]);
  });
  assert.ok(edges.some((e) => e > cap), 'at least one unfitted brick ends past the cap (positive control)');
  const span = UI.courseSpan(cap, edges);
  assert.equal(span, Math.max(cap, ...edges));
  assert.equal(UI.courseSpan(100, [40, 90]), 100, 'never shorter than the cap');
  assert.ok(!/\/ CAP\)\.toFixed\(3\) \+ '%;width/.test(appSource), 'bricks are no longer placed on a course that ends at the cap');
  assert.match(appSource, /const SPAN = LXUI\.courseSpan\(CAP, /);
  assert.match(appSource, /setProperty\('--cap', \(100 \* CAP \/ SPAN\)\.toFixed\(3\) \+ '%'\)/);
  assert.ok(!/body\{[^}]*overflow-x:hidden/.test(css), 'the page does not hide sideways overflow');
});

test('equal bytes register row by row, and in each row from the edge inward', () => {
  const all = Array(64).fill(true);
  const wide = UI.comparatorPlan(all, 16);
  assert.equal(wide.length, 64);
  const at = (plan, cell) => plan.find((p) => p.cell === cell).delay;
  assert.deepEqual([at(wide, 15), at(wide, 14), at(wide, 0), at(wide, 31), at(wide, 63)], [0, 6, 90, 112, 336]);
  const narrow = UI.comparatorPlan(all, 8);
  const rowStarts = [0, 1, 2, 3, 4, 5, 6, 7].map((r) => at(narrow, r * 8 + 7));
  assert.deepEqual(rowStarts, [0, 55, 110, 165, 220, 275, 330, 385], 'with eight rows every row still starts after the one above');
  const some = all.map((v, i) => i !== 15 && i !== 20);
  const plan = UI.comparatorPlan(some, 16);
  assert.equal(plan.length, 62);
  assert.ok(!plan.some((p) => p.cell === 15 || p.cell === 20), 'a byte that differs never registers');
  assert.deepEqual(plan.map((p) => p.index), plan.map((p, i) => i));
});

test('a split-flap card turns with the site\'s own values, and a late frame cannot replay a cancelled run', () => {
  assert.match(appSource, /const half = FLIP \/ 2;/);
  assert.match(appSource, /\{ duration: half, easing: 'cubic-bezier\(\.55,0,\.9,\.55\)', fill: 'forwards' \}/);
  assert.match(appSource, /\{ duration: half \* 1\.2, easing: EASE_OUT, fill: 'forwards' \}/);
  const durations = [...appSource.matchAll(/duration: ([^,}]+)/g)].map((m) => m[1].trim());
  for (const d of durations) assert.match(d, /^(T\.\w+|total|half|half \* 1\.2|480|380|760)$/, `duration ${d}`);
  const curves = new Set([...appSource.matchAll(/cubic-bezier\([^)]*\)/g)].map((m) => m[0]));
  assert.deepEqual([...curves].sort(), ['cubic-bezier(.22,1,.36,1)', 'cubic-bezier(.45,0,.25,1)', 'cubic-bezier(.55,0,.9,.55)']);
  assert.match(appSource, /if \(a\.playState === 'idle'\) return;/, 'a run cancelled before its frame is not started again');
});

test('the board closes when the reader presses anywhere else, focused or not', () => {
  assert.match(appSource, /document\.addEventListener\('pointerdown', \(e\) => \{ if \(open && !host\.contains\(e\.target\)\) setOpen\(false\); \}\);/);
});

test('listing text and kind marks are as approved: nothing reworded or added in passing', () => {
  assert.ok(html.includes('<meta name="claude:search" content="An interactive science exhibit of WalletWall\'s public Quantum Lab research, in three rooms: run Grover\'s search on a simulated register and watch the state rotate, find the weakest link of a post-quantum authorization against classical and quantum attack costs, and see what checking post-quantum signatures costs in a simulated Ethereum virtual machine. Every figure opens its source and says what kind of figure it is. A cream, terracotta and charcoal research catalogue.">'), 'the listing description is the merged one');
  const eyebrow = /<p class="room-k">([^\n]*?)QL-02, a conditional resource model<\/p>/.exec(markup);
  assert.ok(eyebrow && !eyebrow[1].includes('class="tag'), 'no kind mark was added to the model\'s eyebrow');
});

test('the demonstration announces its sentence, not 128 hex pairs', () => {
  assert.match(markup, /<div class="demo-out" id="t-out"><\/div>/);
  assert.match(markup, /<p class="note" id="t-say" aria-live="polite"><\/p>/);
  const body = /async function demoRun\(\) \{([\s\S]*?)\n\}/.exec(appSource)[1];
  assert.match(body, /\$\('t-say'\)\.textContent = /);
});

test('small labels keep their contrast, and the model\'s stops stack before they can collide', () => {
  const small = /\.stop small\{([^}]*)\}/.exec(css)[1];
  assert.ok(!small.includes('opacity'), 'the stop\'s small label is not dimmed');
  const narrow = /@media \(max-width:1100px\)\{([\s\S]*?)\n\}/.exec(css)[1];
  assert.match(narrow, /\.controls--three\{grid-template-columns:minmax\(0,1fr\)\}/);
});

test('the ripple keeps off the seal, the figures and the registers', () => {
  const busy = /const BUSY = '([^']*)';/.exec(appSource)[1].split(',');
  for (const sel of ['.seal', '.hist', '.floor', '.readout', '.model-grid', '.fields', '.spine', '.plate', '.cmp', '.elev', '.gaswall', 'button', 'a'])
    assert.ok(busy.includes(sel), `the ripple may appear over ${sel}`);
});

test('the disclosure comes before every instrument plate in the page', () => {
  const notice = markup.indexOf('class="notice"');
  const firstPlate = markup.search(/class="plate\b/);
  assert.ok(notice > 0 && firstPlate > notice, 'the notice precedes the first plate');
  assert.ok(markup.indexOf('id="p-pick"') > notice && markup.indexOf('id="l-cmp"') > notice);
});

// ---- added during release verification: the page's scrollbar was still the browser's default ----
test('scrollbars follow the WalletWall site: narrow, a track the colour of its surface, a charcoal thumb, terracotta while engaged', () => {
  assert.match(css, /\*\{box-sizing:border-box;scrollbar-width:thin\}/);
  assert.match(css, /html\{[^}]*scrollbar-color:var\(--char\) var\(--paper\)/, 'the page scrollbar is charcoal on paper');
  assert.match(css, /\.scroll:hover,\.scroll:focus-visible\{scrollbar-color:var\(--terra\) var\(--paper\)\}/);
  assert.match(css, /\.lb-list\{[^}]*scrollbar-color:var\(--cream-3\) var\(--char\)/, 'a list on charcoal keeps a charcoal track');
  assert.match(css, /::-webkit-scrollbar\{width:8px;height:8px;background:var\(--paper\)\}/);
  assert.match(css, /::-webkit-scrollbar-thumb\{background:var\(--char\);border:2px solid var\(--paper\);border-radius:0\}/);
  assert.match(css, /::-webkit-scrollbar-thumb:hover,::-webkit-scrollbar-thumb:active\{background:var\(--terra\)\}/);
  assert.ok(!/html\{[^}]*scrollbar-width:none/.test(css) && !/body\{[^}]*overflow(-y)?:hidden/.test(css), 'the page scrollbar is never hidden');
});

// ---- public exhibit defect: the classical comparison showed "17 of 16" once Grover ran past N iterations ----
const QS = require('../src/qsim.js');
const SIZES = [...(/id="g-n">([\s\S]*?)<\/div>/.exec(markup) || ['', ''])[1].matchAll(/class="stop" data-n="(\d+)"/g)].map((m) => 2 ** Number(m[1]));

// The classical side of the comparison is search with the same oracle-query budget: one distinct random guess per
// oracle query actually spent, without replacement, so never more guesses than items.
const seqOf = (str) => str.split('').filter((c) => c === 'O' || c === 'D');
const repeat = (s, k) => Array(k).fill(s).join('');
const replay = (N, ops) => { let s = QS.grover.start(Math.log2(N), 1); for (const op of ops) s = op === 'O' ? QS.grover.oracle(s) : QS.grover.diffuse(s); return s; };
const close = (x, y) => Math.abs(x - y) < 1e-12;

test('the classical comparison is search at the same oracle-query budget, never more guesses than items, for q = 0, N-1, N, N+1 at every size', () => {
  assert.deepEqual(SIZES, [4, 8, 16], 'the bench offers 2, 3 and 4 qubits');
  for (const N of SIZES) {
    for (const q of [0, N - 1, N, N + 1]) {
      const g = UI.classicalGuesses(N, q);
      assert.equal(g.guesses, Math.min(q, N), `N=${N} q=${q}: guesses`);
      assert.equal(g.guesses / N, QS.grover.classical(N, q), `N=${N} q=${q}: the count and the simulator's chance agree`);
      assert.equal(g.capped, q > N, `N=${N} q=${q}: capped only past N`);
      const text = UI.classicalText(N, q, QS.grover.classical(N, q).toFixed(4));
      assert.ok(text.startsWith(q + (q === 1 ? ' query: ' : ' queries: ') + g.guesses + ' distinct ' + (g.guesses === 1 ? 'guess' : 'guesses') + ' of ' + N + ', without replacement,'), `N=${N} q=${q}: "${text}"`);
      assert.ok(!new RegExp('\\b' + (N + 1) + ' (distinct guesses )?of ' + N + '\\b').test(text), `N=${N} q=${q}: never more guesses than items`);
      assert.equal(/only \d+ items/.test(text), q > N, `N=${N} q=${q}: the cap is explained only when it applies`);
    }
  }
  assert.equal(UI.classicalText(16, 1, '0.0625'), '1 query: 1 distinct guess of 16, without replacement, finds it with chance 0.0625');
  assert.equal(UI.classicalText(16, 18, '1.0000'), '18 queries: 16 distinct guesses of 16, without replacement, find it with chance 1.0000 (there are only 16 items to guess)');
});

test('the account of a run: ordinary iterations, an iteration under way, and reset, at every size', () => {
  for (const N of SIZES) {
    const best = QS.grover.optimal(N);
    for (let k = 0; k <= N + 1; k++) {
      const ops = seqOf(repeat('OD', k)), a = UI.groverAccount(ops);
      assert.deepEqual(a, { oracle: k, diffusion: k, standard: true, iterations: k, underway: false }, `N=${N} (OD)^${k}`);
      assert.ok(close(QS.grover.success(replay(N, ops)), QS.grover.theory(N, k)), `N=${N} k=${k}: a standard run lies on the theoretical curve`);
      assert.equal(UI.iterationFigure(a), String(k));
      assert.equal(UI.operationsText(a), 'Operations: ' + k + ' oracle, ' + k + ' diffusion, in the standard order.');
    }
    for (const k of [0, 1, best, N + 1]) {
      const ops = seqOf(repeat('OD', k) + 'O'), a = UI.groverAccount(ops);
      assert.deepEqual(a, { oracle: k + 1, diffusion: k, standard: true, iterations: k, underway: true }, `N=${N} (OD)^${k} O`);
      assert.ok(close(QS.grover.success(replay(N, ops)), QS.grover.theory(N, k)), `N=${N}: an oracle leaves every chance where iteration ${k} left it`);
      assert.equal(UI.iterationFigure(a), String(k), 'the figure counts completed iterations only');
      assert.equal(UI.operationsText(a), 'Operations: ' + (k + 1) + ' oracle, ' + k + ' diffusion. Iteration ' + (k + 1) + ' is under way: its oracle has been applied, its diffusion not yet.');
    }
  }
  assert.deepEqual(UI.groverAccount([]), { oracle: 0, diffusion: 0, standard: true, iterations: 0, underway: false }, 'reset: an empty run');
});

test('repeated oracles, repeated diffusions and mixed orders are nonstandard: an em dash with its explanation, operations and queries counted', () => {
  for (const N of SIZES) {
    const cases = { OO: [2, 0], OOO: [3, 0], D: [0, 1], DD: [0, 2], OOD: [2, 1], ODD: [1, 2], DOD: [1, 2], ODOOD: [3, 2], OOOOD: [4, 1], ODODOO: [4, 2], ODODDD: [2, 4] };
    cases['O' + repeat('OD', N + 1)] = [N + 2, N + 1];
    for (const [str, [o, d]] of Object.entries(cases)) {
      const a = UI.groverAccount(seqOf(str));
      assert.deepEqual(a, { oracle: o, diffusion: d, standard: false, iterations: null, underway: false }, `N=${N} ${str}`);
      assert.equal(UI.iterationFigure(a), '\u2014', `${str}: an em dash, not a number`);
      assert.equal(UI.operationsText(a), 'Not a standard Grover run: these operations were not applied in the standard order (oracle, then diffusion), so they have no iteration count. Operations: ' + o + ' oracle, ' + d + ' diffusion.');
      assert.ok(UI.classicalText(N, a.oracle, '0').startsWith(o + (o === 1 ? ' query: ' : ' queries: ') + Math.min(o, N) + ' distinct'), `${str}: the classical budget is the ${o} queries spent`);
    }
    for (const pair of ['OO', 'DD']) {
      const s0 = replay(N, seqOf('ODOD')), s1 = replay(N, seqOf('ODOD' + pair));
      assert.ok(s0.a.every((x, i) => close(x, s1.a[i])), `N=${N}: ${pair} leaves the state exactly as it was, and the chance is the state's`);
    }
    const shot = seqOf('O' + repeat('OD', N + 1));   // one Oracle press, then Next iteration N+1 times
    assert.ok(close(QS.grover.success(replay(N, shot)), QS.grover.theory(N, N)), `N=${N}: that state is N standard iterations, not N+1`);
    assert.equal(UI.groverAccount(shot).iterations, null, 'and it is reported as no number of iterations');
  }
});

test('the curve marks a standard run at its last completed iteration and says so, and explains a run past its range or not standard', () => {
  for (const N of SIZES) {
    const K = 2 * QS.grover.optimal(N) + 2;
    const acc = (str) => UI.groverAccount(seqOf(str));
    assert.equal(UI.curveText(acc('OD'), K), 'The dashed line marks this run: 1 standard iteration completed.');
    assert.equal(UI.curveText(acc('ODOD'), K), 'The dashed line marks this run: 2 standard iterations completed.');
    assert.equal(UI.curveText(acc('ODODO'), K), 'The dashed line marks iteration 2, the last completed standard iteration. Iteration 3 is under way, so the line does not show the current state.');
    assert.equal(UI.curveText(acc(repeat('OD', K + 1)), K), 'This run has completed ' + (K + 1) + ' standard iterations, past the plotted range of 0 to ' + K + ', so it has no line here.');
    assert.equal(UI.curveText(acc(repeat('OD', K + 1) + 'O'), K), 'This run has completed ' + (K + 1) + ' standard iterations, past the plotted range of 0 to ' + K + ', so it has no line here. Iteration ' + (K + 2) + ' is under way.');
    assert.equal(UI.curveText(acc('OOD'), K), 'This run is not a standard sequence, so it has no place on this curve, which shows standard iterations only.');
    assert.equal(UI.curveMark(acc('ODODO'), K), 2, 'under way: the line stays at the last completed iteration');
    assert.equal(UI.curveMark(acc(repeat('OD', K)), K), K);
    assert.equal(UI.curveMark(acc(repeat('OD', K + 1)), K), null, 'past the range: no line');
    assert.equal(UI.curveMark(acc('OOD'), K), null, 'not standard: no line');
  }
});

test('the narration says what each turn did to the chance, and never assumes it moved toward "marked"', () => {
  assert.equal(UI.turnText(0.25, 0.9), ' Two mirrors make one turn, which raised the chance.');
  assert.equal(UI.turnText(0.9, 0.25), ' Two mirrors make one turn, which lowered the chance.');
  assert.equal(UI.turnText(0.0625, 0.0625), ' Two mirrors make one turn, which left the chance unchanged.');
  for (const N of SIZES) {
    const best = QS.grover.optimal(N);
    let lowered = false, raisedPastBest = false;
    for (let k = 1; k <= N + 1; k++) {
      const before = QS.grover.theory(N, k - 1), after = QS.grover.theory(N, k), t = UI.turnText(before, after);
      assert.equal(/raised/.test(t), after > before + 5e-5, `N=${N} k=${k}: "${t}"`);
      if (k > best && /lowered/.test(t)) lowered = true;
      if (k > best && /raised/.test(t)) raisedPastBest = true;
    }
    assert.ok(lowered, `N=${N}: overshoot lowers the chance, and the narration says so`);
    assert.ok(raisedPastBest, `N=${N}: past the best count the chance also rises again, so it cannot be said always to fall`);
  }
  const fromOOOO = QS.grover.success(replay(16, seqOf('OOOO'))), fromOOOOD = QS.grover.success(replay(16, seqOf('OOOOD')));
  assert.equal(UI.turnText(fromOOOO, fromOOOOD), ' Two mirrors make one turn, which left the chance unchanged.', 'a nonstandard pair is described by what it did');
  assert.ok(!/Two mirrors make one turn toward/.test(appSource) && !/so the chance falls/.test(appSource), 'no unconditional claims in the narration');
  assert.ok(!/Two mirrors make one turn toward/.test(markup), 'nor in the caption');
  assert.match(markup, /always by the same angle and in the same direction/);
});

test('the bench shows the account: figure, operations line, query budget, curve note, and the chance from the simulated state', () => {
  assert.match(markup, /<div><dt>Standard iterations completed<\/dt><dd class="big" id="g-k"><\/dd><dd class="note" id="g-ops"><\/dd><\/div>/);
  assert.match(markup, /<div><dt>Classical search at the same oracle-query budget<\/dt><dd id="g-cl"><\/dd><\/div>/);
  assert.match(markup, /<svg class="curve" id="g-curve" role="img" aria-labelledby="g-curve-t" aria-describedby="g-cnote">/);
  assert.match(markup, /<\/svg>\s*<p class="note" id="g-cnote"><\/p>/);
  assert.match(css, /\.plate \.note[,{]/, 'notes on the charcoal plate are set in the plate\'s light text colour');
  assert.match(appSource, /const a = LXUI\.groverAccount\(G\.ops\);/);
  assert.match(appSource, /put\(\$\('g-k'\), LXUI\.iterationFigure\(a\), LXUI\.iterationFigure\(a\)\);/);
  assert.match(appSource, /\$\('g-ops'\)\.textContent = LXUI\.operationsText\(a\);/);
  assert.match(appSource, /\$\('g-cl'\)\.textContent = LXUI\.classicalText\(N, a\.oracle, f4\(QSim\.grover\.classical\(N, a\.oracle\)\)\);/);
  assert.match(appSource, /const p = QSim\.grover\.success\(s\);/, 'the chance shown is the simulated state\'s');
  assert.match(appSource, /const mark = LXUI\.curveMark\(a, K\);/);
  assert.match(appSource, /\$\('g-cnote'\)\.textContent = LXUI\.curveText\(a, K\);/);
  assert.ok(!/function iterations\(\)|function clean\(\)/.test(appSource), 'the pair count is gone');
  // the explanation belongs to the press as a whole: a Next iteration can leave the order at its oracle half, and the
  // message of that half is replaced by its diffusion half at once, so the sentence goes in the press's last message
  assert.match(appSource, /const was = LXUI\.groverAccount\(G\.ops\);/);
  assert.match(appSource, /if \(last && was\.standard && !a\.standard\) msg \+= /);
  assert.match(appSource, /apply\('O', false\);\n    later\(T\.settle \+ T\.hold, \(\) => \{ apply\('D', true\); G\.busy = false; \}\);/);
  assert.match(appSource, /\} else apply\(kind, true\);/);
  assert.match(appSource, /if \(a\.standard && !a\.underway && a\.iterations > best\) msg \+= /);
  assert.match(appSource, /\$\('g-oracle'\)\.addEventListener\('click', \(\) => gAct\('O'\)\);/, 'Oracle stays unrestricted');
  assert.match(appSource, /\$\('g-diffuse'\)\.addEventListener\('click', \(\) => gAct\('D'\)\);/, 'Diffusion stays unrestricted');
  assert.match(appSource, /\$\('g-reset'\)\.addEventListener\('click', \(\) => \{ if \(!G\.busy\) gStart\(G\.n, G\.s\.marked, \[\]\); \}\);/, 'Reset starts an empty, standard run');
  assert.equal(QS.grover.classical(16, 17), 1, 'the simulator is unchanged');
});
