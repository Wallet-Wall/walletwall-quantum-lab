/* LXUI: the logic of the exhibit's interactions, kept apart from the page so that node tests can exercise it.
   Pure functions only: no DOM, no clock, no network; randomness is passed in. Loaded by the page and by
   explore/test/ui.test.mjs, as qsim.js is. The timings are WalletWall's motion tokens: a piece is held 140 ms out
   of register and settles in 280 ms, 112 ms after its neighbour, the outer piece first; a set of data-keyed
   pieces follows at 55 ms, capped at 500 ms; a split-flap card falls in 85 ms and lands in 102 ms (170 ms halved,
   the landing a fifth longer), as on the WalletWall site. */
var LXUI = (function () {
  'use strict';
  var T = { hold: 140, settle: 280, fast: 140, brick: 112, set: 55, setCap: 500, flip: 170 };

  function motionAllowed(o) { return !o.reduced && !o.hidden && !!o.canAnimate; }

  /* When each of `count` pieces starts to register. With outerFirst the last piece (the one nearest the edge
     its course runs to) starts at once and the others follow inward. */
  function registrationPlan(count, o) {
    var out = [];
    for (var i = 0; i < count; i++) out.push({ index: i, delay: Math.min((o.outerFirst ? count - 1 - i : i) * o.per, o.cap) });
    return out;
  }

  /* The cards a value turns through: the old value, three with the new value's digits shuffled, the new value.
     A value with no digits turns once; an unchanged value does not turn. */
  function flapFaces(from, to, random) {
    if (from === to) return [];
    var faces = [from];
    if (/\d/.test(to)) for (var i = 0; i < 3; i++) faces.push(to.replace(/\d/g, function () { return String(Math.floor(random() * 10)); }));
    faces.push(to);
    return faces;
  }

  var HEX512 = /^[0-9a-f]{128}$/;
  /* Byte-by-byte comparison of two SHA-512 digests in lower-case hex. Agreement means all 64 bytes are equal. */
  function compareDigests(recordHex, computedHex) {
    if (!HEX512.test(String(recordHex)) || !HEX512.test(String(computedHex))) throw new RangeError('a SHA-512 digest is 128 lower-case hex characters');
    var bytes = [], equal = 0;
    for (var i = 0; i < 64; i++) {
      var r = recordHex.substr(i * 2, 2), c = computedHex.substr(i * 2, 2);
      if (r === c) equal++;
      bytes.push({ record: r, computed: c, equal: r === c });
    }
    return { bytes: bytes, equal: equal, agree: equal === 64 };
  }

  /* The words of a result. The digest travels inside the same page as the data, so agreement is agreement with
     that embedded commitment and nothing more. */
  function verdictText(state, detail) {
    if (state === 'agree') return 'The two agree: 64 of 64 bytes. The data this page carries hashes to the digest embedded in this page. Both travel in the same page, so this is agreement with that embedded commitment and nothing more: it does not show who built the page, that nothing was changed after it was built, that this is the latest version, or that the research is correct. For an independent check, compare the digest with exhibit-data.json in explore/dist/SHA512SUMS from a copy of the repository you trust.';
    if (state === 'differ') return 'The two differ: ' + (64 - detail.equal) + ' of the 64 bytes. The data this page carries does not hash to the digest embedded in this page; do not rely on its figures.';
    if (state === 'unavailable') return 'Your browser did not compute the digest here (' + detail.name + '), so nothing was compared. The embedded digest can be checked with sha512sum on exhibit-data.json.';
    throw new RangeError('unknown result state');
  }

  /* A copy of `text` with exactly one character changed, in the middle. For the demonstration only. */
  function alterCopy(text) {
    var at = Math.floor(text.length / 2);
    return { text: text.slice(0, at) + (text.charAt(at) === '0' ? '1' : '0') + text.slice(at + 1), at: at };
  }

  /* The select-only combobox: what a key does to { open, sel, act, count }. `commit` means the active option
     becomes the selection; `handled` means the key's default action is to be prevented. */
  function comboReduce(s, k) {
    var key = k.key, last = s.count - 1;
    var st = function (open, sel, act) { return { open: open, sel: sel, act: act, count: s.count }; };
    var res = function (state, commit, handled) { return { state: state, commit: commit, handled: handled }; };
    if (!s.open) {
      if (key === 'ArrowDown' || key === 'ArrowUp' || key === 'Enter' || key === ' ') return res(st(true, s.sel, s.sel), false, true);
      if (key === 'Home') return res(st(true, s.sel, 0), false, true);
      if (key === 'End') return res(st(true, s.sel, last), false, true);
      return res(s, false, false);
    }
    if (key === 'ArrowDown') return res(st(true, s.sel, Math.min(last, s.act + 1)), false, true);
    if (key === 'ArrowUp') return k.altKey ? res(st(false, s.act, s.act), true, true) : res(st(true, s.sel, Math.max(0, s.act - 1)), false, true);
    if (key === 'Home') return res(st(true, s.sel, 0), false, true);
    if (key === 'End') return res(st(true, s.sel, last), false, true);
    if (key === 'Enter' || key === ' ') return res(st(false, s.act, s.act), true, true);
    if (key === 'Escape') return res(st(false, s.sel, s.sel), false, true);
    if (key === 'Tab') return res(st(false, s.act, s.act), true, false);
    return res(s, false, false);
  }

  /* Type-ahead: the first option whose name starts with what was typed, or -1. */
  function comboType(names, typed) {
    var t = String(typed).toLowerCase();
    for (var i = 0; i < names.length; i++) if (names[i].toLowerCase().indexOf(t) === 0) return i;
    return -1;
  }

  /* The length a course must show so that every piece laid on it ends inside it: the cap, or the far end of the
     longest piece, whichever is greater. */
  function courseSpan(cap, edges) { return Math.max.apply(null, [cap].concat(edges)); }

  /* When each equal byte of the comparator registers. Rows start one after another (at the brick stagger, or at
     the set stagger when there are more than five rows, so that every row still starts after the one above), and
     in each row the brick nearest the edge goes first. A byte that differs is not in the plan. */
  function comparatorPlan(equal, perRow) {
    var rows = Math.ceil(equal.length / perRow), rowPer = rows > 5 ? T.set : T.brick;
    var inRow = registrationPlan(perRow, { per: 6, cap: 96, outerFirst: true }), out = [];
    for (var i = 0; i < equal.length; i++) if (equal[i]) out.push({ index: out.length, cell: i, delay: Math.floor(i / perRow) * rowPer + inRow[i % perRow].delay });
    return out;
  }

  /* The classical comparison beside Grover's search is search at the same oracle-query budget: one distinct random
     guess, checked with one query to the same oracle, for every oracle the run has actually applied, without
     replacement. There are only N items, so past N queries there are no more distinct guesses to make: the count
     stops at N while the run goes on. The chance itself is the simulator's, QSim.grover.classical. */
  function classicalGuesses(N, q) { return { guesses: Math.min(q, N), capped: q > N }; }
  function classicalText(N, q, chance) {
    var g = classicalGuesses(N, q);
    return q + (q === 1 ? ' query: ' : ' queries: ') + g.guesses + ' distinct ' + (g.guesses === 1 ? 'guess' : 'guesses') + ' of ' + N +
      ', without replacement, ' + (g.guesses === 1 ? 'finds' : 'find') + ' it with chance ' + chance + (g.capped ? ' (there are only ' + N + ' items to guess)' : '');
  }

  /* What the bench's list of operations amounts to. A standard sequence is Grover's algorithm as written: an oracle
     first, then strictly alternating diffusion and oracle; it may end in an oracle, the next iteration under way.
     Anything else is nonstandard and has no iteration count, even where it leaves the same state as a standard run:
     the sequence is reported as it was applied, never reduced. Every oracle is one query spent. */
  function groverAccount(ops) {
    var oracle = 0, standard = true;
    for (var i = 0; i < ops.length; i++) { if (ops[i] === 'O') oracle++; if (ops[i] !== (i % 2 ? 'D' : 'O')) standard = false; }
    return { oracle: oracle, diffusion: ops.length - oracle, standard: standard,
      iterations: standard ? Math.floor(ops.length / 2) : null, underway: standard && ops.length % 2 === 1 };
  }
  function iterationFigure(a) { return a.standard ? String(a.iterations) : '\u2014'; }
  function operationsText(a) {
    var ops = 'Operations: ' + a.oracle + ' oracle, ' + a.diffusion + ' diffusion';
    if (!a.standard) return 'Not a standard Grover run: these operations were not applied in the standard order (oracle, then diffusion), so they have no iteration count. ' + ops + '.';
    if (a.underway) return ops + '. Iteration ' + (a.iterations + 1) + ' is under way: its oracle has been applied, its diffusion not yet.';
    return ops + ', in the standard order.';
  }
  /* The curve is the chance after each number of standard iterations, from 0 to K. Its line marks a standard run at
     its last completed iteration, and only inside that range. */
  function curveMark(a, K) { return a.standard && a.iterations <= K ? a.iterations : null; }
  function curveText(a, K) {
    if (!a.standard) return 'This run is not a standard sequence, so it has no place on this curve, which shows standard iterations only.';
    var k = a.iterations, next = a.underway ? ' Iteration ' + (k + 1) + ' is under way.' : '';
    if (k > K) return 'This run has completed ' + k + ' standard iterations, past the plotted range of 0 to ' + K + ', so it has no line here.' + next;
    if (a.underway) return 'The dashed line marks iteration ' + k + ', the last completed standard iteration. Iteration ' + (k + 1) + ' is under way, so the line does not show the current state.';
    return 'The dashed line marks this run: ' + k + ' standard ' + (k === 1 ? 'iteration' : 'iterations') + ' completed.';
  }
  /* An oracle then a diffusion is one turn of the arrow, by the same angle and in the same direction every time.
     Whether a turn brings the arrow closer to "marked" depends on where the arrow was, so the narration reports what
     the chance did, from the simulated state. */
  function turnText(pBefore, pAfter) {
    var d = pAfter - pBefore;
    return ' Two mirrors make one turn, which ' + (d > 5e-5 ? 'raised the chance' : d < -5e-5 ? 'lowered the chance' : 'left the chance unchanged') + '.';
  }

  return { T: T, classicalGuesses: classicalGuesses, classicalText: classicalText, groverAccount: groverAccount, iterationFigure: iterationFigure,
    operationsText: operationsText, curveMark: curveMark, curveText: curveText, turnText: turnText, courseSpan: courseSpan, comparatorPlan: comparatorPlan, motionAllowed: motionAllowed, registrationPlan: registrationPlan, flapFaces: flapFaces, compareDigests: compareDigests,
    verdictText: verdictText, alterCopy: alterCopy, comboReduce: comboReduce, comboType: comboType };
})();

if (typeof document !== 'undefined') (function () {
'use strict';
/* The exhibit's behaviour. Every value shown comes from the data bundle this page carries
   (D, checked at build time against the lab's files) or from exact arithmetic in QSim.
   Motion answers the reader's own actions only, with the WalletWall tokens: a brick goes to its
   place in whole units, held then settled, the outer one first, and nothing overshoots. Under
   prefers-reduced-motion everything arrives at rest. Nothing here touches the network. */
const D = JSON.parse(document.getElementById('exhibit-data').textContent);
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const reduce = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
const T = LXUI.T;
const TRAVEL = 'cubic-bezier(.45,0,.25,1)';
const EASE_OUT = 'cubic-bezier(.22,1,.36,1)';
const STAGGER = T.set;
const motion = () => LXUI.motionAllowed({ reduced: reduce.matches, hidden: document.hidden, canAnimate: typeof Element.prototype.animate === 'function' });
const CLS = {};
D.classes.forEach((c) => { CLS[c.id] = c; });
const tag = (cls) => '<span class="tag ' + cls + '">' + esc(CLS[cls].word) + '</span>';
const fig = (id) => { const f = D.figures[id]; return f ? '<button type="button" class="fig" data-fig="' + id + '">' + esc(f.display) + '</button>' : ''; };
const dsv = (id, ptr, text) => '<button type="button" class="fig" data-ds="' + id + '" data-ptr="' + esc(ptr) + '">' + esc(text) + '</button>';
const blob = (file, line) => 'https://github.com/' + D.research.repository + '/blob/' + D.research.commit + '/' + file + (line ? '#L' + String(line).replace('-', '-L') : '');
const group = (s) => String(s).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const f4 = (x) => (Math.abs(x) < 5e-5 ? 0 : x).toFixed(4);
const later = (ms, fn) => (reduce.matches ? fn() : setTimeout(fn, ms));
function resolve(doc, ptr) {
  let cur = doc;
  ptr.split('/').slice(1).forEach((k) => { cur = cur == null ? undefined : cur[k.replace(/~1/g, '/').replace(/~0/g, '~')]; });
  return cur;
}

/* ------------------------------------------------------------ provenance dialog */
const dlg = $('prov');
let back = null;
function openDlg() {
  back = document.activeElement;
  if (typeof dlg.showModal === 'function') { if (!dlg.open) dlg.showModal(); } else dlg.setAttribute('open', '');
  $('prov-x').focus();
}
function closeDlg() { if (typeof dlg.close === 'function') dlg.close(); else { dlg.removeAttribute('open'); if (back) back.focus(); } }
dlg.addEventListener('close', () => { if (back && back.focus) back.focus(); });
dlg.addEventListener('click', (e) => { if (e.target === dlg) closeDlg(); });
$('prov-x').addEventListener('click', closeDlg);
function pkgRow(dir) {
  const p = D.packages[dir];
  return p ? ['Evidence package', '<code>' + esc(dir) + '</code> (' + esc(p.research) + ')<br><span class="note">manifest identity, SHA-512:</span> <code>' + esc(p.identity) + '</code>'] : null;
}
function fill(v, meaning, rows, quote, caveat) {
  $('prov-v').textContent = v;
  $('prov-m').textContent = meaning;
  $('prov-dl').innerHTML = rows.filter(Boolean).map((r) => '<dt>' + r[0] + '</dt><dd>' + r[1] + '</dd>').join('');
  const q = $('prov-q');
  q.hidden = !quote;
  q.textContent = quote || '';
  $('prov-c').textContent = caveat ? 'Caveat: ' + caveat : '';
  openDlg();
}
function showFig(id) {
  const f = D.figures[id];
  if (!f) return;
  const ptr = f.pointer !== undefined;
  fill(f.display + (f.unit ? ' ' + f.unit : ''), f.meaning, [
    ['Kind', tag(f.class) + ' <span class="note">' + esc(CLS[f.class].meaning) + '</span>'],
    ['Source says', esc(f.labLabel)],
    ['Source', '<a href="' + esc(blob(f.file, f.line)) + '">' + esc(f.file) + (f.line ? ':' + esc(f.line) : '') + '</a>'],
    ptr ? ['Pointer', '<code>' + esc(f.pointer) + '</code>'] : null,
    ptr ? ['Raw value', '<code>' + esc(f.raw) + '</code>, shown as <code>' + esc(f.form) + '</code>'] : null,
    f.package ? pkgRow(f.package) : null
  ], ptr ? '' : f.quote, f.caveat);
}
function showDs(id, ptr, text) {
  const d = D.datasets[id];
  if (!d) return;
  const raw = resolve(d.data, ptr);
  const kinds = D.datasets['ql02-kinds'] && id === 'ql02-rows' ? D.datasets['ql02-kinds'].data[ptr.split('/').pop()] : '';
  fill(text, d.meaning, [
    ['Kind', tag(d.class) + ' <span class="note">' + esc(CLS[d.class].meaning) + '</span>'],
    ['Source says', esc(kinds || d.labLabel)],
    ['Source', '<a href="' + esc(blob(d.file)) + '">' + esc(d.file) + '</a>'],
    ['Pointer', '<code>' + esc(d.pointer + ptr) + '</code>'],
    ['Raw value', '<code>' + esc(typeof raw === 'string' ? raw : JSON.stringify(raw)) + '</code>'],
    d.package ? pkgRow(d.package) : null
  ], '', '');
}
function showQuote(id) {
  const q = D.quotes[id];
  if (!q) return;
  fill('The lab\'s words', 'Quoted verbatim; checked against the cited line when the page was built.', [
    ['Source', '<a href="' + esc(blob(q.file, q.line)) + '">' + esc(q.file) + ':' + esc(q.line) + '</a>'],
    q.package ? pkgRow(q.package) : null
  ], q.quote, '');
}
document.addEventListener('click', (e) => {
  const a = e.target.closest ? e.target.closest('[data-fig],[data-ds],[data-q]') : null;
  if (!a) return;
  e.preventDefault();
  if (a.dataset.fig) showFig(a.dataset.fig); else if (a.dataset.q) showQuote(a.dataset.q); else showDs(a.dataset.ds, a.dataset.ptr, a.dataset.v || a.textContent);
});

/* ------------------------------------------------------------ split-flap cards: a produced value turns over
   The value is written to the page first; the rig is a temporary overlay whose faces are drawn from a data
   attribute, so it never adds text to the document and is gone when its last card lands. */
const FLIP = T.flip;
function flapHalf(cls) {
  const h = document.createElement('span');
  h.className = 'flap-h ' + cls;
  const c = document.createElement('span');
  c.className = 'flap-c';
  h.appendChild(c);
  return h;
}
function flapPaint(h, face) { h.style.background = face.bg; h.style.color = face.fg; h.firstChild.dataset.t = face.text; }
function flap(layer, faces, o) {
  const rig = document.createElement('span');
  rig.className = 'flap';
  const ts = flapHalf('flap-t'), bs = flapHalf('flap-b'), tf = flapHalf('flap-t flap-f'), bf = flapHalf('flap-b flap-f');
  const seam = document.createElement('span');
  seam.className = 'flap-seam';
  [ts, bs, tf, bf].forEach((h) => { Object.assign(h.firstChild.style, o.font); rig.appendChild(h); });
  rig.appendChild(seam);
  layer.appendChild(rig);
  flapPaint(ts, faces[0]); flapPaint(bs, faces[0]);
  tf.style.visibility = 'hidden'; bf.style.visibility = 'hidden';
  let i = 0;
  const half = FLIP / 2;
  const step = () => {
    if (!rig.isConnected || i >= faces.length - 1) { if (o.done) o.done(); return; }
    const cur = faces[i], next = faces[i + 1];
    i += 1;
    rig.classList.add('is-turning');
    flapPaint(ts, next); flapPaint(bs, cur); flapPaint(tf, cur); flapPaint(bf, next);
    tf.style.visibility = 'visible';
    const a = tf.animate([{ transform: 'rotateX(0deg)', filter: 'brightness(1)' }, { transform: 'rotateX(-90deg)', filter: 'brightness(.6)' }], { duration: half, easing: 'cubic-bezier(.55,0,.9,.55)', fill: 'forwards' });
    a.onfinish = () => {
      tf.style.visibility = 'hidden';
      a.cancel();
      bf.style.visibility = 'visible';
      const b = bf.animate([{ transform: 'rotateX(90deg)', filter: 'brightness(.6)' }, { transform: 'rotateX(0deg)', filter: 'brightness(1)' }], { duration: half * 1.2, easing: EASE_OUT, fill: 'forwards' });
      b.onfinish = () => { flapPaint(bs, next); bf.style.visibility = 'hidden'; b.cancel(); step(); };
    };
  };
  setTimeout(step, o.delay || 0);
}
/* Put a value on the page. If it replaces another and the reader allows motion, a card turns from the old to the new. */
function put(el, html, text, o) {
  o = o || {};
  text = String(text);
  const prev = el.dataset.v;
  el.dataset.v = text;
  el.innerHTML = '<span class="fv">' + html + '</span>';
  if (prev === undefined || prev === text || !motion()) return;
  const box = el.firstChild;
  const cs = getComputedStyle(box);
  const v = (name) => cs.getPropertyValue(name).trim();
  const rest = { bg: v('--flap-bg'), fg: v('--flap-fg') }, card = { bg: v('--flap-card-bg'), fg: v('--flap-card-fg') };
  const words = LXUI.flapFaces(prev, text, Math.random);
  const faces = words.map((w, n) => Object.assign({ text: w }, n === 0 || n === words.length - 1 ? rest : card));
  const layer = document.createElement('span');
  layer.className = 'flap-layer';
  layer.setAttribute('aria-hidden', 'true');
  box.appendChild(layer);
  flap(layer, faces, { delay: o.delay || 0, font: { fontSize: cs.fontSize, fontWeight: cs.fontWeight, fontFamily: cs.fontFamily, letterSpacing: cs.letterSpacing }, done: () => layer.remove() });
}

/* ------------------------------------------------------------ registration: bricks go to their place in step
   The pieces are already in their final place in the page. For a beat each is shown one course out of register
   (held), then travels the whole course and stops (settled), one after another. Never under reduced motion. */
function register(els, dy, plan) {
  els.forEach((el) => el.getAnimations().forEach((a) => a.cancel()));
  if (!motion() || !els.length) return;
  const total = T.hold + T.settle;
  const runs = plan.map((p) => {
    const a = els[p.index].animate([{ transform: 'translateY(' + dy + 'px)' }, { transform: 'translateY(' + dy + 'px)', offset: T.hold / total, easing: TRAVEL }, { transform: 'translateY(0)' }], { duration: total, delay: p.delay, fill: 'backwards' });
    a.pause();
    return a;
  });
  /* Each run is created paused, out of register, and starts on a painted frame at an explicit time, so a long
     task cannot make it begin part-way through. A run that no frame starts in time goes to rest. */
  let started = false;
  requestAnimationFrame(() => {
    started = true;
    const now = document.timeline.currentTime;
    runs.forEach((a) => {
      if (a.playState === 'idle') return;   // cancelled before its frame came: it stays at rest
      a.play();
      if (now !== null) a.startTime = now;
    });
  });
  setTimeout(() => { if (!started) runs.forEach((a) => a.cancel()); }, 250);
}

/* ------------------------------------------------------------ stops on a rule: a brick marks the chosen one */
function stops(track, onPick) {
  const list = () => Array.from(track.querySelectorAll('.stop'));
  let brick = track.querySelector('.stops-brick');
  if (!brick) { brick = document.createElement('i'); brick.className = 'stops-brick'; brick.setAttribute('aria-hidden', 'true'); track.appendChild(brick); }
  function place(travel) {
    const l = list();
    const i = l.findIndex((b) => b.getAttribute('aria-pressed') === 'true');
    const prev = track.dataset.i === undefined ? -1 : Number(track.dataset.i);
    track.dataset.i = String(i);
    track.style.setProperty('--n', String(l.length));
    track.style.setProperty('--i', String(Math.max(0, i)));
    if (travel && motion() && prev >= 0 && i >= 0 && prev !== i) {
      const dx = (prev - i) * (track.clientWidth / l.length);
      brick.animate([{ transform: 'translateX(' + dx.toFixed(1) + 'px)' }, { transform: 'translateX(0)' }], { duration: T.settle, easing: TRAVEL });
    }
  }
  track.addEventListener('click', (e) => {
    const b = e.target.closest('.stop');
    if (!b || b.getAttribute('aria-pressed') === 'true') return;
    if (onPick(b) === false) return;
    list().forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    place(true);
  });
  place(false);
  return { place: place };
}

/* ------------------------------------------------------------ a board of options: a select-only combobox */
function board(host, label, items, start, onPick) {
  const id = host.id;
  const head = '<li class="lb-head" role="presentation" aria-hidden="true">' + items.head.map((h) => '<span>' + esc(h) + '</span>').join('') + '</li>';
  host.innerHTML = '<div class="lb"><span class="lb-l" id="' + id + '-l">' + esc(label) + '</span>' +
    '<button type="button" class="lb-btn" id="' + id + '-b" role="combobox" aria-haspopup="listbox" aria-expanded="false" aria-controls="' + id + '-u" aria-labelledby="' + id + '-l ' + id + '-v"><span class="lb-v" id="' + id + '-v"></span><svg class="lb-caret" viewBox="0 0 12 8" aria-hidden="true" focusable="false"><path d="M1 1.5 6 6.5 11 1.5" fill="none" stroke="currentColor" stroke-width="1.5"/></svg></button>' +
    '<ul class="lb-list" role="listbox" id="' + id + '-u" aria-labelledby="' + id + '-l" tabindex="-1" hidden>' + head + '</ul></div>';
  const btn = $(id + '-b'), list = $(id + '-u'), val = $(id + '-v');
  let sel = start, act = start, open = false, typed = '', typedAt = 0;
  function paint() {
    list.querySelectorAll('.lb-opt').forEach((li) => li.remove());
    for (let i = 0; i < items.count; i++) {
      const li = document.createElement('li');
      li.className = 'lb-opt' + (i === act ? ' is-active' : '');
      li.id = id + '-o' + i;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', String(i === sel));
      li.dataset.i = String(i);
      li.innerHTML = items.row(i).map((c, k) => '<span class="lb-c' + k + '">' + esc(c) + '</span>').join('');
      list.appendChild(li);
    }
    val.textContent = items.name(sel);
    if (open) btn.setAttribute('aria-activedescendant', id + '-o' + act); else btn.removeAttribute('aria-activedescendant');
  }
  const show = () => { const li = $(id + '-o' + act); if (li && li.scrollIntoView) li.scrollIntoView({ block: 'nearest' }); };
  function setOpen(v) {
    open = v;
    list.hidden = !v;
    btn.setAttribute('aria-expanded', String(v));
    if (v) act = sel;
    paint();
    if (v) show();
  }
  function choose(i) { sel = i; setOpen(false); onPick(i); }
  function move(to) { act = Math.max(0, Math.min(items.count - 1, to)); paint(); show(); }
  btn.addEventListener('click', () => setOpen(!open));
  btn.addEventListener('keydown', (e) => {
    const r = LXUI.comboReduce({ open: open, sel: sel, act: act, count: items.count }, e);
    if (r.handled) e.preventDefault();
    if (r.handled && e.key === 'Escape') e.stopPropagation();
    if (r.commit) { choose(r.state.act); return; }
    if (r.state.open !== open) { setOpen(r.state.open); if (r.state.open && r.state.act !== act) move(r.state.act); return; }
    if (r.state.act !== act) { move(r.state.act); return; }
    if (r.handled || e.key.length !== 1 || !/\S/.test(e.key)) return;
    const now = Date.now();
    typed = now - typedAt > 600 ? e.key.toLowerCase() : typed + e.key.toLowerCase();
    typedAt = now;
    const names = [];
    for (let i = 0; i < items.count; i++) names.push(items.name(i));
    const hit = LXUI.comboType(names, typed);
    if (hit >= 0) { if (!open) setOpen(true); move(hit); }
  });
  list.addEventListener('mousedown', (e) => e.preventDefault());   // focus stays on the combobox
  list.addEventListener('click', (e) => { const li = e.target.closest('.lb-opt'); if (li) choose(Number(li.dataset.i)); });
  list.addEventListener('mousemove', (e) => {
    const li = e.target.closest('.lb-opt');
    if (!li || Number(li.dataset.i) === act) return;
    act = Number(li.dataset.i);
    list.querySelectorAll('.lb-opt').forEach((x) => x.classList.toggle('is-active', x === li));
    btn.setAttribute('aria-activedescendant', li.id);
  });
  btn.addEventListener('blur', () => { if (open) setOpen(false); });
  /* A press anywhere else closes the list, also where a click does not focus a button (Safari). */
  document.addEventListener('pointerdown', (e) => { if (open && !host.contains(e.target)) setOpen(false); });
  paint();
  return { refresh: paint };
}

/* ------------------------------------------------------------ the bench: Grover */
const G = { n: 4, s: null, ops: [], busy: false };
const amps = $('g-amps');
const bits = (i, n) => i.toString(2).padStart(n, '0');
const labMarked = (n) => parseInt(D.figures['ql01-g' + n + '-marked'].display, 2);
let gStops = null;
function gStart(n, marked, ops) {
  G.n = n;
  G.s = QSim.grover.start(n, marked);
  G.ops = [];
  (ops || []).forEach((op) => { G.s = op === 'O' ? QSim.grover.oracle(G.s) : QSim.grover.diffuse(G.s); G.ops.push(op); });
  const N = Math.pow(2, n);
  amps.dataset.n = String(n);
  let html = '<div class="axis"><span>0</span></div><div class="mean" id="g-mean"><span>mean</span></div>';
  for (let i = 0; i < N; i++) {
    const m = i === marked;
    html += '<button type="button" class="col' + (m ? ' marked' : '') + '" data-i="' + i + '" tabindex="' + (m ? 0 : -1) + '" aria-pressed="' + m + '" aria-label="Item ' + bits(i, n) + (m ? ', marked' : '') + '"><span class="well"><span class="bar"></span></span><span class="lbl">' + bits(i, n) + '</span></button>';
  }
  amps.innerHTML = html;
  G.prev = undefined;
  $('g-what').textContent = (ops && ops.length) ? 'One iteration has run: the marked answer has grown. Press Next iteration.' : 'Every answer is equally likely. Marked item: ' + bits(marked, n) + '.';
  $('g-n').querySelectorAll('.stop').forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.n) === n)));
  if (gStops) gStops.place(true);
  delete $('g-k').dataset.v;
  delete $('g-p').dataset.v;
  gHist();
  gDraw(true);
  gRot();
}
function gAngle(s) {
  const m = s.marked;
  const other = m === 0 ? 1 : 0;
  return Math.atan2(s.a[m], s.a[other] * Math.sqrt(s.N - 1));
}
function gRot(prev) {
  const svg = $('g-rot');
  const N = G.s.N;
  const th = Math.asin(1 / Math.sqrt(N));
  const c = 120, r = 92;
  const deg = (x) => (x * 180) / Math.PI;
  const end = (a) => [(c + r * Math.cos(a)).toFixed(1), (c - r * Math.sin(a)).toFixed(1)];
  const [sx, sy] = end(th);
  const phi = gAngle(G.s);
  if (!svg.querySelector('.vec') || svg.dataset.n !== String(N)) {
    svg.dataset.n = String(N);
    svg.innerHTML = '<title id="g-rot-t">The state as an arrow between all other answers and the marked answer</title>' +
      '<circle cx="120" cy="120" r="' + r + '" fill="none" stroke="currentColor" stroke-opacity=".3"/>' +
      '<line x1="18" y1="120" x2="222" y2="120" stroke="currentColor" stroke-opacity=".45"/>' +
      '<line x1="120" y1="222" x2="120" y2="18" stroke="currentColor" stroke-opacity=".45"/>' +
      '<line x1="120" y1="120" x2="' + sx + '" y2="' + sy + '" stroke="currentColor" stroke-dasharray="4 4" stroke-opacity=".7"/>' +
      '<text x="222" y="112" text-anchor="end">others</text><text x="128" y="16">marked</text>' +
      '<text x="' + (Number(sx) - 6) + '" y="' + (Number(sy) - 8) + '" text-anchor="end" font-size="11">start</text>' +
      '<g class="ghost" style="transform-box:view-box;transform-origin:120px 120px"><line x1="120" y1="120" x2="' + (c + r) + '" y2="120" stroke="currentColor" stroke-opacity=".35" stroke-width="1.5" stroke-dasharray="3 3"/></g>' +
      '<g class="vec"><line x1="120" y1="120" x2="' + (c + r - 8) + '" y2="120" stroke="var(--accent)" stroke-width="3"/><polygon points="' + (c + r) + ',120 ' + (c + r - 12) + ',114 ' + (c + r - 12) + ',126" fill="var(--accent)"/></g>';
  }
  const ghost = svg.querySelector('.ghost');
  ghost.style.transform = 'rotate(' + (-deg(prev === undefined ? phi : prev)).toFixed(3) + 'deg)';
  ghost.style.visibility = prev === undefined ? 'hidden' : 'visible';
  svg.querySelector('.vec').style.transform = 'rotate(' + (-deg(phi)).toFixed(3) + 'deg)';
}
function gDraw(silent) {
  const s = G.s;
  const well = amps.querySelector('.well');
  const h = well ? well.clientHeight : 0;
  amps.querySelectorAll('.bar').forEach((b, i) => { b.style.transform = 'scaleY(' + s.a[i].toFixed(6) + ')'; });
  const mean = QSim.grover.mean(s.a);
  $('g-mean').style.transform = 'translateY(' + (-mean * h).toFixed(2) + 'px)';
  const N = s.N;
  const a = LXUI.groverAccount(G.ops);
  const p = QSim.grover.success(s);
  const best = QSim.grover.optimal(N);
  put($('g-k'), LXUI.iterationFigure(a), LXUI.iterationFigure(a));
  $('g-ops').textContent = LXUI.operationsText(a);
  put($('g-p'), f4(p), f4(p));
  const labN = 'ql01-g' + G.n;
  $('g-best').innerHTML = best + ' for ' + N + ' items' + (D.figures[labN + '-k'] ? '; the lab ran ' + fig(labN + '-k') : '');
  $('g-cl').textContent = LXUI.classicalText(N, a.oracle, f4(QSim.grover.classical(N, a.oracle)));
  gCurve();
  if (!silent) gRot(G.prev);
}
function gAct(kind) {
  if (G.busy) return;
  /* The run before this press. A Next iteration applies two operations, and the message of its oracle half is
     replaced by its diffusion half at once, so what the press as a whole did to the order is said in its last message. */
  const was = LXUI.groverAccount(G.ops);
  const apply = (op, last) => {
    const pBefore = QSim.grover.success(G.s);
    G.prev = gAngle(G.s);
    G.s = op === 'O' ? QSim.grover.oracle(G.s) : QSim.grover.diffuse(G.s);
    G.ops.push(op);
    gDraw();
    const a = LXUI.groverAccount(G.ops);
    const best = QSim.grover.optimal(G.s.N);
    const pNow = QSim.grover.success(G.s);
    let msg = op === 'O'
      ? 'Oracle: the marked amplitude changed sign. The arrow mirrored across "others".'
      : 'Diffusion: every amplitude mirrored about the mean. The arrow mirrored across "start".';
    /* An oracle leaves every chance as it was, so the chance before this diffusion is the chance before the pair. */
    if (op === 'D' && G.ops.length > 1 && G.ops[G.ops.length - 2] === 'O') msg += LXUI.turnText(pBefore, pNow);
    msg += ' Chance of reading ' + bits(G.s.marked, G.n) + ' now ' + f4(pNow) + '.';
    if (a.standard && !a.underway && a.iterations > best) msg += ' That is past the best count of ' + best + '.';
    if (last && was.standard && !a.standard) msg += ' That leaves the standard order (oracle, then diffusion): from here this run has no iteration count and no place on the curve, and the chance shown is computed from the state itself. Reset starts a standard run.';
    $('g-what').textContent = msg;
  };
  if (kind === 'step') {
    G.busy = true;
    apply('O', false);
    later(T.settle + T.hold, () => { apply('D', true); G.busy = false; });
  } else apply(kind, true);
}
$('g-step').addEventListener('click', () => gAct('step'));
$('g-oracle').addEventListener('click', () => gAct('O'));
$('g-diffuse').addEventListener('click', () => gAct('D'));
$('g-reset').addEventListener('click', () => { if (!G.busy) gStart(G.n, G.s.marked, []); });
gStops = stops($('g-n'), (b) => { if (G.busy) return false; const n = Number(b.dataset.n); gStart(n, labMarked(n), []); return true; });
amps.addEventListener('click', (e) => {
  const c = e.target.closest('.col');
  if (!c || G.busy) return;
  const i = Number(c.dataset.i);
  if (i !== G.s.marked) { gStart(G.n, i, []); amps.querySelector('[data-i="' + i + '"]').focus(); }
});
amps.addEventListener('keydown', (e) => {
  const c = e.target.closest('.col');
  if (!c) return;
  const cols = Array.from(amps.querySelectorAll('.col'));
  let i = cols.indexOf(c);
  if (e.key === 'ArrowRight') i = Math.min(cols.length - 1, i + 1);
  else if (e.key === 'ArrowLeft') i = Math.max(0, i - 1);
  else if (e.key === 'Home') i = 0;
  else if (e.key === 'End') i = cols.length - 1;
  else return;
  e.preventDefault();
  cols.forEach((x, j) => x.setAttribute('tabindex', j === i ? '0' : '-1'));
  cols[i].focus();
});
function gCurve() {
  const svg = $('g-curve');
  const w = svg.clientWidth || 600;
  const h = svg.clientHeight || 150;
  const N = G.s.N;
  const best = QSim.grover.optimal(N);
  const K = 2 * best + 2;
  const L = 44, R = 12, Tp = 12, B = 26;
  const x = (k) => L + (k / K) * (w - L - R);
  const y = (p) => Tp + (1 - p) * (h - Tp - B);
  let pts = '';
  let dots = '';
  let grid = '';
  for (let k = 0; k <= K; k++) {
    const p = QSim.grover.theory(N, k);
    pts += x(k).toFixed(1) + ',' + y(p).toFixed(1) + ' ';
    grid += '<line x1="' + x(k).toFixed(1) + '" x2="' + x(k).toFixed(1) + '" y1="' + Tp + '" y2="' + (h - B) + '" stroke="currentColor" stroke-opacity=".1"/>';
    dots += '<rect x="' + (x(k) - 5).toFixed(1) + '" y="' + (y(p) - 2.5).toFixed(1) + '" width="10" height="5" fill="' + (k === best ? 'var(--accent)' : 'currentColor') + '"/>';
  }
  const a = LXUI.groverAccount(G.ops);
  const mark = LXUI.curveMark(a, K);
  $('g-cnote').textContent = LXUI.curveText(a, K);
  const here = mark !== null ? '<line x1="' + x(mark).toFixed(1) + '" x2="' + x(mark).toFixed(1) + '" y1="' + Tp + '" y2="' + (h - B) + '" stroke="var(--accent)" stroke-width="1" stroke-dasharray="4 3"/>' : '';
  svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
  svg.innerHTML = '<title id="g-curve-t">Chance of reading the marked item after 0 to ' + K + ' standard iterations for ' + N + ' items; best at ' + best + '</title>' + grid +
    '<line x1="' + L + '" x2="' + (w - R) + '" y1="' + (h - B) + '" y2="' + (h - B) + '" stroke="currentColor" stroke-opacity=".45"/>' +
    '<line x1="' + L + '" x2="' + (w - R) + '" y1="' + Tp + '" y2="' + Tp + '" stroke="currentColor" stroke-opacity=".2"/>' +
    '<text x="' + (L - 8) + '" y="' + (Tp + 4) + '" text-anchor="end">1</text><text x="' + (L - 8) + '" y="' + (h - B + 4) + '" text-anchor="end">0</text>' +
    '<text x="' + L + '" y="' + (h - 6) + '">0</text><text x="' + (w - R) + '" y="' + (h - 6) + '" text-anchor="end">' + K + ' iterations</text>' +
    here + '<polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-opacity=".4" stroke-width="1"/>' + dots;
}
function gHist() {
  const c = D.datasets['ql01-circuits'].data;
  const idx = c.findIndex((x) => x.name === 'grover-n' + G.n);
  const box = $('g-hist');
  if (idx < 0) { box.innerHTML = ''; return; }
  const raw = c[idx].raw;
  const N = Math.pow(2, G.n);
  const lab = bits(labMarked(G.n), G.n);
  const row = (name, key) => {
    const counts = raw[key];
    const total = Object.keys(counts).reduce((t, b) => t + Number(counts[b]), 0);
    let bars = '';
    for (let i = 0; i < N; i++) {
      const b = bits(i, G.n);
      const v = Number(counts[b] || '0');
      bars += '<i class="' + (b === lab ? 'hit' : '') + '" style="height:' + (100 * v / total).toFixed(2) + '%"></i>';
    }
    const hit = counts[lab] || '0';
    return '<div class="row"><div class="name">' + name + '<br>' + dsv('ql01-circuits', '/' + idx + '/raw/' + key + '/' + lab, hit) + ' of ' + group(String(total)) + '</div><div class="bars" aria-hidden="true">' + bars + '</div></div>';
  };
  box.setAttribute('aria-label', 'Sampled counts of every answer in the lab\'s ' + G.n + '-qubit run, marked item ' + lab);
  box.innerHTML = '<p class="note">The lab\'s sealed ' + G.n + '-qubit run (marked item <code>' + lab + '</code>): how often each answer was read.</p>' + row('Noiseless', 'idealCounts') + row('Synthetic noise', 'noisyCounts');
}
if (window.ResizeObserver) { const roG = new ResizeObserver(() => gDraw(true)); roG.observe(amps); roG.observe($('g-curve')); }

/* ------------------------------------------------------------ the bench: CHSH */
const phi = $('c-phi');
const LIM = Number(D.figures['ql01-chsh-classical'].display);
const TSI = Number(D.figures['ql01-chsh-exact'].display);
function chsh() {
  const d = Number(phi.value);
  const r = (d * Math.PI) / 180;
  const a0 = 0, a1 = Math.PI / 2;
  const e = [QSim.chsh.corr(a0, r), QSim.chsh.corr(a0, -r), QSim.chsh.corr(a1, r), QSim.chsh.corr(a1, -r)];
  const S = QSim.chsh.S(a0, a1, r, -r);
  phi.style.setProperty('--at', (d / 90).toFixed(4));
  $('c-phi-o').textContent = d + ' degrees';
  $('c-s').textContent = f4(S);
  $('c-e').textContent = e.map((x) => f4(x)).join(', ');
  const svg = $('c-fig');
  const w = svg.clientWidth || 420;
  const wide = w >= 430;
  const cr = 62;
  const cx = wide ? 80 : w / 2, cy = 84;
  const h = wide ? 190 : 350;
  const x0 = wide ? 180 : 40, x1 = w - 12;
  const y0 = wide ? 22 : 196, y1 = h - 28;
  const sx = (deg) => x0 + (deg / 90) * (x1 - x0);
  const sy = (v) => y1 - ((v - 1.8) / (3.0 - 1.8)) * (y1 - y0);
  const ray = (t, cls, lab) => {
    const ex = cx + cr * Math.sin(t), ey = cy - cr * Math.cos(t);
    const lx = cx + (cr + 14) * Math.sin(t), ly = cy - (cr + 14) * Math.cos(t) + 4;
    return '<line x1="' + cx + '" y1="' + cy + '" x2="' + ex.toFixed(1) + '" y2="' + ey.toFixed(1) + '" stroke="' + cls + '" stroke-width="2"/><text x="' + lx.toFixed(1) + '" y="' + ly.toFixed(1) + '" text-anchor="middle">' + lab + '</text>';
  };
  let pts = '';
  for (let g = 0; g <= 90; g += 2) pts += sx(g).toFixed(1) + ',' + sy(QSim.chsh.S(0, Math.PI / 2, (g * Math.PI) / 180, -(g * Math.PI) / 180)).toFixed(1) + ' ';
  svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
  svg.style.height = h + 'px';
  svg.innerHTML = '<title id="c-fig-t">Measurement directions at ' + d + ' degrees, and S for every angle from 0 to 90 degrees; S is ' + f4(S) + ' here</title>' +
    '<circle cx="' + cx + '" cy="' + cy + '" r="' + cr + '" fill="none" stroke="currentColor" stroke-opacity=".3"/>' +
    '<text x="' + cx + '" y="' + (cy - cr - 20) + '" text-anchor="middle" opacity=".7">Z</text><text x="' + (cx + cr + 26) + '" y="' + (cy + 4) + '" opacity=".7">X</text>' +
    ray(a0, 'currentColor', 'A0') + ray(a1, 'currentColor', 'A1') + ray(r, 'var(--accent)', 'B0') + ray(-r, 'var(--accent)', 'B1') +
    '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + sy(LIM).toFixed(1) + '" y2="' + sy(LIM).toFixed(1) + '" stroke="currentColor" stroke-dasharray="5 4" stroke-opacity=".8"/>' +
    '<text x="' + x1 + '" y="' + (sy(LIM) + 16).toFixed(1) + '" text-anchor="end">local limit ' + esc(D.figures['ql01-chsh-classical'].display) + '</text>' +
    '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + sy(TSI).toFixed(1) + '" y2="' + sy(TSI).toFixed(1) + '" stroke="var(--accent)" stroke-dasharray="2 4"/>' +
    '<text x="' + x1 + '" y="' + (sy(TSI) - 6).toFixed(1) + '" text-anchor="end">quantum bound ' + esc(D.figures['ql01-chsh-exact'].display) + '</text>' +
    '<polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-width="1.5"/>' +
    '<rect x="' + (sx(d) - 7).toFixed(1) + '" y="' + (sy(S) - 3.5).toFixed(1) + '" width="14" height="7" fill="var(--accent)"/>' +
    '<text x="' + x0 + '" y="' + (h - 6) + '">0 degrees</text><text x="' + x1 + '" y="' + (h - 6) + '" text-anchor="end">90</text>';
}
phi.addEventListener('input', chsh);
if (window.ResizeObserver) { const roC = new ResizeObserver(() => chsh()); roC.observe($('c-fig')); }
chsh();

/* ------------------------------------------------------------ the bench: QL-02 model */
const rows = D.datasets['ql02-rows'].data;
const presets = D.datasets['ql02-presets'].data;
const uniq = (key) => rows.map((r) => r[key]).filter((v, i, a) => a.indexOf(v) === i);
const sci = (v) => Number(v).toExponential(0).replace('e-', 'e-').replace('e+', 'e');
const M = { p: rows[0].cliffordErrorRate, b: rows[0].totalErrorBudget, a: rows[0].crossingPrefactor };
function mStops(id, key, vals, fmt) {
  $(id).innerHTML = vals.map((v) => { const t = fmt(v); return '<button type="button" class="stop" data-v="' + esc(v) + '" aria-pressed="' + (v === M[key]) + '">' + esc(t[0]) + (t[1] ? ' <small>' + esc(t[1]) + '</small>' : '') + '</button>'; }).join('');
  stops($(id), (b) => { M[key] = b.dataset.v; later(0, model); return true; });
}
mStops('m-p', 'p', uniq('cliffordErrorRate'), (v) => {
  const p = presets.find((x) => Number(x.cliffordErrorRate) === Number(v));
  return [sci(v), p && /not an estimator preset/.test(p.provenance) ? 'interpolated' : 'preset'];
});
mStops('m-b', 'b', uniq('totalErrorBudget'), (v) => [sci(v), '']);
mStops('m-a', 'a', uniq('crossingPrefactor'), (v) => [v, Number(v) === 0.03 ? 'central' : 'sensitivity']);
let lastD = null;
function model() {
  const i = rows.findIndex((r) => r.cliffordErrorRate === M.p && r.totalErrorBudget === M.b && r.crossingPrefactor === M.a);
  const read = $('m-read');
  if (i < 0) { read.innerHTML = '<div><dt>No row</dt><dd>The model has no row for this combination.</dd></div>'; return; }
  const r = rows[i];
  const d = Number(r.codeDistance);
  if (!$('m-d')) {
    read.innerHTML =
      '<div><dt>Code distance d ' + tag('conditional') + '</dt><dd class="big" id="m-d"></dd></div>' +
      '<div><dt>Physical qubits, algorithm patches only ' + tag('conditional') + '</dt><dd class="big" id="m-q"></dd></div>' +
      '<div><dt>Logical cycle</dt><dd id="m-c"></dd></div>' +
      '<div><dt>Model runtime, not a date</dt><dd id="m-t"></dd></div>';
  }
  const q = group(r.physicalQubitsAlgorithmPatchesOnly);
  put($('m-d'), dsv('ql02-rows', '/' + i + '/codeDistance', r.codeDistance), r.codeDistance);
  put($('m-q'), dsv('ql02-rows', '/' + i + '/physicalQubitsAlgorithmPatchesOnly', q), q, { delay: STAGGER });
  $('m-c').innerHTML = dsv('ql02-rows', '/' + i + '/logicalCycleNs', (Number(r.logicalCycleNs) / 1000).toFixed(1)) + ' microseconds';
  $('m-t').innerHTML = dsv('ql02-rows', '/' + i + '/modelRuntimeDays', Number(r.modelRuntimeDays).toFixed(1)) + ' days inside the model';
  const pre = presets.find((x) => x.name === r.physicalQubit);
  $('m-preset').textContent = pre ? 'Hardware assumption: ' + pre.name + ', ' + pre.provenance + '; two-qubit gate ' + pre.twoQubitGateNs + ' ns, measurement ' + pre.measurementNs + ' ns.' : '';
  if (lastD !== null && lastD !== d) $('m-what').textContent = 'Code distance ' + lastD + ' to ' + d + ': each logical qubit now takes ' + group(String(2 * d * d)) + ' physical qubits instead of ' + group(String(2 * lastD * lastD)) + ', in this model.';
  lastD = d;
  const svg = $('m-patch');
  const c = 100 / d;
  let cells = '';
  for (let y = 0; y < d; y++) for (let x = 0; x < d; x++) cells += '<rect x="' + (x * c + c * 0.12).toFixed(3) + '" y="' + (y * c + c * 0.12).toFixed(3) + '" width="' + (c * 0.76).toFixed(3) + '" height="' + (c * 0.76).toFixed(3) + '"/>';
  svg.innerHTML = '<title id="m-patch-t">One logical qubit as a surface-code patch of ' + d + ' by ' + d + ' data qubits</title><g fill="currentColor" fill-opacity=".8">' + cells + '</g>';
}
model();

/* ------------------------------------------------------------ the margin: weakest-link profiles (QL-04)
   An elevation. One course per part, one brick for every 32 classical bits; the dashed datum is the goal's floor. */
const PR = D.datasets['ql04-profiles'].data;
const pd = (ptr, text) => dsv('ql04-profiles', ptr, text);
let pSet = 'chosen-content';
let pIdx = Math.max(0, PR.findIndex((p) => p.profile === 'authorization-message-1'));
const sumOf = (p) => p.summary.find((x) => x.setting === pSet);
const pBoard = board($('p-pick'), 'Profile', {
  count: PR.length,
  head: ['', 'Profile', 'Nominal', 'Floor'],
  name: (i) => PR[i].profile,
  row: (i) => [String(i + 1).padStart(2, '0'), PR[i].profile, sumOf(PR[i]).nominalCategory, sumOf(PR[i]).classicalBits]
}, pIdx, (i) => { pIdx = i; profile(true); });
function profile(byReader) {
  const i = pIdx;
  const p = PR[i];
  $('p-title').textContent = p.title;
  $('p-status').textContent = p.status;
  const si = p.summary.findIndex((x) => x.setting === pSet);
  const sm = p.summary[si];
  const b = '/' + i + '/summary/' + si + '/';
  const floor = $('p-floor');
  const chars = String(sm.classicalBits).split('');
  if (floor.querySelectorAll('.dg').length !== chars.length) floor.innerHTML = chars.map(() => '<span class="dg" aria-hidden="true"></span>').join('') + '<span class="vh" id="p-floor-t"></span><button type="button" class="fig floor-src" data-ds="ql04-profiles" aria-label="Source of the floor">source</button>';
  floor.querySelectorAll('.dg').forEach((dg, k) => put(dg, esc(chars[k]), chars[k], { delay: k * STAGGER }));
  const src = floor.querySelector('.floor-src');
  src.dataset.ptr = b + 'classicalBits';
  src.dataset.v = sm.classicalBits;
  $('p-floor-t').textContent = sm.classicalBits + ' classical bits';
  $('p-sum').innerHTML =
    '<div><dt>Category floor</dt><dd>' + pd(b + 'categoryFloor', sm.categoryFloor) + '</dd></div>' +
    '<div><dt>Nominal category</dt><dd>' + pd(b + 'nominalCategory', sm.nominalCategory) + '</dd></div>' +
    '<div><dt>Shortfall</dt><dd>' + pd(b + 'categoryShortfall', sm.categoryShortfall) + '</dd></div>' +
    '<div><dt>Set by</dt><dd class="txt">' + sm.goalsSettingTheBits.map(esc).join(', ') + '</dd></div>';
  let html = '';
  p.goals.forEach((g, gi) => {
    if (g.setting !== pSet) return;
    const gb = '/' + i + '/goals/' + gi + '/';
    const fu = g.classicalBits === null ? -1 : Number(g.classicalBits) / 32;
    let crs = '';
    g.components.forEach((c, ci) => {
      const bind = g.bindingForBits.indexOf(c.id) >= 0;
      crs += '<div class="crs' + (bind ? ' is-bind' : '') + (ci % 2 ? ' is-alt' : '') + '"><p class="crs-l">' + esc(c.description) + '<small>' + esc(c.id) + ', category ' + pd(gb + 'components/' + ci + '/categoryFloor', c.categoryFloor) + (bind ? '<b>sets the floor</b>' : '') + '</small></p>' +
        '<div class="track"><div class="course" style="--n:' + (Number(c.classicalBits) / 32) + '"></div>' + pd(gb + 'components/' + ci + '/classicalBits', c.classicalBits) + '</div></div>';
    });
    const ups = g.singleUpgrades.map((u) => 'if ' + esc(u.component) + ' alone were arbitrarily strong, the floor would become ' + (u.classicalBits === null ? 'unbounded in this model' : esc(u.classicalBits) + ' classical bits') + ', category ' + esc(u.categoryFloor)).join('; ');
    const hyb = g.hybridNodes.map((h) => (h.diverse ? 'two signatures on different foundations' : 'two signatures sharing ' + h.sharedAssumptions.map(esc).join(', '))).join('; ');
    html += '<div class="goal" style="--floor:' + fu + '"><p class="ghead"><strong>' + esc(g.goal) + '</strong> ' + esc(g.statement) + '</p><div class="wallrows">' +
      (fu >= 0 ? '<div class="crs crs--dim" aria-hidden="true"><span></span><div class="track"><div class="dim"><span>' + esc(g.classicalBits) + ' bits, category ' + esc(g.categoryFloor) + '</span></div></div></div>' : '') + crs +
      '<div class="crs crs--axis" aria-hidden="true"><span></span><div class="track axis"><span style="--at:0">0</span><span style="--at:4">128</span><span style="--at:6">192</span><span style="--at:8">256</span><span style="--at:12">384</span><span style="--at:16">512</span></div></div></div>' +
      '<p class="note">Floor ' + pd(gb + 'classicalBits', g.classicalBits) + ' classical bits, category ' + pd(gb + 'categoryFloor', g.categoryFloor) + ', set by ' + g.bindingForBits.map(esc).join(' and ') + '.' +
      (hyb ? ' ' + hyb.charAt(0).toUpperCase() + hyb.slice(1) + '.' : '') + (ups ? ' In the model, ' + ups + '.' : '') + '</p></div>';
  });
  $('p-goals').innerHTML = html;
  $('p-what').textContent = p.profile + ', attacker ' + (pSet === 'chosen-content' ? 'can shape the content' : 'cannot shape the content') + ': floor ' + sm.classicalBits + ' classical bits, category ' + sm.categoryFloor + ' against a nominal ' + sm.nominalCategory + ', set by ' + sm.goalsSettingTheBits.join(', ') + '.';
  if (byReader) $('p-goals').querySelectorAll('.goal').forEach((goal) => {
    const cs = Array.from(goal.querySelectorAll('.course'));
    register(cs, cs.length ? cs[0].offsetHeight : 14, LXUI.registrationPlan(cs.length, { per: T.brick, cap: 448, outerFirst: false }));
  });
}
stops($('p-set'), (b) => { pSet = b.dataset.set; later(0, () => { pBoard.refresh(); profile(true); }); return true; });
profile(false);

/* ------------------------------------------------------------ the margin: depth limits, as courses to one scale */
const CATS = D.datasets['ql04-categories'].data.categories.filter((c) => c.quantumGatesLog2AtMaxDepth && c.quantumGatesLog2AtMaxDepth.length);
const DEPTHS = CATS[0].quantumGatesLog2AtMaxDepth.map((q) => q.maxDepthLog2);
let dSel = DEPTHS[1] || DEPTHS[0];
$('d-pick').innerHTML = DEPTHS.map((d) => '<button type="button" class="stop" data-d="' + esc(d) + '" aria-pressed="' + (d === dSel) + '">2<sup>' + esc(d) + '</sup></button>').join('');
function depth(byReader) {
  const all = D.datasets['ql04-categories'].data.categories;
  let html = '';
  CATS.forEach((c) => {
    const ci = all.indexOf(c);
    const qi = c.quantumGatesLog2AtMaxDepth.findIndex((q) => q.maxDepthLog2 === dSel);
    const q = c.quantumGatesLog2AtMaxDepth[qi];
    const base = '/categories/' + ci + '/';
    html += '<div class="drow"><p class="dlab">Category ' + esc(c.category) + '</p>' +
      '<div class="track"><div class="course course--ink" style="--n:' + (Number(c.classicalGatesLog2) / 16).toFixed(4) + '"></div><span class="dval">' + dsv('ql04-categories', base + 'classicalGatesLog2', c.classicalGatesLog2) + ' classical</span></div>' +
      '<div class="track is-alt"><div class="course course--q" style="--n:' + (Number(q.quantumGatesLog2) / 16).toFixed(4) + '"></div><span class="dval">' + dsv('ql04-categories', base + 'quantumGatesLog2AtMaxDepth/' + qi + '/quantumGatesLog2', q.quantumGatesLog2) + ' quantum</span></div></div>';
  });
  $('d-bars').innerHTML = html;
  if (byReader) { const qs = Array.from($('d-bars').querySelectorAll('.course--q')); register(qs, 12, LXUI.registrationPlan(qs.length, { per: T.brick, cap: 448, outerFirst: false })); }
}
stops($('d-pick'), (b) => { dSel = b.dataset.d; later(0, () => depth(true)); return true; });
depth(false);

/* ------------------------------------------------------------ the verifier: the proposed message, byte by byte */
const LAY = D.datasets['am1-layout'].data.map((r, i) => ({ i: i, line: r.line, off: Number(r.cells[0]), w: Number(r.cells[1]), name: r.cells[2].replace(/`/g, ''), type: r.cells[3], rule: r.cells[4].replace(/`/g, '') }));
const WHAT = {
  domainTag: 'names the format, so a signature over this message cannot be taken for a signature over anything else',
  schemaVersion: 'the version of the encoding; any other value is refused',
  authorizationVersion: 'the version of the authorization rules; any other value is refused',
  messageClass: 'authorization, migration or recovery; each class is signed under its own context',
  operation: 'what the class does, here a transfer',
  chainId: 'the EIP-155 chain id: the message takes effect on one chain only',
  vault: 'the vault contract the message is addressed to',
  policyCommitment: 'a SHA-512 commitment to the policy the signer approved for that vault',
  nonce: 'orders messages within one nonce domain',
  expiresAt: 'the last second at which the message may take effect',
  assetKind: 'the chain\'s native value, or a token',
  assetAddress: 'the token contract, or zero for the native value',
  recipient: 'who receives the transfer; never the vault itself',
  amount: 'how many base units move; at least one',
  padding: 'zero bytes that give every message the same length'
};
let cells = '';
LAY.forEach((f, k) => { for (let b = 0; b < f.w; b++) cells += '<i data-f="' + k + '" class="' + (f.name === 'padding' ? 'pad' : (k % 2 ? 'b' : 'a')) + '"></i>'; });
$('a-wall').innerHTML = cells;
$('a-fields').innerHTML = LAY.map((f, k) => '<button type="button" class="field" data-f="' + k + '" aria-pressed="false"><span>' + esc(f.name) + '</span><span class="mono">' + f.w + '</span></button>').join('');
function field(k) {
  $('a-wall').querySelectorAll('i').forEach((c) => c.classList.toggle('on', c.dataset.f === String(k)));
  $('a-fields').querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.f === String(k))));
  const f = LAY[k];
  $('a-what').innerHTML = '<strong>' + esc(f.name) + '</strong>, bytes ' + f.off + ' to ' + (f.off + f.w - 1) + ' (' + esc(f.type || 'zero') + '): ' + esc(WHAT[f.name] || '') + '. Rule: ' + esc(f.rule) + '. ' + dsv('am1-layout', '/' + k + '/cells', 'Source row');
}
$('a-fields').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) field(Number(b.dataset.f)); });
$('a-wall').addEventListener('click', (e) => { const c = e.target.closest('i'); if (c) field(Number(c.dataset.f)); });
$('a-wall').addEventListener('mouseover', (e) => {
  const c = e.target.closest('i');
  $('a-wall').querySelectorAll('i.hover').forEach((x) => x.classList.remove('hover'));
  if (c) $('a-wall').querySelectorAll('i[data-f="' + c.dataset.f + '"]').forEach((x) => x.classList.add('hover'));
});
$('a-wall').addEventListener('mouseleave', () => $('a-wall').querySelectorAll('i.hover').forEach((x) => x.classList.remove('hover')));
field(LAY.findIndex((f) => f.name === 'policyCommitment'));

/* ------------------------------------------------------------ the verifier: verifications in one transaction
   One course from no gas to the cap. Each brick is as long as the gas the simulated node estimated for it. */
const CAP = Number(D.figures['ve01-cap'].display.replace(/,/g, ''));
/* The course is as long as it must be for the longest unfitted brick to end inside it, and the same for every
   design, so the cap stays in one place and nothing runs off the page. This is the drawing's scale only; every
   gas figure is what it was. */
const gasEdge = (key) => {
  const b = D.datasets['ve01-' + key].data, kmax = Number(b.batchAtCap.accepted), est = [0];
  b.batch.forEach((x) => { if (x.estimateGas) est[Number(x.k)] = Number(x.estimateGas); });
  return est[kmax] + (est[kmax] - est[kmax - 1]);
};
const SPAN = LXUI.courseSpan(CAP, ['65-code', '65-calldata', '87-calldata'].map(gasEdge));
$('w-wall').parentNode.style.setProperty('--cap', (100 * CAP / SPAN).toFixed(3) + '%');
let wSel = '65-code';
function gas(byReader) {
  const b = D.datasets['ve01-' + wSel].data;
  const at = b.batchAtCap, over = b.batchOverCap;
  const kmax = Number(at.accepted);
  const est = [0];
  b.batch.forEach((x) => { if (x.estimateGas) est[Number(x.k)] = Number(x.estimateGas); });
  let bricks = '';
  for (let k = 1; k <= kmax; k++) {
    const a = est[k - 1] || 0, z = est[k] || Number(at.gasUsed);
    bricks += '<i class="vb" style="left:' + (100 * a / SPAN).toFixed(3) + '%;width:' + (100 * (z - a) / SPAN).toFixed(3) + '%"><b>' + k + '</b></i>';
  }
  const last = est[kmax] - est[kmax - 1];
  bricks += '<i class="vb over" style="left:' + (100 * est[kmax] / SPAN).toFixed(3) + '%;width:' + (100 * last / SPAN).toFixed(3) + '%"><b>' + esc(String(over.k)) + '</b></i><b class="capline"></b>';
  $('w-wall').innerHTML = '<span class="vh" id="w-wall-t">' + kmax + ' verifications fit under the cap; verification ' + over.k + ' ran out of gas.</span>' + bricks;
  const p = 've01-' + wSel;
  const label = { '65-code': 'ML-DSA-65 with a stored key', '65-calldata': 'ML-DSA-65 with its key in calldata', '87-calldata': 'ML-DSA-87 with its key in calldata' }[wSel];
  $('w-what').textContent = label + ': ' + kmax + ' verifications fit in one transaction; verification ' + over.k + ' runs out of gas at the cap.';
  if (!$('w-mean')) {
    $('w-read').innerHTML =
      '<div><dt>One verification, inside the call</dt><dd class="big" id="w-mean"></dd><dd class="note">gas, mean of the message cases</dd></div>' +
      '<div><dt>Verifications in one transaction</dt><dd class="big" id="w-k"></dd><dd class="note">the next one runs out of gas at the cap</dd></div>' +
      '<div><dt>Calldata of one direct check</dt><dd class="big" id="w-cd"></dd><dd class="note">bytes sent with the transaction</dd></div>';
  }
  ['mean', 'k', 'cd'].forEach((key, n) => put($('w-' + key), fig(p + '-' + key), D.figures[p + '-' + key].display, { delay: n * STAGGER }));
  if (byReader) { const vbs = Array.from($('w-wall').querySelectorAll('.vb')); register(vbs, 28, LXUI.registrationPlan(vbs.length, { per: T.set, cap: T.setCap, outerFirst: true })); }
}
stops($('w-pick'), (b) => { wSel = b.dataset.b; later(0, () => gas(true)); return true; });
gas(false);

/* ------------------------------------------------------------ the ledger: compute the SHA-512 and compare
   The digest is computed by the browser over the data this page carries and compared, byte by byte, with the
   digest embedded in this page. Nothing is shown as computed before it is, nothing is counted before all 64
   bytes are compared, and the words of the result are written at once; the bricks register afterwards, over
   values that are already on the page. */
const DATA_TEXT = document.getElementById('exhibit-data').textContent;
const EMBEDDED = $('l-built').textContent.trim();
const REC = EMBEDDED.match(/../g);
const hexOf = (buf) => Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');
const sha = async (text) => hexOf(await crypto.subtle.digest('SHA-512', new TextEncoder().encode(text)));
$('seal').textContent = [0, 1, 2, 3].map((r) => REC.slice(r * 16, r * 16 + 16).join(' ')).join('\n');
$('l-len').textContent = group(String(DATA_TEXT.length)) + ' bytes of canonical JSON, carried in this page.';
const cmp = $('l-cmp');
cmp.dataset.state = 'idle';
cmp.innerHTML = REC.map((b, i) => '<span class="cp" data-i="' + i + '"' + (i % 8 === 0 ? ' data-off="' + i.toString(16).padStart(2, '0') + '"' : '') + '><span class="cp-r">' + b + '</span><span class="cp-c"></span></span>').join('');
const cmpCells = Array.from(cmp.querySelectorAll('.cp'));
let checkRun = 0;
async function checkRunNow() {
  const run = ++checkRun;
  let hex = null, ms = 0, errName = '';
  try {
    const t0 = performance.now();
    hex = await sha(DATA_TEXT);
    ms = performance.now() - t0;
  } catch (err) { errName = err && err.name ? err.name : 'unavailable'; }
  if (run !== checkRun) return;   // a later press owns the result
  let res = null;
  if (hex !== null) { try { res = LXUI.compareDigests(EMBEDDED, hex); } catch (err) { errName = 'malformed digest'; } }
  cmpCells.forEach((c) => c.lastChild.getAnimations().forEach((a) => a.cancel()));
  if (res === null) {
    cmpCells.forEach((c) => { c.classList.remove('is-eq', 'is-ne'); c.lastChild.textContent = ''; });
    cmp.dataset.state = 'unavailable';
    $('l-rule').classList.remove('is-done');
    $('l-now').textContent = 'not computed';
    $('l-ms').textContent = 'Not computed.';
    $('l-count').textContent = 'Nothing was compared.';
    $('l-verdict').textContent = LXUI.verdictText('unavailable', { name: errName });
    return;
  }
  cmpCells.forEach((c, i) => {
    const b = res.bytes[i];
    c.lastChild.textContent = b.computed;
    c.classList.toggle('is-eq', b.equal);
    c.classList.toggle('is-ne', !b.equal);
  });
  cmp.dataset.state = res.agree ? 'agree' : 'differ';
  $('l-now').textContent = hex;
  $('l-ms').textContent = 'Computed in ' + (ms < 1 ? 'under 1' : String(Math.round(ms))) + ' ms.';
  $('l-count').textContent = res.equal + ' of 64 bytes equal.';
  $('l-verdict').textContent = LXUI.verdictText(res.agree ? 'agree' : 'differ', { equal: res.equal });
  $('l-rule').classList.add('is-done');
  /* Only now, with every byte compared, do the equal bricks go to their place: the upper row first, and in each
     row the brick nearest the edge first. One whole course, 14 px. */
  const per = getComputedStyle(cmp).gridTemplateColumns.split(' ').length;
  const plan = LXUI.comparatorPlan(res.bytes.map((b) => b.equal), per);
  register(plan.map((p) => cmpCells[p.cell].lastChild), 14, plan);
  if (motion()) $('l-rule').animate([{ transform: 'scaleX(0)' }, { transform: 'scaleX(1)' }], { duration: T.settle, easing: EASE_OUT, pseudoElement: '::after' });
}
$('l-hash').addEventListener('click', checkRunNow);

/* A demonstration, kept apart from the check above: the digest of a copy with one character changed. It reads a
   copy held in memory, writes only into its own panel, and never touches the check or its result. */
async function demoRun() {
  const copy = LXUI.alterCopy(DATA_TEXT);
  const box = $('t-out');
  let hex = null;
  try { hex = await sha(copy.text); } catch (err) { hex = null; }
  if (hex === null || !/^[0-9a-f]{128}$/.test(hex)) { box.innerHTML = ''; $('t-say').textContent = 'Your browser did not compute a digest here, so there is nothing to show.'; return; }
  const got = hex.match(/../g);
  const line = (arr, other) => arr.map((b, i) => '<span' + (b !== other[i] ? ' class="ne"' : '') + '>' + b + '</span>').join(' ');
  const diff = got.filter((b, i) => b !== REC[i]).length;
  box.innerHTML = '<p class="demo-l">The embedded digest</p><pre class="demo-hex">' + line(REC, got) + '</pre>' +
    '<p class="demo-l">The copy with byte ' + group(String(copy.at)) + ' changed</p><pre class="demo-hex">' + line(got, REC) + '</pre>';
  $('t-say').textContent = 'One byte in ' + group(String(DATA_TEXT.length)) + ' was changed, and ' + diff + ' of the 64 digest bytes differ. This is a property of SHA-512, shown on a copy. It is not a result about this page.';
}
$('t-run').addEventListener('click', demoRun);

/* A table wider than the screen scrolls inside its own frame. While it does, the frame is a named, focusable
   region, so the keyboard can scroll it; when it fits, it is not a tab stop. */
function scrollRegions() {
  document.querySelectorAll('.scroll').forEach((box) => {
    if (box.scrollWidth > box.clientWidth + 1) {
      const d = box.closest('details');
      const s = d ? d.querySelector('summary') : null;
      box.setAttribute('tabindex', '0');
      box.setAttribute('role', 'region');
      box.setAttribute('aria-label', (s ? s.textContent.trim() : 'Table') + ', scrolls sideways');
    } else {
      box.removeAttribute('tabindex');
      box.removeAttribute('role');
      box.removeAttribute('aria-label');
    }
  });
}
scrollRegions();
window.addEventListener('resize', scrollRegions);
document.querySelectorAll('details').forEach((d) => d.addEventListener('toggle', scrollRegions));

/* ------------------------------------------------------------ the rooms: a brick on the rule marks where the reader is */
const roomNav = $('rooms');
const roomLinks = Array.from(roomNav.querySelectorAll('a'));
const roomEls = roomLinks.map((a) => $(a.dataset.room));
const navBrick = document.createElement('i');
navBrick.className = 'rooms-brick';
navBrick.setAttribute('aria-hidden', 'true');
roomNav.appendChild(navBrick);
let roomAt = -2, roomMoved = 0, roomTick = false;
function roomNow() {
  roomTick = false;
  const line = window.innerHeight * 0.4;
  let at = -1;
  roomEls.forEach((el, i) => { if (el.getBoundingClientRect().top <= line) at = i; });
  if (at === roomAt) return;
  const prev = roomAt;
  roomAt = at;
  roomLinks.forEach((a, i) => { if (i === at) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
  roomNav.classList.toggle('has-room', at >= 0);
  if (at < 0) return;
  const to = roomLinks[at].offsetLeft;
  navBrick.style.left = to + 'px';
  const now = Date.now();
  if (prev >= 0 && motion() && now - roomMoved > 700) navBrick.animate([{ transform: 'translateX(' + (roomLinks[prev].offsetLeft - to) + 'px)' }, { transform: 'translateX(0)' }], { duration: T.settle, easing: TRAVEL });
  roomMoved = now;
}
const roomAsk = () => { if (!roomTick) { roomTick = true; requestAnimationFrame(roomNow); } };
window.addEventListener('scroll', roomAsk, { passive: true });
window.addEventListener('resize', () => { roomAt = -2; roomAsk(); });
roomNow();

/* ------------------------------------------------------------ the ripple: the homepage's, with the homepage's rules
   A click on empty paper shows a brick in the other half of the screen, and that brick, never the pointer, sends
   out a short ripple of fragments. Decorative: it encodes nothing and verifies nothing. One at a time, never over
   a control or an instrument, never from a key press, never under reduced motion. */
const GLYPHS = ['0', '1', '0', '1', '00', '11', '01', '10', 'A', 'F', '3', '7', 'C', 'E', '9', 'D', '0x', '4F', 'B1', '2E'];
const BUSY = 'button,a,input,select,textarea,label,summary,dialog,[role="option"],[role="listbox"],.plate,.cmp,.elev,.gaswall,.bytes,.dcourses,table,.seal,.hist,.floor,.readout,.model-grid,.fields,.spine,.demo';
let rippleLive = false;
document.addEventListener('click', (e) => {
  if (e.detail === 0 || !Number.isFinite(e.clientX) || !motion() || rippleLive) return;
  if (e.target.closest && e.target.closest(BUSY)) return;
  const W = window.innerWidth, H = window.innerHeight;
  if (!(W > 0 && H > 0)) return;
  const radius = W < 600 ? 2 : 3, cell = W < 600 ? 22 : 28, size = (2 * radius + 1) * cell, half = size / 2;
  const left = e.clientX < W / 2;
  const x0 = left ? W / 2 : 8, x1 = left ? W - 8 : W / 2;
  const clear = (p) => [[0, 0], [half, 0], [-half, 0], [0, half], [0, -half]].every((d) => {
    const hit = document.elementFromPoint(Math.min(W - 1, Math.max(0, p.x + d[0])), Math.min(H - 1, Math.max(0, p.y + d[1])));
    return !(hit && hit.closest && hit.closest(BUSY));
  });
  let spot = { x: x0 + Math.random() * (x1 - x0), y: 8 + Math.random() * (H - 16) };
  let ok = clear(spot);
  for (let n = 1; n < 12 && !ok; n++) { spot = { x: x0 + Math.random() * (x1 - x0), y: 8 + Math.random() * (H - 16) }; ok = clear(spot); }
  const set = document.createElement('div');
  set.className = 'spark-set';
  set.setAttribute('aria-hidden', 'true');
  let h = '<span class="spark" style="left:' + spot.x.toFixed(1) + 'px;top:' + spot.y.toFixed(1) + 'px"></span>';
  if (ok) {
    h += '<div class="ripple" style="left:' + (spot.x - half).toFixed(1) + 'px;top:' + (spot.y - half).toFixed(1) + 'px;width:' + size + 'px;height:' + size + 'px"><svg class="ripple-traces" viewBox="0 0 ' + size + ' ' + size + '" width="' + size + '" height="' + size + '" focusable="false">';
    for (let i = 0; i < 2 * radius + 2; i++) h += '<line x1="0" y1="' + i * cell + '" x2="' + size + '" y2="' + i * cell + '"/>';
    for (let r = 0; r < 2 * radius + 1; r++) { const jx = half + (r % 2 === 0 ? -cell / 2 : cell / 2); h += '<line x1="' + jx + '" y1="' + r * cell + '" x2="' + jx + '" y2="' + (r + 1) * cell + '"/>'; }
    h += '<rect class="ring" x="' + (half - cell * 1.5) + '" y="' + (half - cell * 1.5) + '" width="' + cell * 3 + '" height="' + cell * 3 + '"/><rect class="ring ring--outer" x="' + cell * 0.5 + '" y="' + cell * 0.5 + '" width="' + (size - cell) + '" height="' + (size - cell) + '"/></svg>';
    for (let row = -radius; row <= radius; row++) for (let col = -radius; col <= radius; col++) {
      const ring = Math.max(Math.abs(row), Math.abs(col));
      if (ring === 0) continue;
      h += '<span class="glyph" data-ring="' + ring + '" style="left:' + (col + radius) * cell + 'px;top:' + (row + radius) * cell + 'px;width:' + cell + 'px;height:' + cell + 'px">' + GLYPHS[Math.floor(Math.random() * GLYPHS.length)] + '</span>';
    }
    h += '</div>';
  }
  set.innerHTML = h;
  document.body.appendChild(set);
  rippleLive = true;
  set.querySelector('.spark').animate([{ opacity: 0, transform: 'scale(.2)' }, { opacity: 0.78, transform: 'scale(1.12)', offset: 0.2 }, { opacity: 0.65, transform: 'scale(1)', offset: 0.42 }, { opacity: 0, transform: 'scale(.1)' }], { duration: 480, easing: 'ease-out', fill: 'forwards' });
  const traces = set.querySelector('.ripple-traces');
  if (traces) traces.animate([{ opacity: 0 }, { opacity: 0.55, offset: 0.25 }, { opacity: 0 }], { duration: 760, easing: 'ease-out', fill: 'both' });
  set.querySelectorAll('.glyph').forEach((g) => g.animate([{ opacity: 0, transform: 'scale(.6)' }, { opacity: 0.9, transform: 'scale(1.04)', offset: 0.3 }, { opacity: 0, transform: 'scale(.92)' }], { duration: 380, delay: 40 + Number(g.dataset.ring) * 70, easing: 'ease-out', fill: 'both' }));
  setTimeout(() => { set.remove(); rippleLive = false; }, 880);
});

function openTo() {
  const h = location.hash.slice(1);
  if (!/^src-[a-z0-9-]+$/.test(h)) return;
  const row = document.getElementById(h);
  const d = row && row.closest('details');
  if (d) { d.open = true; row.scrollIntoView(); }
}
window.addEventListener('hashchange', openTo);
openTo();
gStart(4, labMarked(4), ['O', 'D']);
window.addEventListener('keydown', (e) => { if (e.key === 'Escape' && dlg.open) closeDlg(); });
})();

if (typeof module !== 'undefined' && module.exports) module.exports = LXUI;
