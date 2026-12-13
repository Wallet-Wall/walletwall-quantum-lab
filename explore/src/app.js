{
'use strict';
/* The exhibit's behaviour. Every value shown comes from the data bundle this page carries
   (D, checked at build time against the lab's files) or from exact arithmetic in QSim.
   Motion answers the reader's own actions only, with the WalletWall tokens; under
   prefers-reduced-motion everything arrives at rest. Nothing here touches the network. */
const D = JSON.parse(document.getElementById('exhibit-data').textContent);
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const reduce = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
const T = { fast: 140, base: 180, settle: 280 };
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
  if (a.dataset.fig) showFig(a.dataset.fig); else if (a.dataset.q) showQuote(a.dataset.q); else showDs(a.dataset.ds, a.dataset.ptr, a.textContent);
});

/* ------------------------------------------------------------ the bench: Grover */
const G = { n: 4, s: null, ops: [], busy: false };
const amps = $('g-amps');
const bits = (i, n) => i.toString(2).padStart(n, '0');
const labMarked = (n) => parseInt(D.figures['ql01-g' + n + '-marked'].display, 2);
function iterations() { let k = 0; for (let i = 1; i < G.ops.length; i++) if (G.ops[i] === 'D' && G.ops[i - 1] === 'O') k++; return k; }
function clean() { return G.ops.every((op, i) => op === (i % 2 ? 'D' : 'O')) && G.ops.length % 2 === 0; }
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
  if ($('g-what')) $('g-what').textContent = (ops && ops.length) ? 'One iteration has run: the marked answer has grown. Press Next iteration.' : 'Every answer is equally likely. Marked item: ' + bits(marked, n) + '.';
  document.querySelectorAll('#g-n button').forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.n) === n)));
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
      '<g class="ghost" style="transform-box:view-box;transform-origin:120px 120px"><line x1="120" y1="120" x2="' + (c + r) + '" y2="120" stroke="currentColor" stroke-opacity=".35" stroke-width="2" stroke-dasharray="3 3"/></g>' +
      '<g class="vec"><line x1="120" y1="120" x2="' + (c + r - 8) + '" y2="120" stroke="#d76745" stroke-width="4"/><polygon points="' + (c + r) + ',120 ' + (c + r - 12) + ',114 ' + (c + r - 12) + ',126" fill="#d76745"/></g>';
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
  const k = iterations();
  const p = QSim.grover.success(s);
  const best = QSim.grover.optimal(N);
  $('g-k').textContent = String(k);
  $('g-p').textContent = f4(p);
  const labN = 'ql01-g' + G.n;
  $('g-best').innerHTML = best + ' for ' + N + ' items' + (D.figures[labN + '-k'] ? '; the lab ran ' + fig(labN + '-k') : '');
  const guess = QSim.grover.classical(N, k);
  $('g-cl').innerHTML = k + ' of ' + N + ' find it with chance ' + f4(guess);
  gCurve();
  if (!silent) gRot(G.prev);
}
function gAct(kind) {
  if (G.busy) return;
  const apply = (op) => {
    G.prev = gAngle(G.s);
    G.s = op === 'O' ? QSim.grover.oracle(G.s) : QSim.grover.diffuse(G.s);
    G.ops.push(op);
    gDraw();
    const k = iterations();
    const best = QSim.grover.optimal(G.s.N);
    const p = f4(QSim.grover.success(G.s));
    let msg = op === 'O'
      ? 'Oracle: the marked amplitude changed sign. The arrow mirrored across "others".'
      : 'Diffusion: every amplitude mirrored about the mean. The arrow mirrored across "start".';
    if (op === 'D' && G.ops.length > 1 && G.ops[G.ops.length - 2] === 'O') msg += ' Two mirrors make one turn toward "marked".';
    msg += ' Chance of reading ' + bits(G.s.marked, G.n) + ' now ' + p + '.';
    if (clean() && k > best) msg += ' Past the best count: the arrow has turned beyond "marked", so the chance falls.';
    $('g-what').textContent = msg;
  };
  if (kind === 'step') {
    G.busy = true;
    apply('O');
    later(T.settle + T.fast, () => { apply('D'); G.busy = false; });
  } else apply(kind);
}
$('g-step').addEventListener('click', () => gAct('step'));
$('g-oracle').addEventListener('click', () => gAct('O'));
$('g-diffuse').addEventListener('click', () => gAct('D'));
$('g-reset').addEventListener('click', () => { if (!G.busy) gStart(G.n, G.s.marked, []); });
document.querySelectorAll('#g-n button').forEach((b) => b.addEventListener('click', () => { if (!G.busy) { const n = Number(b.dataset.n); gStart(n, labMarked(n), []); } }));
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
  for (let k = 0; k <= K; k++) {
    const p = QSim.grover.theory(N, k);
    pts += x(k).toFixed(1) + ',' + y(p).toFixed(1) + ' ';
    dots += '<circle cx="' + x(k).toFixed(1) + '" cy="' + y(p).toFixed(1) + '" r="3" fill="' + (k === best ? 'var(--accent)' : 'currentColor') + '"/>';
  }
  const k = iterations();
  const here = clean() && k <= K ? '<line x1="' + x(k).toFixed(1) + '" x2="' + x(k).toFixed(1) + '" y1="' + Tp + '" y2="' + (h - B) + '" stroke="var(--accent)" stroke-width="2" stroke-dasharray="4 3"/>' : '';
  svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
  svg.innerHTML = '<title id="g-curve-t">Chance of reading the marked item after 0 to ' + K + ' iterations for ' + N + ' items; best at ' + best + '</title>' +
    '<line x1="' + L + '" x2="' + (w - R) + '" y1="' + (h - B) + '" y2="' + (h - B) + '" stroke="currentColor" stroke-opacity=".3"/>' +
    '<line x1="' + L + '" x2="' + (w - R) + '" y1="' + Tp + '" y2="' + Tp + '" stroke="currentColor" stroke-opacity=".12"/>' +
    '<text x="' + (L - 8) + '" y="' + (Tp + 4) + '" text-anchor="end">1</text><text x="' + (L - 8) + '" y="' + (h - B + 4) + '" text-anchor="end">0</text>' +
    '<text x="' + L + '" y="' + (h - 6) + '">0</text><text x="' + (w - R) + '" y="' + (h - 6) + '" text-anchor="end">' + K + ' iterations</text>' +
    here + '<polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-opacity=".45" stroke-width="1.5"/>' + dots;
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
  box.innerHTML = '<p class="note" style="margin:0">The lab\'s sealed ' + G.n + '-qubit run (marked item <code>' + lab + '</code>): how often each answer was read.</p>' + row('Noiseless', 'idealCounts') + row('Synthetic noise', 'noisyCounts');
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
    return '<line x1="' + cx + '" y1="' + cy + '" x2="' + ex.toFixed(1) + '" y2="' + ey.toFixed(1) + '" stroke="' + cls + '" stroke-width="3"/><text x="' + lx.toFixed(1) + '" y="' + ly.toFixed(1) + '" text-anchor="middle">' + lab + '</text>';
  };
  let pts = '';
  for (let g = 0; g <= 90; g += 2) pts += sx(g).toFixed(1) + ',' + sy(QSim.chsh.S(0, Math.PI / 2, (g * Math.PI) / 180, -(g * Math.PI) / 180)).toFixed(1) + ' ';
  svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
  svg.style.height = h + 'px';
  svg.innerHTML = '<title id="c-fig-t">Measurement directions at ' + d + ' degrees, and S for every angle from 0 to 90 degrees; S is ' + f4(S) + ' here</title>' +
    '<circle cx="' + cx + '" cy="' + cy + '" r="' + cr + '" fill="none" stroke="currentColor" stroke-opacity=".3"/>' +
    '<text x="' + cx + '" y="' + (cy - cr - 20) + '" text-anchor="middle" opacity=".7">Z</text><text x="' + (cx + cr + 26) + '" y="' + (cy + 4) + '" opacity=".7">X</text>' +
    ray(a0, 'currentColor', 'A0') + ray(a1, 'currentColor', 'A1') + ray(r, '#d76745', 'B0') + ray(-r, '#d76745', 'B1') +
    '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + sy(LIM).toFixed(1) + '" y2="' + sy(LIM).toFixed(1) + '" stroke="currentColor" stroke-dasharray="5 4" stroke-opacity=".8"/>' +
    '<text x="' + x1 + '" y="' + (sy(LIM) + 16).toFixed(1) + '" text-anchor="end">local limit ' + esc(D.figures['ql01-chsh-classical'].display) + '</text>' +
    '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + sy(TSI).toFixed(1) + '" y2="' + sy(TSI).toFixed(1) + '" stroke="#f0b9a6" stroke-dasharray="2 4"/>' +
    '<text x="' + x1 + '" y="' + (sy(TSI) - 6).toFixed(1) + '" text-anchor="end">quantum bound ' + esc(D.figures['ql01-chsh-exact'].display) + '</text>' +
    '<polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-width="2"/>' +
    '<circle cx="' + sx(d).toFixed(1) + '" cy="' + sy(S).toFixed(1) + '" r="6" fill="#d76745"/>' +
    '<text x="' + x0 + '" y="' + (h - 6) + '">0 degrees</text><text x="' + x1 + '" y="' + (h - 6) + '" text-anchor="end">90</text>';
}
phi.addEventListener('input', chsh);
if (window.ResizeObserver) { const roC = new ResizeObserver(() => chsh()); roC.observe($('c-fig')); }
chsh();

/* ------------------------------------------------------------ the bench: QL-02 model */
const rows = D.datasets['ql02-rows'].data;
const presets = D.datasets['ql02-presets'].data;
const uniq = (key) => rows.map((r) => r[key]).filter((v, i, a) => a.indexOf(v) === i);
function opts(sel, vals, fmt, pick) { sel.innerHTML = vals.map((v) => '<option value="' + esc(v) + '"' + (v === pick ? ' selected' : '') + '>' + esc(fmt(v)) + '</option>').join(''); }
const sci = (v) => Number(v).toExponential(0).replace('e-', 'e-').replace('e+', 'e');
opts($('m-p'), uniq('cliffordErrorRate'), (v) => {
  const p = presets.find((x) => Number(x.cliffordErrorRate) === Number(v));
  return sci(v) + (p && /not an estimator preset/.test(p.provenance) ? ' (interpolated)' : ' (preset)');
}, rows[0].cliffordErrorRate);
opts($('m-b'), uniq('totalErrorBudget'), sci, rows[0].totalErrorBudget);
opts($('m-a'), uniq('crossingPrefactor'), (v) => v + (Number(v) === 0.03 ? ' (central)' : ' (sensitivity)'), rows[0].crossingPrefactor);
let lastD = null;
function model() {
  const p = $('m-p').value, b = $('m-b').value, a = $('m-a').value;
  const i = rows.findIndex((r) => r.cliffordErrorRate === p && r.totalErrorBudget === b && r.crossingPrefactor === a);
  const read = $('m-read');
  if (i < 0) { read.innerHTML = '<div><dt>No row</dt><dd>The model has no row for this combination.</dd></div>'; return; }
  const r = rows[i];
  const d = Number(r.codeDistance);
  read.innerHTML =
    '<div><dt>Code distance d ' + tag('conditional') + '</dt><dd class="big">' + dsv('ql02-rows', '/' + i + '/codeDistance', r.codeDistance) + '</dd></div>' +
    '<div><dt>Physical qubits, algorithm patches only ' + tag('conditional') + '</dt><dd class="big">' + dsv('ql02-rows', '/' + i + '/physicalQubitsAlgorithmPatchesOnly', group(r.physicalQubitsAlgorithmPatchesOnly)) + '</dd></div>' +
    '<div><dt>Logical cycle</dt><dd>' + dsv('ql02-rows', '/' + i + '/logicalCycleNs', (Number(r.logicalCycleNs) / 1000).toFixed(1)) + ' microseconds</dd></div>' +
    '<div><dt>Model runtime, not a date</dt><dd>' + dsv('ql02-rows', '/' + i + '/modelRuntimeDays', Number(r.modelRuntimeDays).toFixed(1)) + ' days inside the model</dd></div>';
  const pre = presets.find((x) => x.name === r.physicalQubit);
  $('m-preset').textContent = pre ? 'Hardware assumption: ' + pre.name + ', ' + pre.provenance + '; two-qubit gate ' + pre.twoQubitGateNs + ' ns, measurement ' + pre.measurementNs + ' ns.' : '';
  if (lastD !== null && lastD !== d) $('m-what').textContent = 'Code distance ' + lastD + ' to ' + d + ': each logical qubit now takes ' + group(String(2 * d * d)) + ' physical qubits instead of ' + group(String(2 * lastD * lastD)) + ', in this model.';
  lastD = d;
  const svg = $('m-patch');
  const c = 100 / d;
  let cells = '';
  for (let y = 0; y < d; y++) for (let x = 0; x < d; x++) cells += '<rect x="' + (x * c + c * 0.12).toFixed(3) + '" y="' + (y * c + c * 0.12).toFixed(3) + '" width="' + (c * 0.76).toFixed(3) + '" height="' + (c * 0.76).toFixed(3) + '"/>';
  svg.innerHTML = '<title id="m-patch-t">One logical qubit as a surface-code patch of ' + d + ' by ' + d + ' data qubits</title><g fill="currentColor" fill-opacity=".78">' + cells + '</g>';
}
['m-p', 'm-b', 'm-a'].forEach((id) => $(id).addEventListener('change', model));
model();

/* ------------------------------------------------------------ the margin: weakest-link profiles (QL-04) */
const PR = D.datasets['ql04-profiles'].data;
const ppick = $('p-pick');
let pSet = 'chosen-content';
ppick.innerHTML = PR.map((p, i) => '<option value="' + i + '"' + (p.profile === 'authorization-message-1' ? ' selected' : '') + '>' + esc(p.profile) + '</option>').join('');
const pd = (ptr, text) => dsv('ql04-profiles', ptr, text);
function profile() {
  const i = Number(ppick.value);
  const p = PR[i];
  $('p-title').textContent = p.title;
  $('p-status').textContent = p.status;
  const si = p.summary.findIndex((x) => x.setting === pSet);
  const sm = p.summary[si];
  const b = '/' + i + '/summary/' + si + '/';
  $('p-sum').innerHTML =
    '<div><dt>Floor, classical bits ' + tag('conditional') + '</dt><dd class="big">' + pd(b + 'classicalBits', sm.classicalBits) + '</dd></div>' +
    '<div><dt>Category floor</dt><dd class="big">' + pd(b + 'categoryFloor', sm.categoryFloor) + '</dd></div>' +
    '<div><dt>Nominal category</dt><dd>' + pd(b + 'nominalCategory', sm.nominalCategory) + ', shortfall ' + pd(b + 'categoryShortfall', sm.categoryShortfall) + '</dd></div>' +
    '<div><dt>Set by</dt><dd>' + sm.goalsSettingTheBits.map(esc).join(', ') + '</dd></div>';
  let html = '';
  p.goals.forEach((g, gi) => {
    if (g.setting !== pSet) return;
    const gb = '/' + i + '/goals/' + gi + '/';
    let rows = '';
    g.components.forEach((c, ci) => {
      const bits = Number(c.classicalBits);
      const w = Math.max(0, Math.min(100, (bits / 512) * 100));
      const bind = g.bindingForBits.indexOf(c.id) >= 0;
      const inside = w > 70;
      const floorAt = Math.max(0, Math.min(100, (Number(g.classicalBits) / 512) * 100));
      rows += '<div class="crow"><div class="cdesc">' + esc(c.description) + '<span class="note"> (' + esc(c.id) + ', category ' + esc(c.categoryFloor) + ')</span></div>' +
        '<div class="track"><div class="cbar' + (bind ? ' bind' : '') + '" style="width:' + w.toFixed(2) + '%"></div><span class="cval' + (inside ? ' in' + (bind ? ' on-bind' : '') : '') + '" style="left:calc(' + w.toFixed(2) + '% + 6px)">' + pd(gb + 'components/' + ci + '/classicalBits', c.classicalBits) + '</span>' +
        (g.classicalBits !== null ? '<i class="floor" style="left:' + floorAt.toFixed(2) + '%"></i>' : '') + '</div></div>';
    });
    const ups = g.singleUpgrades.map((u) => 'if ' + esc(u.component) + ' alone were arbitrarily strong, the floor would become ' + (u.classicalBits === null ? 'unbounded in this model' : esc(u.classicalBits) + ' classical bits') + ', category ' + esc(u.categoryFloor)).join('; ');
    const hyb = g.hybridNodes.map((h) => (h.diverse ? 'two signatures on different foundations' : 'two signatures sharing ' + h.sharedAssumptions.map(esc).join(', '))).join('; ');
    html += '<div class="course"><p class="ghead"><strong>' + esc(g.goal) + '</strong>: ' + esc(g.statement) + '</p>' + rows +
      '<p class="note">Floor ' + pd(gb + 'classicalBits', g.classicalBits) + ' classical bits, category ' + pd(gb + 'categoryFloor', g.categoryFloor) + ', set by ' + g.bindingForBits.map(esc).join(' and ') + '.' +
      (hyb ? ' ' + hyb.charAt(0).toUpperCase() + hyb.slice(1) + '.' : '') + (ups ? ' In the model, ' + ups + '.' : '') + '</p></div>';
  });
  $('p-goals').innerHTML = html;
  $('p-what').textContent = p.profile + ', attacker ' + (pSet === 'chosen-content' ? 'can shape the content' : 'cannot shape the content') + ': floor ' + sm.classicalBits + ' classical bits, category ' + sm.categoryFloor + ' against a nominal ' + sm.nominalCategory + ', set by ' + sm.goalsSettingTheBits.join(', ') + '.';
}
ppick.addEventListener('change', profile);
document.querySelectorAll('#p-set button').forEach((btn) => btn.addEventListener('click', () => {
  pSet = btn.dataset.set;
  document.querySelectorAll('#p-set button').forEach((x) => x.setAttribute('aria-pressed', String(x === btn)));
  profile();
}));
profile();

/* ------------------------------------------------------------ the margin: depth limits */
const CATS = D.datasets['ql04-categories'].data.categories.filter((c) => c.quantumGatesLog2AtMaxDepth && c.quantumGatesLog2AtMaxDepth.length);
const DEPTHS = CATS[0].quantumGatesLog2AtMaxDepth.map((q) => q.maxDepthLog2);
let dSel = DEPTHS[1] || DEPTHS[0];
$('d-pick').innerHTML = DEPTHS.map((d) => '<button type="button" data-d="' + esc(d) + '" aria-pressed="' + (d === dSel) + '">2<sup>' + esc(d) + '</sup></button>').join('');
const lab = (w) => (w > 55 ? ' class="in" style="--rest:' + (100 - w).toFixed(2) + '%"' : ' style="left:calc(' + w.toFixed(2) + '% + 6px)"');
function depth() {
  const all = D.datasets['ql04-categories'].data.categories;
  let html = '';
  CATS.forEach((c) => {
    const ci = all.indexOf(c);
    const qi = c.quantumGatesLog2AtMaxDepth.findIndex((q) => q.maxDepthLog2 === dSel);
    const q = c.quantumGatesLog2AtMaxDepth[qi];
    const base = '/categories/' + ci + '/';
    const wc = (Number(c.classicalGatesLog2) / 300) * 100;
    const wq = (Number(q.quantumGatesLog2) / 300) * 100;
    html += '<div class="drow"><div class="dlab">Category ' + esc(c.category) + '</div><div class="dtracks">' +
      '<div class="dtrack"><i class="dc" style="width:' + wc.toFixed(2) + '%"></i><span' + lab(wc) + '>' + dsv('ql04-categories', base + 'classicalGatesLog2', c.classicalGatesLog2) + ' classical</span></div>' +
      '<div class="dtrack"><i class="dq" style="width:' + wq.toFixed(2) + '%"></i><span' + lab(wq) + '>' + dsv('ql04-categories', base + 'quantumGatesLog2AtMaxDepth/' + qi + '/quantumGatesLog2', q.quantumGatesLog2) + ' quantum</span></div></div></div>';
  });
  $('d-bars').innerHTML = html;
}
$('d-pick').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  dSel = b.dataset.d;
  $('d-pick').querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  depth();
});
depth();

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
const total = LAY.reduce((t, f) => Math.max(t, f.off + f.w), 0);
let cells = '';
LAY.forEach((f, k) => { for (let b = 0; b < f.w; b++) cells += '<i data-f="' + k + '" class="' + (f.name === 'padding' ? 'pad' : (k % 2 ? 'b' : 'a')) + '"></i>'; });
$('a-wall').innerHTML = cells;
$('a-fields').innerHTML = LAY.map((f, k) => '<button type="button" data-f="' + k + '" aria-pressed="false">' + esc(f.name) + ' <span class="mono">' + f.w + '</span></button>').join('');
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

/* ------------------------------------------------------------ the verifier: verifications in one transaction */
const CAP = Number(D.figures['ve01-cap'].display.replace(/,/g, ''));
let wSel = '65-code';
function gas() {
  const b = D.datasets['ve01-' + wSel].data;
  const at = b.batchAtCap, over = b.batchOverCap;
  const kmax = Number(at.accepted);
  const est = [0];
  b.batch.forEach((x) => { if (x.estimateGas) est[Number(x.k)] = Number(x.estimateGas); });
  let bricks = '';
  for (let k = 1; k <= kmax; k++) {
    const a = est[k - 1] || 0, z = est[k] || Number(at.gasUsed);
    bricks += '<i style="left:' + (100 * a / CAP).toFixed(3) + '%;width:' + (100 * (z - a) / CAP).toFixed(3) + '%"></i>';
  }
  const last = est[kmax] - est[kmax - 1];
  bricks += '<i class="over" style="left:' + (100 * est[kmax] / CAP).toFixed(3) + '%;width:' + (100 * last / CAP).toFixed(3) + '%"></i><b class="capline"></b>';
  $('w-wall').innerHTML = '<span class="sr" id="w-wall-t">' + kmax + ' verifications fit under the cap; verification ' + over.k + ' ran out of gas.</span>' + bricks;
  const p = 've01-' + wSel;
  const label = { '65-code': 'ML-DSA-65 with a stored key', '65-calldata': 'ML-DSA-65 with its key in calldata', '87-calldata': 'ML-DSA-87 with its key in calldata' }[wSel];
  $('w-what').textContent = label + ': ' + kmax + ' verifications fit in one transaction; verification ' + over.k + ' runs out of gas at the cap.';
  $('w-read').innerHTML =
    '<div><dt>One verification, inside the call</dt><dd class="big">' + fig(p + '-mean') + '</dd><dd class="note">gas, mean of the message cases</dd></div>' +
    '<div><dt>Verifications in one transaction</dt><dd class="big">' + fig(p + '-k') + '</dd><dd class="note">the next one runs out of gas at the cap</dd></div>' +
    '<div><dt>Calldata of one direct check</dt><dd class="big">' + fig(p + '-cd') + '</dd><dd class="note">bytes sent with the transaction</dd></div>';
}
$('w-pick').addEventListener('click', (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  wSel = btn.dataset.b;
  $('w-pick').querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(x === btn)));
  gas();
});
gas();

/* ------------------------------------------------------------ the ledger: recompute the SHA-512 */
$('l-hash').addEventListener('click', async () => {
  const text = document.getElementById('exhibit-data').textContent;
  const out = $('l-verdict');
  try {
    const buf = await crypto.subtle.digest('SHA-512', new TextEncoder().encode(text));
    const hex = Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');
    $('l-now').textContent = hex;
    out.textContent = hex === $('l-built').textContent.trim()
      ? 'Match. The data in this page is, byte for byte, the data it was built with. That is integrity relative to the recorded digest only: it does not show who built the page, that it is the latest version, or that the research is correct. Compare the digest with exhibit-data.json in the exhibit\'s SHA512SUMS from a copy of the repository you trust.'
      : 'No match. The data in this page differs from the data it was built with; do not rely on its figures.';
  } catch (err) {
    out.textContent = 'Your browser did not compute the digest here (' + (err && err.name ? err.name : 'unavailable') + '). The recorded digest can be checked with sha512sum on exhibit-data.json.';
  }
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
}
