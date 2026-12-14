/* Exact arithmetic for the exhibit's bench: a classical computation in double precision.
 *
 * Grover search keeps N = 2^n real amplitudes for one marked item. The oracle flips the sign of
 * the marked amplitude; the diffusion reflects every amplitude about their mean. These two
 * reflections are exactly what the lab's QL-01 circuits implement (up to a global phase), so the
 * success probability after k iterations equals sin^2((2k+1) asin(1/sqrt N)).
 *
 * CHSH uses the QL-01 convention: each qubit of |Phi+> is measured along cos(t) Z + sin(t) X,
 * so the correlator of settings ta and tb is cos(ta - tb), and S = E(a0,b0) + E(a0,b1) +
 * E(a1,b0) - E(a1,b1).
 *
 * Pure functions only: no DOM, no randomness, no network. Loaded by the page and by node tests.
 */
var QSim = (function () {
  'use strict';

  function start(n, marked) {
    var N = Math.pow(2, n);
    var a = [];
    for (var i = 0; i < N; i++) a.push(1 / Math.sqrt(N));
    return { n: n, N: N, marked: marked, k: 0, phase: 'start', a: a };
  }

  function oracle(s) {
    var a = s.a.slice();
    a[s.marked] = -a[s.marked];
    return { n: s.n, N: s.N, marked: s.marked, k: s.k, phase: 'oracle', a: a };
  }

  function mean(a) {
    var t = 0;
    for (var i = 0; i < a.length; i++) t += a[i];
    return t / a.length;
  }

  function diffuse(s) {
    var m = mean(s.a);
    var a = s.a.map(function (v) { return 2 * m - v; });
    return { n: s.n, N: s.N, marked: s.marked, k: s.k + 1, phase: 'diffuse', a: a };
  }

  function step(s) { return diffuse(oracle(s)); }

  function success(s) { return s.a[s.marked] * s.a[s.marked]; }

  function theory(N, k) {
    var x = Math.sin((2 * k + 1) * Math.asin(1 / Math.sqrt(N)));
    return x * x;
  }

  function optimal(N) { return Math.floor((Math.PI / 4) * Math.sqrt(N)); }

  /* k distinct random classical queries at this N find the item with probability k/N. */
  function classical(N, k) { return Math.min(k, N) / N; }

  function corr(ta, tb) { return Math.cos(ta - tb); }

  function chshS(a0, a1, b0, b1) {
    return corr(a0, b0) + corr(a0, b1) + corr(a1, b0) - corr(a1, b1);
  }

  return {
    grover: { start: start, oracle: oracle, diffuse: diffuse, step: step, success: success,
      theory: theory, optimal: optimal, classical: classical, mean: mean },
    chsh: { corr: corr, S: chshS }
  };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = QSim;
