// Signature margins 01: an independent recount of the sealed model artifact.
//
// Usage: node tools/sigm_recount.mjs ARTIFACT.json
//
// Shares no code with the Python model. Every bySignatureCount row is recomputed from the
// artifact's own inputs with integer arithmetic (BigInt fixed point, 1,400 fractional bits),
// where the model uses 60-digit decimals: the binomial expectation, its base-2 logarithm, the
// difference from 8n and the ideal Grover iteration exponent. The message-binding rows, the
// standards cells and the published-figure tallies are recounted from the artifact's own rows.
// The thresholds are not recomputed here: they are compared with published figures instead.
//
// Node.js built-ins only. Exit 0 when every recounted value equals the sealed one, 1 otherwise,
// 64 on a usage error. The last line printed is `recount {json}` with this program's own tallies.

import { readFileSync } from 'node:fs';

const P = 1400n; // fractional bits
const ONE = 1n << P;
const MAX_LOG2_MEAN = 26;

const mul = (x, y) => (x * y) >> P;
function powFixed(x, k) {
  let result = ONE;
  let base = x;
  for (let e = BigInt(k); e > 0n; e >>= 1n) {
    if (e & 1n) result = mul(result, base);
    base = mul(base, base);
  }
  return result;
}

// What is left of a falling sequence of weights after `next`, whose ratio to `previous` only
// falls: at most next r / (1 - r) with r = next / previous. Null while the weights still rise.
const tailBound = (previous, next) => (next < previous ? (next * next) / (previous - next) + 1n : null);

// E[(1 - u^G)^k], G ~ Binomial(q, 2^-h), as a pair of fixed-point sums (numerator, weights).
function expectation(h, a, k, q) {
  const u = ONE - (ONE >> BigInt(a));
  const odds = (1n << BigInt(h)) - 1n;
  let mode = (q + 1n) >> BigInt(h);
  if (mode > q) mode = q;
  const uMode = powFixed(u, mode);
  const covered = (p) => powFixed(ONE - p, k);
  let weights = ONE;
  let numerator = covered(uMode);
  // Upward: w(g+1) = w(g) (q - g) / ((g + 1) odds).
  let w = ONE;
  let p = uMode;
  for (let g = mode; g < q; g += 1n) {
    const next = (w * (q - g)) / ((g + 1n) * odds);
    const bound = tailBound(w, next);
    w = next;
    p = mul(p, u);
    weights += w;
    numerator += mul(w, covered(p));
    if (w === 0n || (bound !== null && bound < numerator >> 170n)) break;
  }
  // Downward: w(g-1) = w(g) g odds / (q - g + 1).
  w = ONE;
  p = uMode;
  for (let g = mode; g > 0n; g -= 1n) {
    const next = (w * g * odds) / (q - g + 1n);
    const bound = tailBound(w, next);
    w = next;
    p = (p << P) / u;
    weights += w;
    numerator += mul(w, covered(p));
    if (w === 0n || (bound !== null && bound < numerator >> 170n)) break;
  }
  return [numerator, weights];
}

// log2 of a positive BigInt as a fixed-point number with F fractional bits.
const F = 96n;
function log2Fixed(x) {
  const length = BigInt(x.toString(2).length);
  let integer = length - 1n;
  // Mantissa in [1, 2) with 300 bits.
  const M = 300n;
  let m = length - 1n >= M ? x >> (length - 1n - M) : x << (M - (length - 1n));
  let fraction = 0n;
  for (let i = 0n; i < F; i += 1n) {
    m = (m * m) >> M;
    fraction <<= 1n;
    if (m >> (M + 1n)) {
      fraction |= 1n;
      m >>= 1n;
    }
  }
  return (integer << F) + fraction;
}

// A rational p/q as plain decimal text at `digits` places, half to even, zeros trimmed.
function fixedText(p, q, digits) {
  if (q < 0n) [p, q] = [-p, -q];
  const negative = p < 0n;
  if (negative) p = -p;
  const scale = 10n ** BigInt(digits);
  let whole = (p * scale) / q;
  const twice = 2n * ((p * scale) % q);
  if (twice > q || (twice === q && (whole & 1n))) whole += 1n;
  const head = whole / scale;
  const tail = (whole % scale).toString().padStart(digits, '0').replace(/0+$/, '');
  const text = tail ? `${head}.${tail}` : `${head}`;
  return negative && whole !== 0n ? `-${text}` : text;
}

function decimalToRational(text) {
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(text);
  if (!m) throw new Error(`not a decimal: ${text}`);
  const digits = (m[3] ?? '').length;
  const value = BigInt(m[2] + (m[3] ?? ''));
  return [m[1] ? -value : value, 10n ** BigInt(digits)];
}

const count = (text) => {
  if (typeof text !== 'string' || !/^(0|[1-9]\d{0,8})$/.test(text)) throw new Error(`not a count: ${text}`);
  return Number(text);
};

function recount(artifact) {
  const inputs = artifact.inputs;
  const results = artifact.results;
  const differences = [];
  const tally = { rowsRecounted: 0, rowsNotComputed: 0, valuesCompared: 0, bindingRows: 0, standardsCells: 0, publishedRows: 0, publishedAgreeing: 0 };
  const same = (where, sealed, mine) => {
    tally.valuesCompared += 1;
    if (sealed !== mine) differences.push({ where, sealed, recounted: mine });
  };
  const [piNum, piDen] = decimalToRational(results.constants.log2PiOver4);
  const counts = inputs.signatureCountsLog2.map(count);
  if (results.parameterSets.length !== inputs.parameterSets.length) differences.push({ where: 'parameterSets', sealed: results.parameterSets.length, recounted: inputs.parameterSets.length });
  inputs.parameterSets.forEach((set, index) => {
    const sealedSet = results.parameterSets[index] ?? {};
    const [n, h, hp, a, k, m, limit] = ['n', 'h', 'hp', 'a', 'k', 'm', 'limitLog2'].map((key) => count(set[key]));
    same(`${set.name}/name`, sealedSet.name, set.name);
    const rows = sealedSet.bySignatureCount ?? [];
    same(`${set.name}/rows`, rows.length, counts.length);
    counts.forEach((x, i) => {
      const row = rows[i] ?? {};
      const where = `${set.name}/2^${x}`;
      same(`${where}/signaturesLog2`, row.signaturesLog2, String(x));
      same(`${where}/withinLimit`, row.withinLimit, x <= limit);
      same(`${where}/meanPerFewTimeKeyLog2`, row.meanPerFewTimeKeyLog2, String(x - h));
      if (x - h > MAX_LOG2_MEAN) {
        tally.rowsNotComputed += 1;
        same(`${where}/status`, row.status, 'NOT_COMPUTED');
        same(`${where}/noFigure`, 'fewTimeExponentBits' in row, false);
        return;
      }
      tally.rowsRecounted += 1;
      same(`${where}/status`, row.status, 'COMPUTED');
      const [numerator, weights] = expectation(h, a, k, 1n << BigInt(x));
      // bits = log2(weights) - log2(numerator), with F fractional bits.
      const bits = log2Fixed(weights) - log2Fixed(numerator);
      const den = 1n << F;
      same(`${where}/fewTimeExponentBits`, row.fewTimeExponentBits, fixedText(bits, den, 4));
      same(`${where}/exponentMinusHashBits`, row.exponentMinusHashBits, fixedText(bits - ((8n * BigInt(n)) << F), den, 4));
      same(`${where}/fewTimeComponentBelowHashBits`, row.fewTimeComponentBelowHashBits, bits < (8n * BigInt(n)) << F);
      same(`${where}/idealGroverIterationsLog2`, row.idealGroverIterationsLog2, fixedText(bits * piDen + 2n * den * piNum, 2n * den * piDen, 4));
    });
    const binding = sealedSet.messageBinding ?? {};
    const used = k * a + h;
    const formula = Math.ceil((h - hp) / 8) + Math.ceil(hp / 8) + Math.ceil((k * a) / 8);
    tally.bindingRows += 1;
    same(`${set.name}/digestBytesByFormula`, binding.digestBytesByFormula, String(formula));
    same(`${set.name}/digestBytesStated`, binding.digestBytesStated, String(m));
    same(`${set.name}/digestBitsUsedBySigning`, binding.digestBitsUsedBySigning, String(used));
    same(`${set.name}/collisionExponentOnDigestLength`, binding.collisionExponentOnDigestLength, fixedText(BigInt(8 * m), 2n, 1));
    same(`${set.name}/collisionExponentOnBitsUsed`, binding.collisionExponentOnBitsUsed, fixedText(BigInt(used), 2n, 1));
    same(`${set.name}/digestLengthCollisionBelowHashBits`, binding.digestLengthCollisionBelowHashBits, 4 * m < 8 * n);
    same(`${set.name}/bitsUsedCollisionBelowHashBits`, binding.bitsUsedCollisionBelowHashBits, used < 16 * n);
  });
  const notBelow = new Set(inputs.normative.setsNotBelow);
  const normativeSets = inputs.parameterSets.filter((s) => s.source === inputs.normative.source);
  const cells = results.standardsAgreement.cells;
  same('standardsAgreement/cells', cells.length, normativeSets.length);
  let allAgree = cells.length > 0;
  normativeSets.forEach((set, i) => {
    const cell = cells[i] ?? {};
    const [n, h, a, k, m] = ['n', 'h', 'a', 'k', 'm'].map((key) => count(set[key]));
    const below = !notBelow.has(set.name);
    tally.standardsCells += 1;
    same(`standards/${set.name}/standardSaysBelow`, cell.standardSaysBelow, below);
    same(`standards/${set.name}/digestLengthReadingAgrees`, cell.digestLengthReadingAgrees, 4 * m < 8 * n === below);
    same(`standards/${set.name}/bitsUsedReadingAgrees`, cell.bitsUsedReadingAgrees, k * a + h < 16 * n === below);
    allAgree = allAgree && cell.digestLengthReadingAgrees === true && cell.bitsUsedReadingAgrees === true && cell.digestBytesFollowFormula === true;
  });
  same('standardsAgreement/allAgree', results.standardsAgreement.allAgree, allAgree);
  const published = results.publishedAgreement;
  same('publishedAgreement/rows', published.rows.length, inputs.publishedThresholds.rows.length);
  published.rows.forEach((row, i) => {
    const source = inputs.publishedThresholds.rows[i] ?? {};
    tally.publishedRows += 1;
    const stated = fixedText(BigInt(count(source.publishedHundredths)), 100n, 2);
    same(`published/${row.id}/id`, row.id, source.id);
    same(`published/${row.id}/published`, row.published, stated);
    same(`published/${row.id}/agrees`, row.agrees, row.computed === stated);
    if (row.computed === stated) tally.publishedAgreeing += 1;
  });
  same('publishedAgreement/rowsCompared', published.rowsCompared, String(tally.publishedRows));
  same('publishedAgreement/rowsAgreeing', published.rowsAgreeing, String(tally.publishedAgreeing));
  same('publishedAgreement/allAgree', published.allAgree, tally.publishedRows > 0 && tally.publishedAgreeing === tally.publishedRows);
  return { tally, differences };
}

export { expectation, fixedText, log2Fixed, recount };

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  if (process.argv.length !== 3) {
    console.error('usage: node tools/sigm_recount.mjs ARTIFACT.json');
    process.exit(64);
  }
  const artifact = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const { tally, differences } = recount(artifact);
  for (const d of differences.slice(0, 40)) console.log(`DIFFERENT ${d.where}: sealed ${JSON.stringify(d.sealed)} recounted ${JSON.stringify(d.recounted)}`);
  console.log(`recount ${JSON.stringify({ ...tally, differences: differences.length })}`);
  process.exit(differences.length === 0 && tally.rowsRecounted > 0 ? 0 : 1);
}
