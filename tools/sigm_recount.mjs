// Signature margins 01: an independent recount of the sealed model artifact.
//
// Usage: node tools/sigm_recount.mjs ARTIFACT.json
//
// Shares no code and no method with the Python model. The model sums the coverage probability
// outward from its largest term in 60-digit decimals. This program evaluates the same quantity
// in closed form by inclusion and exclusion,
//
//     epsilon = sum over j of (-1)^j C(k, j) (1 - 2^-h (1 - u^j))^q,   u = 1 - 2^-a,
//
// and its Poisson form sum (-1)^j C(k, j) exp(-lambda (1 - u^j)), in BigInt fixed point with
// 2,048 fractional bits and its own power, exponential and logarithm. From the artifact's own
// inputs it recomputes every exponent row, confirms every threshold and every published-figure
// row by evaluating the two points that bracket it, and recounts the message-binding rows, the
// standards cells and the tallies. The constant log2(pi/4) is computed here from the digits of pi.
//
// Node.js built-ins only. Exit 0 when every recounted value equals the sealed one, 1 otherwise,
// 64 on a usage error. The last line printed is `recount {json}` with this program's own tallies.

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const P = 2048n; // fractional bits
const ONE = 1n << P;
const MAX_LOG2_MEAN = 26;
const MAX_EXPONENT_AT_ONE = 900; // h + a k: far inside what 2,048 bits resolve after cancellation
const PI_50 = 31415926535897932384626433832795028841971693993751n; // pi x 10^49
const GROVER_MIN_EXPONENT = 2n;

const mul = (x, y) => (x * y) >> P;
function powFixed(x, e) {
  let result = ONE;
  let base = x;
  for (let n = BigInt(e); n > 0n; n >>= 1n) {
    if (n & 1n) result = mul(result, base);
    base = mul(base, base);
  }
  return result;
}

// exp(-y) for a fixed-point y >= 0: halve the argument until it is below 2^-16, sum the series, square back.
function expNeg(y) {
  let halvings = 0n;
  let r = y;
  while (r > ONE >> 16n) {
    r >>= 1n;
    halvings += 1n;
  }
  let term = ONE;
  let sum = ONE;
  for (let n = 1n; term !== 0n; n += 1n) {
    term = -mul(term, r) / n;
    sum += term;
  }
  for (let i = 0n; i < halvings && sum !== 0n; i += 1n) sum = mul(sum, sum);
  return sum;
}

// ln 2 = 2 atanh(1/3) = 2 sum (1/3)^(2i+1) / (2i+1).
const LN2 = (() => {
  let power = ONE / 3n;
  let sum = 0n;
  for (let i = 0n; power !== 0n; i += 1n) {
    sum += power / (2n * i + 1n);
    power /= 9n;
  }
  return 2n * sum;
})();

function binomials(k) {
  const row = [1n];
  for (let j = 1; j <= k; j += 1) row.push((row[j - 1] * BigInt(k - j + 1)) / BigInt(j));
  return row;
}

function guard(h, a, k) {
  if (h + a * k > MAX_EXPONENT_AT_ONE) throw new Error(`h + a k = ${h + a * k} is beyond this program's precision`);
}

// The coverage probability after q signatures, G ~ Binomial(q, 2^-h), as a fixed-point number.
function closedBinomial(h, a, k, q) {
  guard(h, a, k);
  const u = ONE - (ONE >> BigInt(a));
  const c = binomials(k);
  let total = 0n;
  let uj = ONE;
  for (let j = 0; j <= k; j += 1) {
    const term = c[j] * powFixed(ONE - ((ONE - uj) >> BigInt(h)), q);
    total += j % 2 === 0 ? term : -term;
    uj = mul(uj, u);
  }
  return total;
}

// The same with G ~ Poisson(2^(x/1000 - h)); x is log2 of the signature count in thousandths.
function closedPoisson(h, a, k, thousandths) {
  guard(h, a, k);
  const whole = Math.floor(thousandths / 1000);
  const fraction = BigInt(thousandths - 1000 * whole);
  // 2^(fraction/1000) = 1 / exp(-(fraction/1000) ln 2).
  const twoToFraction = (ONE << P) / expNeg((LN2 * fraction) / 1000n);
  const shift = BigInt(whole - h);
  const mean = shift >= 0n ? twoToFraction << shift : twoToFraction >> -shift;
  const u = ONE - (ONE >> BigInt(a));
  const c = binomials(k);
  let total = 0n;
  let uj = ONE;
  for (let j = 0; j <= k; j += 1) {
    const term = c[j] * expNeg(mul(mean, ONE - uj));
    total += j % 2 === 0 ? term : -term;
    uj = mul(uj, u);
  }
  return total;
}

// "The exponent is at least `level` bits" is epsilon <= 2^-level: no logarithm is needed.
const holds = (h, a, k, thousandths, level) => closedPoisson(h, a, k, thousandths) <= ONE >> BigInt(level);

// log2 of a positive BigInt as a fixed-point number with F fractional bits.
const F = 96n;
function log2Fixed(x) {
  const length = BigInt(x.toString(2).length);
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
  return ((length - 1n) << F) + fraction;
}

// A rational p/q as plain decimal text at `digits` places, half to even, zeros trimmed.
function fixedText(p, q, digits) {
  if (q < 0n) [p, q] = [-p, -q];
  const negative = p < 0n;
  if (negative) p = -p;
  const scale = 10n ** BigInt(digits);
  let whole = (p * scale) / q;
  const twice = 2n * ((p * scale) % q);
  if (twice > q || (twice === q && whole & 1n)) whole += 1n;
  const head = whole / scale;
  const tail = (whole % scale).toString().padStart(digits, '0').replace(/0+$/, '');
  const text = tail ? `${head}.${tail}` : `${head}`;
  return negative && whole !== 0n ? `-${text}` : text;
}

const count = (text) => {
  if (typeof text !== 'string' || !/^(0|[1-9]\d{0,8})$/.test(text)) throw new Error(`not a count: ${text}`);
  return Number(text);
};

// "27.24" -> 2724 (hundredths); null stays null.
function hundredths(text) {
  if (text === null) return null;
  const m = /^(\d+)(?:\.(\d{1,2}))?$/.exec(text);
  if (!m) throw new Error(`not a figure in hundredths: ${text}`);
  return Number(m[1]) * 100 + Number((m[2] ?? '0').padEnd(2, '0'));
}

function recount(artifact) {
  const inputs = artifact.inputs;
  const results = artifact.results;
  const differences = [];
  const tally = {
    rowsRecounted: 0,
    rowsNotComputed: 0,
    figuresRecomputed: 0,
    groverFiguresWithheld: 0,
    thresholdsConfirmed: 0,
    publishedRows: 0,
    publishedConfirmed: 0,
    publishedAgreeing: 0,
    bindingRows: 0,
    standardsCells: 0,
    valuesCompared: 0,
  };
  const same = (where, sealed, mine) => {
    tally.valuesCompared += 1;
    if (sealed !== mine) differences.push({ where, sealed, recounted: mine });
  };
  // log2(pi/4) = log2(pi x 10^49) - log2(10^49) - 2, fixed at 12 places as the model fixes it.
  const piDen = 10n ** 12n;
  const [piText, piNum] = (() => {
    const value = log2Fixed(PI_50) - log2Fixed(10n ** 49n) - (2n << F);
    const text = fixedText(value, 1n << F, 12);
    return [text, BigInt(text.replace('.', '').replace('-', '')) * -1n * 10n ** BigInt(12 - (text.split('.')[1] ?? '').length)];
  })();
  same('constants/log2PiOver4', results.constants.log2PiOver4, piText);
  const counts = inputs.signatureCountsLog2.map(count);
  same('parameterSets', results.parameterSets.length, inputs.parameterSets.length);
  let everyDigestFollows = true;
  inputs.parameterSets.forEach((set, index) => {
    const sealedSet = results.parameterSets[index] ?? {};
    const [n, h, hp, a, k, m, limit] = ['n', 'h', 'hp', 'a', 'k', 'm', 'limitLog2'].map((key) => count(set[key]));
    const hashBits = (8n * BigInt(n)) << F;
    const den = 1n << F;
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
        same(`${where}/noFigure`, 'fewTimeExponentBits' in row || 'idealGroverIterationsLog2' in row, false);
        return;
      }
      tally.rowsRecounted += 1;
      same(`${where}/status`, row.status, 'COMPUTED');
      const bits = (P << F) - log2Fixed(closedBinomial(h, a, k, 1n << BigInt(x)));
      same(`${where}/fewTimeExponentBits`, row.fewTimeExponentBits, fixedText(bits, den, 4));
      same(`${where}/exponentMinusHashBits`, row.exponentMinusHashBits, fixedText(bits - hashBits, den, 4));
      same(`${where}/fewTimeComponentBelowHashBits`, row.fewTimeComponentBelowHashBits, bits < hashBits);
      tally.figuresRecomputed += 2;
      if (bits < GROVER_MIN_EXPONENT << F) {
        // An iteration count means nothing when a fresh digest is covered with probability above 1/4.
        tally.groverFiguresWithheld += 1;
        same(`${where}/groverStatus`, row.groverStatus, 'NOT_APPLICABLE');
        same(`${where}/idealGroverIterationsLog2`, row.idealGroverIterationsLog2, null);
      } else {
        tally.figuresRecomputed += 1;
        same(`${where}/groverStatus`, row.groverStatus, 'COMPUTED');
        same(`${where}/idealGroverIterationsLog2`, row.idealGroverIterationsLog2, fixedText(bits * piDen + 2n * den * piNum, 2n * den * piDen, 4));
      }
    });
    const levels = inputs.levels[String(n)].map(count);
    const thresholds = sealedSet.thresholds ?? [];
    same(`${set.name}/thresholds`, thresholds.length, levels.length);
    levels.forEach((level, i) => {
      const t = thresholds[i] ?? {};
      const where = `${set.name}/level ${level}`;
      same(`${where}/levelBits`, t.levelBits, String(level));
      same(`${where}/status`, t.status, 'COMPUTED');
      const x = hundredths(t.largestSignaturesLog2 ?? null);
      // The sealed value is confirmed, not searched for: the level must hold there and fail one hundredth on.
      const confirmed = x === null ? !holds(h, a, k, 0, level) : holds(h, a, k, 10 * x, level) && !holds(h, a, k, 10 * (x + 1), level);
      same(`${where}/largestSignaturesLog2 holds there and fails one hundredth on`, confirmed, true);
      same(`${where}/holdsAtOneSignature`, t.holdsAtOneSignature, x !== null);
      same(`${where}/minusStatedLimitLog2`, t.minusStatedLimitLog2, x === null ? null : fixedText(BigInt(x - 100 * limit), 100n, 2));
      if (confirmed) tally.thresholdsConfirmed += 1;
    });
    const binding = sealedSet.messageBinding ?? {};
    const used = k * a + h;
    const formula = Math.ceil((h - hp) / 8) + Math.ceil(hp / 8) + Math.ceil((k * a) / 8);
    everyDigestFollows = everyDigestFollows && formula === m;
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
  let allAgree = normativeSets.length > 0;
  normativeSets.forEach((set, i) => {
    const cell = cells[i] ?? {};
    const [n, h, hp, a, k, m] = ['n', 'h', 'hp', 'a', 'k', 'm'].map((key) => count(set[key]));
    const below = !notBelow.has(set.name);
    const follows = Math.ceil((h - hp) / 8) + Math.ceil(hp / 8) + Math.ceil((k * a) / 8) === m;
    tally.standardsCells += 1;
    same(`standards/${set.name}/standardSaysBelow`, cell.standardSaysBelow, below);
    same(`standards/${set.name}/digestLengthReadingAgrees`, cell.digestLengthReadingAgrees, 4 * m < 8 * n === below);
    same(`standards/${set.name}/bitsUsedReadingAgrees`, cell.bitsUsedReadingAgrees, k * a + h < 16 * n === below);
    same(`standards/${set.name}/digestBytesFollowFormula`, cell.digestBytesFollowFormula, follows);
    allAgree = allAgree && 4 * m < 8 * n === below && k * a + h < 16 * n === below && follows;
  });
  same('standardsAgreement/allAgree', results.standardsAgreement.allAgree, allAgree);
  same('standardsAgreement/everyStatedDigestLengthFollowsTheFormula', results.standardsAgreement.everyStatedDigestLengthFollowsTheFormula, everyDigestFollows);
  const published = results.publishedAgreement;
  same('publishedAgreement/rows', published.rows.length, inputs.publishedThresholds.rows.length);
  inputs.publishedThresholds.rows.forEach((source, i) => {
    const row = published.rows[i] ?? {};
    const [h, a, k, level, stated] = ['h', 'a', 'k', 'level', 'publishedHundredths'].map((key) => count(source[key]));
    tally.publishedRows += 1;
    same(`published/${source.id}/id`, row.id, source.id);
    same(`published/${source.id}/published`, row.published, fixedText(BigInt(stated), 100n, 2));
    // The tool prints the number of half-hundredth points at which its level holds: the sealed value is
    // confirmed when the level holds half a hundredth below it and fails half a hundredth above it.
    const x = hundredths(row.computed ?? null);
    const confirmed = x !== null && (x === 0 || holds(h, a, k, 10 * x - 5, level)) && !holds(h, a, k, 10 * x + 5, level);
    same(`published/${source.id}/computed holds half a hundredth below and fails half a hundredth above`, confirmed, true);
    same(`published/${source.id}/agrees`, row.agrees, x === stated);
    if (confirmed) tally.publishedConfirmed += 1;
    if (x === stated) tally.publishedAgreeing += 1;
  });
  same('publishedAgreement/rowsCompared', published.rowsCompared, String(tally.publishedRows));
  same('publishedAgreement/rowsAgreeing', published.rowsAgreeing, String(tally.publishedAgreeing));
  same('publishedAgreement/allAgree', published.allAgree, tally.publishedRows > 0 && tally.publishedAgreeing === tally.publishedRows);
  return { tally, differences };
}

export { closedBinomial, closedPoisson, expNeg, fixedText, holds, log2Fixed, recount };

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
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
