// The reading rules of hash-based feasibility 01 (src/hbf.mjs), kept free of imports so that they are tested offline
// (test/hbf_rules.test.mjs): how many SHA-512 blocks a message takes, the compressed address of FIPS 205, how a
// per-call gas figure is taken from several readings, and how a digest reading is classified.
//
// The rule that matters most: a gas figure is kept only with a correct output. A digest that differs from the
// reference, or a call that failed, yields no cost.

/** FIPS 180-4 section 5.1.2: the 128-byte blocks SHA-512 compresses for a message of `len` bytes. */
export function sha512Blocks(len) {
  if (!Number.isSafeInteger(len) || len < 0) throw new Error(`bad length ${len}`);
  return Math.floor((len + 17 + 127) / 128);
}

/** FIPS 205 section 11.2: ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32], 22 bytes of a 32-byte address. */
export function compressAdrs(adrs) {
  if (!(adrs instanceof Uint8Array) || adrs.length !== 32) throw new Error('an address is 32 bytes');
  const out = new Uint8Array(22);
  out[0] = adrs[3];
  out.set(adrs.subarray(8, 16), 1);
  out[9] = adrs[19];
  out.set(adrs.subarray(20, 32), 10);
  return out;
}

/**
 * The gas of one call, from readings [{ reps, gas }] of a loop of `reps` calls. Every pair of consecutive readings
 * must give the same whole number: then the cost is exactly linear in the number of calls and that number is the
 * per-call gas (the function plus the probe's loop step). Anything else is reported as not linear, with the range.
 */
export function perCall(readings) {
  if (!Array.isArray(readings) || readings.length < 2) throw new Error('at least two readings');
  const slopes = [];
  for (let i = 1; i < readings.length; i++) {
    const dr = readings[i].reps - readings[i - 1].reps;
    const dg = readings[i].gas - readings[i - 1].gas;
    if (!(dr > 0)) throw new Error('readings must be in increasing order of reps');
    slopes.push({ dg, dr });
  }
  const exact = slopes.every((s) => s.dg % s.dr === 0);
  const values = slopes.map((s) => Math.floor(s.dg / s.dr));
  const linear = exact && values.every((v) => v === values[0]);
  if (linear) return { linear: true, gas: values[0], fixed: readings[0].gas - values[0] * readings[0].reps };
  return { linear: false, min: Math.min(...values), max: Math.max(...values) };
}

/**
 * One digest reading. `call` is { success, out } with `out` the returned digest as hex (no prefix), `expected` the
 * reference digest. Only CORRECT carries a cost.
 */
export function digestOutcome(call, expected) {
  if (!call || call.success !== true) return 'FAILED';
  const got = String(call.out ?? '').replace(/^0x/, '').toLowerCase();
  const want = String(expected).replace(/^0x/, '').toLowerCase();
  if (want.length !== 128) throw new Error('the reference digest is 64 bytes');
  return got === want ? 'CORRECT' : 'WRONG_DIGEST';
}

/** A deterministic synthetic message of `len` bytes: byte i is (7 * i + 3) mod 256. No secret, no real data. */
export function patternBytes(len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (7 * i + 3) & 0xff;
  return out;
}
