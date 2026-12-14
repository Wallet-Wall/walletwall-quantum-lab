// The replay gates of the independent recount (Node.js built-ins only; pure functions, tested by
// evm/test/vreg_gates.test.mjs). A replay of a baseline build is exact only if, besides the sealed outcome and gas on
// every input, it deployed the sealed runtime bytes, was read through the sealed forwarding probe, and shows the
// complete key inventory the baseline holds for its lineage. Written apart from the Python comparison; it shares its
// rules, not its code.

const DIGEST = /^[0-9a-f]{128}$/;

/** Two SHA-512 digests that are both present, well formed and equal. A missing digest equals nothing, another missing
 *  digest included. */
export const sameDigest = (a, b) => typeof a === 'string' && typeof b === 'string' && DIGEST.test(a) && a === b;

/** A key record as the gates read it: [prepared, key-argument digest or null]. */
const reading = (prepared, blob) => [prepared === true, prepared === true && blob ? String(blob) : null];

/** The key inventory the sealed baseline holds for one entry: public-key digest -> [prepared, digest or null].
 *  Throws on a baseline that holds one key twice for the entry. */
export function baselineInventory(baseKeys, entry) {
  const out = {};
  for (const k of baseKeys) {
    const z = k.zknox?.[entry];
    if (z === undefined || z === null) continue;
    if (Object.hasOwn(out, k.pkSha512)) throw new Error(`the baseline holds two key records for ${k.pkSha512.slice(0, 16)} under ${entry}`);
    out[k.pkSha512] = reading(z.prepared, z.blobSha512);
  }
  return out;
}

/** The run's key records of one build (its commit and key-preparation module): the first record of each key, and
 *  the keys recorded more than once. */
export function keyRecords(records, commit, js) {
  const first = {};
  const repeated = new Set();
  for (const k of records) {
    if (k.commit !== commit || k.js !== js) continue;
    if (Object.hasOwn(first, k.pkSha512)) repeated.add(k.pkSha512);
    else first[k.pkSha512] = reading(k.prepared, k.blobSha512);
  }
  return { records: first, repeated: [...repeated].sort() };
}

/** A replay's key records against the baseline's inventory: keys the run does not record, keys the baseline does not
 *  hold, keys recorded twice, and keys whose preparation status or key-argument digest differs (a prepared key
 *  without a well-formed digest on either side differs). */
export function inventoryCheck(expected, observed, repeated) {
  const e = Object.keys(expected);
  const o = Object.keys(observed);
  const differing = [];
  for (const pk of e.filter((x) => Object.hasOwn(observed, x)).sort()) {
    const [ep, eb] = expected[pk];
    const [op, ob] = observed[pk];
    if (ep !== op || (ep && !sameDigest(eb, ob))) differing.push(pk);
  }
  return {
    missing: e.filter((x) => !Object.hasOwn(observed, x)).sort(),
    unexpected: o.filter((x) => !Object.hasOwn(expected, x)).sort(),
    duplicate: [...repeated].sort(),
    differing,
  };
}

/** The inventory is complete: the baseline holds at least one key for the entry and nothing is missing, unexpected,
 *  repeated or different. */
export const inventoryComplete = (expected, check) =>
  Object.keys(expected).length > 0 && check.missing.length === 0 && check.unexpected.length === 0 && check.duplicate.length === 0 && check.differing.length === 0;
