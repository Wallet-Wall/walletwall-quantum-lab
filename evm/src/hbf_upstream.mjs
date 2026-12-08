// Hash-based feasibility 01: the published SHA-512 implementations for the EVM that the study reads or measures, and
// the probes that call them. Kept free of imports so that the pin list is tested offline (test/hbf_rules.test.mjs).
// Each upstream is pinned to one commit and to the SHA-512 of every file read (sha512-upstream.lock.json). All are
// MIT-licensed; none is stated by its authors to be audited.
export const SHA512_UPSTREAM = {
  scl: {
    repository: 'https://github.com/get-smooth/crypto-lib',
    license: 'MIT',
    commit: '5d261bd33446a6eb974f4478e36ff7dacf924120',
    unitPrefix: 'sha512-scl/',
    files: ['src/hash/SCL_sha512.sol', 'external/sha512/Sha2Ext.sol', 'external/sha512/LibBytes.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  nitro: {
    repository: 'https://github.com/base/nitro-validator',
    license: 'MIT',
    commit: '0ea0d12366b4fa44f9e07e4755f2ad36561cb674',
    unitPrefix: 'sha512-nitro/',
    files: ['src/Sha2Ext.sol', 'src/LibBytes.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  rarimo: {
    repository: 'https://github.com/rarimo/passport-contracts',
    license: 'MIT',
    commit: '49a66b380b7e46a465f3623424b89440f63de50d',
    unitPrefix: 'sha512-rarimo/',
    files: ['contracts/utils/SHA512.sol'],
    records: ['LICENSE'],
    measured: true,
  },
  // Read, not measured: the file's own header says the work is not working yet and takes whole 64-bit words only.
  fcl: {
    repository: 'https://github.com/rdubois-crypto/FreshCryptoLib',
    license: 'MIT',
    commit: 'b1bf47c4c9d120e7cf8502af40f9eed36dd7a6be',
    unitPrefix: 'sha512-fcl/',
    files: ['solidity/src/FCL_sha512.sol'],
    records: ['LICENSE'],
    measured: false,
  },
};

/** The same optimizer settings without the IR pipeline: a sensitivity build of the SHA-512 probes only. */
export const LEGACY_SETTINGS = { evmVersion: 'cancun', viaIR: false, optimizer: { enabled: true, runs: 200 } };

/** The probe contracts: one entry point each (`digest`), and the verifier's own hash functions (`primitives`). */
export const HBF_PROBES = [
  { id: 'primitives', unit: 'probe/HbfPrimitives.sol', contract: 'HbfPrimitives', upstream: 'verifier', profiles: ['ir'] },
  { id: 'skale', unit: 'probe/Sha512Skale.sol', contract: 'Sha512Skale', upstream: 'verifier', profiles: ['ir', 'legacy'] },
  { id: 'scl', unit: 'probe/Sha512Scl.sol', contract: 'Sha512Scl', upstream: 'scl', profiles: ['ir', 'legacy'] },
  { id: 'nitro', unit: 'probe/Sha512Nitro.sol', contract: 'Sha512Nitro', upstream: 'nitro', profiles: ['ir', 'legacy'] },
  { id: 'rarimo', unit: 'probe/Sha512Rarimo.sol', contract: 'Sha512Rarimo', upstream: 'rarimo', profiles: ['ir', 'legacy'] },
];
