// EVM ML-DSA conformance 01: the second on-chain ML-DSA verifier, skalenetwork/mldsa-solidity (MIT), pinned to one
// commit with the two submodule commits it records (OpenZeppelin for IERC165 only, pq-verifier-interface). Compiled with
// the vendor's profile (foundry.toml [profile.default]: solc 0.8.37, via-IR, optimizer runs 200; it names no EVM version,
// and the lab compiles this vendor's code for cancun, as diverse authorization 01 did for its SLH-DSA verifier). Nothing
// upstream is modified; the harness only reads it. The vendor states the code is unaudited. Import-free on purpose, so
// that its constants can be tested with nothing installed.
export const EMC_UPSTREAM = {
  verifier: {
    repository: 'https://github.com/skalenetwork/mldsa-solidity',
    license: 'MIT',
    commit: '088fee22dcacfc788fbf79bcc1b62daf4f26a5cf',
    unitPrefix: 'src/',
    sourceDir: 'src',
    records: ['README.md', 'CHANGELOG.md', 'foundry.toml', 'remappings.txt', '.gitmodules', 'LICENSE'],
  },
  openzeppelin: {
    repository: 'https://github.com/OpenZeppelin/openzeppelin-contracts',
    license: 'MIT',
    commit: 'acd4ff74de833399287ed6b31b4debf6b2b35527',
    unitPrefix: 'lib/openzeppelin-contracts/contracts/',
    sourceDir: 'contracts',
    records: ['LICENSE'],
  },
  interface: {
    repository: 'https://github.com/skalenetwork/pq-verifier-interface',
    license: 'MIT',
    commit: '6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02',
    unitPrefix: 'lib/pq-verifier-interface/src/',
    sourceDir: 'src',
    records: ['LICENSE'],
  },
};

/** The vendor's remappings.txt, rewritten to the unit names above (as Foundry resolves them inside the repository). */
export const EMC_REMAPPINGS = [
  '@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/',
  'pq-verifier-interface/=lib/pq-verifier-interface/src/',
];
export const EMC_VENDOR_SETTINGS = { evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 200 } };
export const EMC_VENDOR_COMPILER = '0.8.37';

/** IMLDSAVerifier's ParamSet values (src/IMLDSAVerifier.sol). */
export const PARAM_SET = { 'ML-DSA-65': 1, 'ML-DSA-87': 2 };
/** MLDSAKeyFactory: the number of A parts per set (MLDSAKeys.aPartCount). */
export const A_PARTS = { 'ML-DSA-65': 1, 'ML-DSA-87': 2 };

/** The verifier entries measured, in report order. `ctx`: whether the entry takes a context string. */
export const ENTRIES = [
  { id: 'zknox-65-code', vendor: 'ZKNOX', sets: ['ML-DSA-65'], ctx: true, key: 'expanded key, deposited as code by setKey (40-byte handle)', build: 'vendor' },
  { id: 'zknox-65-calldata', vendor: 'ZKNOX', sets: ['ML-DSA-65'], ctx: true, key: 'expanded key in calldata', build: 'vendor' },
  { id: 'zknox-87-calldata', vendor: 'ZKNOX', sets: ['ML-DSA-87'], ctx: true, key: 'expanded key in calldata', build: 'vendor' },
  { id: 'skale-verifier-full', vendor: 'SKALE', sets: ['ML-DSA-65', 'ML-DSA-87'], ctx: false, key: 'raw public key; no factory, full computation', build: 'vendor' },
  { id: 'skale-verifier-registered', vendor: 'SKALE', sets: ['ML-DSA-65', 'ML-DSA-87'], ctx: false, key: 'raw public key; precomputation registered with the factory', build: 'vendor' },
  { id: 'skale-factory-ctx', vendor: 'SKALE', sets: ['ML-DSA-65', 'ML-DSA-87'], ctx: true, key: 'keccak256 of the raw key; the factory\'s precomputation', build: 'vendor' },
  { id: 'skale-library-full', vendor: 'SKALE', sets: ['ML-DSA-65', 'ML-DSA-87'], ctx: true, key: 'raw public key; the library\'s full computation, called from a harness contract', build: 'harness' },
];
