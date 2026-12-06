// The measured implementations: three builds of the ZKNOX ETHDILITHIUM verifiers (MIT), each pinned to an upstream
// commit, compiled with the vendor's own profile (foundry.toml [profile.default] at both commits: evm osaka, via-IR,
// optimizer runs 1,000,000; the vendor pins solc 0.8.30). Nothing upstream is modified; the harness only reads it.
export const UPSTREAM = {
  repository: 'https://github.com/ZKNoxHQ/ETHDILITHIUM',
  license: 'MIT',
  helperHex: 'test/f1600_170.hex',
  remappings: ['sstore2/=lib/sstore2/contracts/', 'InterfaceVerifier/=lib/InterfaceVerifier/src/'],
};

export const VENDOR_SETTINGS = {
  evmVersion: 'osaka',
  viaIR: true,
  optimizer: { enabled: true, runs: 1_000_000 },
};

/** The vendor's pinned compiler, and the latest release at the time of the measurement (sensitivity only). */
export const COMPILERS = ['0.8.30', '0.8.39'];
export const VENDOR_COMPILER = '0.8.30';

export const IMPLS = [
  {
    id: 'zknox-65-code',
    parameterSet: 'ML-DSA-65',
    keyPlacement: 'code',
    commit: '4c370bb5ff90d98e1ce8fb96f867126f0fbb9046',
    branch: 'mldsa-65',
    entry: 'src/ZKNOX_dilithium65.sol',
    contract: 'ZKNOX_dilithium65',
    js: 'js/mldsa65.js',
    note: 'expanded key deposited once by setKey as two SSTORE2 code halves (2 x 20,160 bytes); verify takes a 40-byte handle',
  },
  {
    id: 'zknox-65-calldata',
    parameterSet: 'ML-DSA-65',
    keyPlacement: 'calldata',
    commit: 'd46aa70004de4ef9cd39c37a14154189d258495a',
    branch: 'mldsa87',
    entry: 'src/ZKNOX_dilithium65.sol',
    contract: 'ZKNOX_dilithium65',
    js: 'js/mldsa65.js',
    note: 'stateless; the 38,112-byte expanded key travels in the calldata of every verification',
  },
  {
    id: 'zknox-87-calldata',
    parameterSet: 'ML-DSA-87',
    keyPlacement: 'calldata',
    commit: 'd46aa70004de4ef9cd39c37a14154189d258495a',
    branch: 'mldsa87',
    entry: 'src/ZKNOX_dilithium87.sol',
    contract: 'ZKNOX_dilithium87',
    js: 'js/mldsa87.js',
    note: 'stateless; the 67,680-byte expanded key travels in the calldata of every verification',
  },
];

/** FIPS 204 sizes (Table 2). */
export const SIZES = {
  'ML-DSA-65': { pk: 1952, sig: 3309, ctildeBytes: 48, k: 6, l: 5, w1Bytes: 768 },
  'ML-DSA-87': { pk: 2592, sig: 4627, ctildeBytes: 64, k: 8, l: 7, w1Bytes: 1024 },
};

export const worktreeOf = (upstreamRoot, impl) => `${upstreamRoot}/z-${impl.commit.slice(0, 8)}`;
