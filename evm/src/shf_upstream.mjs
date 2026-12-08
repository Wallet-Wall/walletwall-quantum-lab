// Stateful hash feasibility 01: the published sources the study reads or measures, and how they are built. Kept free
// of imports so that the pin list is tested offline (test/shf_rules.test.mjs). Each upstream is pinned to one commit
// and to the SHA-512 of every file read (lms-upstream.lock.json). Nothing upstream is modified and nothing is carried
// in this repository.
export const LMS_UPSTREAM = {
  // The LMS and HSS verifier measured here. Its files call themselves research code that is not audited. The
  // repository's LICENSE file at this commit is the MIT licence; the commit is the release (v2.3) its authors' paper
  // names.
  verifier: {
    repository: 'https://github.com/Siemingfong/pq-iot-auth',
    license: 'MIT',
    commit: 'e2ef8fa253de72c413386d1c2db977d22ddb2ed7',
    release: 'v2.3',
    directory: 'pq-iot-auth',
    unitPrefix: 'pq-iot-auth/',
    files: ['onchain/LMSVerifier.sol', 'onchain/LMSVerifier2.sol', 'onchain/LMSVerifier3.sol'],
    records: ['LICENSE', 'README.md', 'CHANGELOG.md', 'CITATION.cff', 'onchain/test_lms3.mjs', 'onchain/lms_signer.py', 'onchain/package.json', 'onchain/pq_gasbench3.mjs', 'onchain/pq_gasbench4.mjs', 'onchain/results3/pq3_results.json', 'onchain/results4/pq4_results.json'],
  },
  // NIST's own LMS signature verification vectors, at the commit the laboratory's other NIST vectors are pinned to.
  vectors: {
    repository: 'https://github.com/usnistgov/ACVP-Server',
    license: 'NIST software statement (see THIRD-PARTY-NOTICES.md)',
    commit: 'c719d09ba78c58c8a2083f0967c23fafb2e088bc',
    directory: 'acvp-lms',
    files: [
      'gen-val/json-files/LMS-sigVer-1.0/prompt.json',
      'gen-val/json-files/LMS-sigVer-1.0/expectedResults.json',
      'gen-val/json-files/LMS-sigVer-1.0/internalProjection.json',
      'gen-val/json-files/LMS-sigVer-SP800-208/prompt.json',
      'gen-val/json-files/LMS-sigVer-SP800-208/expectedResults.json',
      'gen-val/json-files/LMS-sigVer-SP800-208/internalProjection.json',
    ],
    records: [],
  },
};

const IR = { evmVersion: 'cancun', viaIR: true, optimizer: { enabled: true, runs: 200 } };
/**
 * The builds. `published` is the compiler release and the settings the verifier's authors state (their test script:
 * solc 0.8.28, optimizer 200 runs, the IR pipeline, EVM version cancun); `lab` is the same settings under the compiler
 * the laboratory's other hash-based measurements use; `legacy` is that compiler without the IR pipeline.
 */
export const SHF_PROFILES = [
  { id: 'published', compiler: '0.8.28', settings: IR },
  { id: 'lab', compiler: '0.8.37', settings: IR },
  { id: 'legacy', compiler: '0.8.37', settings: { evmVersion: 'cancun', viaIR: false, optimizer: { enabled: true, runs: 200 } } },
];

/**
 * The contracts. `entry: true` marks a published verifier with the entry point `pk || sig || msg32`; `n` the digest
 * lengths it takes and `hss` whether it takes HSS keys. `Meter` is the authors' own measuring contract, unmodified.
 * The two contracts of probe/LmsProbe.sol are this harness's.
 */
export const SHF_CONTRACTS = [
  { id: 'v1', unit: 'pq-iot-auth/onchain/LMSVerifier.sol', contract: 'LMSVerifier', origin: 'published', entry: true, n: [32], hss: false },
  { id: 'v2', unit: 'pq-iot-auth/onchain/LMSVerifier2.sol', contract: 'LMSVerifier2', origin: 'published', entry: true, n: [32], hss: true },
  { id: 'v3', unit: 'pq-iot-auth/onchain/LMSVerifier3.sol', contract: 'LMSVerifier3', origin: 'published', entry: true, n: [24, 32], hss: true },
  { id: 'meter', unit: 'pq-iot-auth/onchain/LMSVerifier3.sol', contract: 'Meter', origin: 'published', entry: false },
  { id: 'probe', unit: 'probe/LmsProbe.sol', contract: 'LmsProbe', origin: 'harness', entry: false },
  { id: 'caller', unit: 'probe/LmsProbe.sol', contract: 'LmsCaller', origin: 'harness', entry: false },
];
