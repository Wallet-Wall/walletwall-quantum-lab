# EVM verifier-economics harness (research only)

Measures what it costs to verify ML-DSA-65 and ML-DSA-87 signatures inside the EVM with established, published verifier
implementations, on a local simulated EVM only. It deploys nothing anywhere, sends nothing to any network, holds no key
of value and is not a verifier, an adapter or a deployment tool. Results and their interpretation:
`research/VERIFIER-ECONOMICS-01.md`, `research/verifier-economics-01-results.md`, `evidence/verifier-economics-01`.

## What is measured

| Implementation id | Upstream (ZKNoxHQ/ETHDILITHIUM, MIT) | Key handling |
| --- | --- | --- |
| `zknox-65-code` | branch `mldsa-65` at `4c370bb5ff90d98e1ce8fb96f867126f0fbb9046` | expanded key deposited once as two code contracts (`setKey`), referenced by a 40-byte handle |
| `zknox-65-calldata` | branch `mldsa87` at `d46aa70004de4ef9cd39c37a14154189d258495a` | 38,112-byte expanded key in the calldata of every verification |
| `zknox-87-calldata` | branch `mldsa87` at `d46aa70004de4ef9cd39c37a14154189d258495a` | 67,680-byte expanded key in the calldata of every verification |

Each is compiled with the vendor's own profile (`foundry.toml`: evm osaka, via-IR, optimizer runs 1,000,000) by the
vendor's compiler (solc 0.8.30) and, as a sensitivity check only, by the latest solc release (0.8.39). The upstream files
are read from a checkout of the pinned commits and refused unless every one matches `upstream.lock.json` (SHA-512).

Inputs: the published AM-1 vectors (`tests/vectors/authorization`, ML-DSA-65, 371-byte messages, three class contexts),
synthetic keys from labelled seeds, a message-length sweep across SHAKE256 block boundaries and ordinary invalid inputs
(`src/inputs.mjs`). Every signature is checked with @noble/post-quantum before it is measured.

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | EVM, packages, compilers (and their verification), upstream pins, helper, probes |
| `inputs.json` | SHA-512 of every key, message and signature, and the off-chain verdicts |
| `deployments.json` | creation and runtime sizes, EIP-170 / EIP-3860 headroom, deployment gas, code hashes |
| `verification.json` | per implementation and compiler: AM-1 verification (3 rounds), 32-byte digest path, message-length sweep, invalid inputs, direct transactions, k verifications per transaction |
| `shake.json` | SHAKE256 on the vendor's Keccak-f[1600] helper by input length, outputs checked against @noble/hashes |
| `storage.json` | a public key kept in storage slots, as code, or committed by keccak256 and passed in calldata |
| `control-spike.json` | positive control: reproduction of the public Vault repository's spike record |
| `vendor-reconciliation.json` | the vendor's own KAT figures (its changelog) against this harness |

## How to run (Linux; the lab used WSL2 Ubuntu with Node.js 24.16.0)

```text
# 1. dependencies: derive the lockfile from the pinned public lockfile, then install exactly it
curl -fsSL -o /tmp/vault-lock.json https://raw.githubusercontent.com/Wallet-Wall/walletwall-vault/68ae2c08bca2a6c31b459ee31a4b46cf00e4f753/package-lock.json
curl -fsSL -o /tmp/vault-pkg.json  https://raw.githubusercontent.com/Wallet-Wall/walletwall-vault/68ae2c08bca2a6c31b459ee31a4b46cf00e4f753/package.json
node tools/lock_subset.mjs --lock /tmp/vault-lock.json --pkg /tmp/vault-pkg.json --out . --name walletwall-quantum-lab-evm \
     hardhat ethers @noble/post-quantum @noble/hashes        # rewrites package.json identically; writes package-lock.json
sha512sum package-lock.json                                  # must equal lock-source.json derivedLockSha512
npm ci --ignore-scripts
# 2. compilers: official linux-amd64 builds, each checked against the sha256 AND keccak256 of the release list
node tools/fetch_solc.mjs SOLC_DIR 0.8.30 0.8.39
# 3. upstream: a clone of https://github.com/ZKNoxHQ/ETHDILITHIUM with detached worktrees
#    UPSTREAM/z-4c370bb5 and UPSTREAM/z-d46aa700 (submodules initialised), and UPSTREAM/node_modules -> ./node_modules
node src/pins.mjs check UPSTREAM upstream.lock.json
# 4. the spike control inputs (public Vault repository at 68ae2c08, pq-verifier-spike): fixtures/generated-vectors.json,
#    results/measurements.json, results/build.json, harness/SpikeProbe.sol, all in SPIKE_DIR
HARDHAT_DISABLE_TELEMETRY=true node src/measure.mjs --upstream UPSTREAM --solc-dir SOLC_DIR --spike-dir SPIKE_DIR \
     --repo .. --pins upstream.lock.json --out OUT
node src/report.mjs EVIDENCE_DIR ../research/verifier-economics-01-results.md --check
```

`hardhat.config.js` defines the only network: EDR, chain type l1, hardfork osaka (EIP-7825 per-transaction cap
enforced), 60,000,000 block gas limit, zero base fee. Two runs on the same inputs produce byte-identical records.

## Dependencies

`package.json` pins hardhat 3.14.0, ethers 6.17.0, @noble/post-quantum 0.7.0 and @noble/hashes 2.3.0, the versions the
public Vault repository pins. The lockfile is derived, not committed (`lock-source.json`): it is an exact subset of
that repository's lockfile (97 packages). An OSV query over all 97 versions found one advisory, GHSA-mrhx-c7xc-m3w5
(zod 3.25.76, memory exhaustion on oversized arrays; fixed only in zod 4), reached through hardhat's validation of this
directory's own configuration file. No exception is claimed for it; it is recorded in `docs/DEPENDENCIES.md`.

## What these figures are not

They are gas on a local simulated EVM under Ethereum's current rules: not fees on any network, not a benchmark of the
cryptography's soundness, and not evidence that any verifier is correct or secure. Performance does not establish
security.
