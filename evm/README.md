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
# 1. dependencies: verify the committed lockfile, then install exactly it (the only supported install path).
#    --fetch downloads the pinned source lockfile and package.json; --source-dir DIR reads them from DIR instead.
node tools/install.mjs --fetch
#    = node tools/verify_lock.mjs ... (fails closed, installs nothing on any failure), then npm ci --ignore-scripts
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

`hardhat.config.js` defines the network these measurements use, `edr`: EDR, chain type l1, hardfork osaka (EIP-7825
per-transaction cap enforced), 60,000,000 block gas limit, zero base fee. Two runs on the same inputs produce
byte-identical records. (A second network, `edrUncapped`, was added later for the SLH-DSA measurement below; this
measurement does not use it.)

## SLH-DSA verification (diverse authorization 01)

`src/slh.mjs` measures a published Solidity verifier of FIPS 205, alone and beside the ML-DSA verifiers above.
Results and their interpretation: `research/DIVERSE-AUTHORIZATION-01.md`,
`research/diverse-authorization-01-results.md`, `evidence/diverse-authorization-01`.

| Measured | Upstream | Notes |
| --- | --- | --- |
| `SLHDSA` library and `SLHDSAVerifier` contract, six SHA2 parameter sets | skalenetwork/slhdsa-solidity at `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` with skalenetwork/pq-verifier-interface at `6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02` (MIT) | pure SLH-DSA only; its authors state that it is unaudited; compiled with their profile (solc 0.8.37, evm cancun, via-IR, optimizer runs 200) and, for sensitivity, solc 0.8.39 |

Both checkouts are refused unless every file read matches `slh-upstream.lock.json` (SHA-512). `probe/SlhProbe.sol`
exposes the library's entry points and forwards calls while reading the gas counter; it combines no verdicts.

The simulator refuses any call above the per-transaction cap under osaka. `edrUncapped` therefore runs the rules
before the cap (prague) with a 120,000,000 block: it prices a verification the cap forbids, and nothing run on it is
a transaction Ethereum accepts today. Every case runs on both networks, and wherever the capped network returns a
verdict both must have charged the same gas. `src/slh_rules.mjs` holds the reading rules (a call that runs out of gas
gave no verdict and is never a rejection; a refusal is not the rejection of a well-formed input; every case needs
two off-chain opinions); it imports nothing and `test/slh_rules.test.mjs` tests it offline.

```text
# inputs: keys, messages, signatures and the opinion of every validated implementation (repository root)
python -m walletwall_quantum.cv diverse --acvp ACVP_DIR --evm-inputs INPUTS.json --openssl OPENSSL_3_5 --out OUT
# compilers and upstream checkouts V (verifier) and I (interface) at the pinned commits, then:
node tools/fetch_solc.mjs SOLC_DIR_SLH 0.8.37 0.8.39
node src/slh.mjs pins check V I slh-upstream.lock.json
HARDHAT_DISABLE_TELEMETRY=true node src/slh.mjs --verifier V --interface I --solc-dir SOLC_DIR_SLH \
     --pins slh-upstream.lock.json --inputs INPUTS.json --mldsa-upstream UPSTREAM --mldsa-solc-dir SOLC_DIR \
     --mldsa-pins upstream.lock.json --repo .. --out OUT/evm
python -I ../tools/da_report.py EVIDENCE_DIR ../research/diverse-authorization-01-results.md --check
```

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | both networks, packages, compilers, upstream pins of both verifier families, the probe |
| `inputs.json` | SHA-512 and sizes of every key, message and signature measured |
| `deployments.json` | sizes, headroom, deployment gas and code hashes, per compiler and network |
| `verification.json` | per parameter set: every case with its expectation, the off-chain opinions, the verdict and gas without the cap and under it; direct transactions for the valid cases |
| `dual.json` | one ML-DSA and one SLH-DSA verification in one transaction, per verifier and parameter set |
| `vendor-reconciliation.json` | the vendor's stated figures against this harness, in the vendor's setting |

## SHA-512 and the verifier's hash functions (hash-based feasibility 01)

`src/hbf.mjs` measures what the SLH-DSA measurement above did not isolate: the gas of single calls of `F`, `H` and
`T` of the pinned verifier, and of SHA-512 over whole messages by four published implementations. Results and their
interpretation: `research/HASH-BASED-FEASIBILITY-01.md`, `research/hash-based-feasibility-01-results.md`,
`evidence/hash-based-feasibility-01`.

| Measured | Upstream | Notes |
| --- | --- | --- |
| `F`, `H`, `T` and `SHA512.hash` of the verifier above | skalenetwork/slhdsa-solidity at `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` | through `probe/HbfPrimitives.sol` and `probe/Sha512Skale.sol`; unmodified |
| `SCL_sha512.sha512` | get-smooth/crypto-lib at `5d261bd33446a6eb974f4478e36ff7dacf924120` (MIT) | `probe/Sha512Scl.sol` |
| `Sha2Ext.sha512` | base/nitro-validator at `0ea0d12366b4fa44f9e07e4755f2ad36561cb674` (MIT) | `probe/Sha512Nitro.sol` |
| `SHA512.sha512` | rarimo/passport-contracts at `49a66b380b7e46a465f3623424b89440f63de50d` (MIT) | `probe/Sha512Rarimo.sol` |

Each SHA-512 upstream is a checkout named `NAME-COMMIT` under one directory, refused unless it is at its commit and
every file read matches `sha512-upstream.lock.json` (SHA-512). `src/hbf_upstream.mjs` lists them; a fifth,
FreshCryptoLib, is pinned and read but not measured. Every probe is compiled with the verifier's compiler, once with
its settings (the IR pipeline) and, for the SHA-512 probes, once on the legacy pipeline.

A third network, `edrUnlimitedCode`, is the uncapped network without the contract size limits. It prices a build that
the limits in force refuse to deploy, and nothing run on it is a contract Ethereum accepts today. `src/hbf_rules.mjs`
holds the reading rules (a gas figure is kept only with an output equal to a reference computed outside the EVM; a
per-call figure exists only when the readings are exactly linear); it imports nothing and `test/hbf_rules.test.mjs`
tests it, and the pin list, offline.

```text
node src/hbf.mjs pins check EXT sha512-upstream.lock.json
HARDHAT_DISABLE_TELEMETRY=true node src/hbf.mjs --verifier V --interface I --sha512-ext EXT --solc-dir SOLC_DIR_SLH \
     --pins slh-upstream.lock.json --sha512-pins sha512-upstream.lock.json --out OUT/evm
python -m walletwall_quantum.hbf analyze --package ../evidence/diverse-authorization-01 --evm OUT/evm \
     --params ../experiments/hbf01/parameter-sets.json --out OUT
python -I ../tools/hbf_report.py EVIDENCE_DIR ../research/hash-based-feasibility-01-results.md --check
```

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | the three networks, the compiler, the pins, the probe sources |
| `deployments.json` | every probe and pipeline: whether it compiles, its size, whether it deploys |
| `digests.json` | SHA-512 readings by implementation, pipeline and message length; gas only beside a correct digest |
| `primitives.json` | `F`, `H` and `T` per parameter set: the readings, the exact per-call gas, the known-answer check |

## LMS and HSS verification (stateful hash feasibility 01)

`src/shf.mjs` measures a published LMS and HSS verifier (RFC 8554, NIST SP 800-208; SHA-256 and SHA-256/192). Results
and their interpretation: `research/STATEFUL-HASH-FEASIBILITY-01.md`,
`research/stateful-hash-feasibility-01-results.md`, `evidence/stateful-hash-feasibility-01`.

| Measured | Upstream | Notes |
| --- | --- | --- |
| `LMSVerifier`, `LMSVerifier2`, `LMSVerifier3` through their entry point (key, signature and a 32-byte value, concatenated), read with the authors' `Meter` | Siemingfong/pq-iot-auth at `e2ef8fa253de72c413386d1c2db977d22ddb2ed7` (MIT) | unmodified; compiled with solc 0.8.28 (the authors' release) and 0.8.37, IR pipeline |
| the verification function of `LMSVerifier3` on whole messages | the same | through `probe/LmsProbe.sol`, which inherits the contract's source unchanged and adds no check; the compiled code differs from the published contract's, and the records report by how much |
| NIST's LMS signature verification cases | usnistgov/ACVP-Server at `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | sixteen cases, through the probe |

Each upstream is a checkout named `DIRECTORY-COMMIT` under one directory, refused unless it is at its commit and
every file read matches `lms-upstream.lock.json` (SHA-512). `src/shf_upstream.mjs` lists them, the three builds and
the contracts. The inputs are synthetic: `../tools/shf_vectors.py` makes them from `../experiments/shf01/vector-plan.json`
in a Python environment of its own that holds exactly `hsslms` 0.1.3 and `pyhsslms` 2.0.1 (see
`../docs/DEPENDENCIES.md`); every key is derived from a public label.

`src/shf_rules.mjs` holds the reading rules: a gas figure is kept only with an accepted signature; a revert that
states a failed signature check is a rejection, one that states an unreadable form is a refusal, and a call that ends
without a stated reason (out of gas, a failed precompile, an out-of-range read, a panic) gave no verdict and is never
counted as a rejection. It imports nothing, and `test/shf_rules.test.mjs` tests it, and the pin list, offline. Every
reading is taken on the capped and on the uncapped network and must be identical on both.

```text
TOOLS/bin/python -I ../tools/shf_vectors.py ../experiments/shf01/vector-plan.json OUT/vectors.json
node tools/fetch_solc.mjs SOLC_DIR_LMS 0.8.28 0.8.37
node src/shf.mjs pins check EXT lms-upstream.lock.json
HARDHAT_DISABLE_TELEMETRY=true node src/shf.mjs --ext EXT --solc-dir SOLC_DIR_LMS --pins lms-upstream.lock.json \
     --vectors OUT/vectors.json --out OUT/evm
python -m walletwall_quantum.shf analyze --evm OUT/evm --vectors OUT/vectors.json \
     --params ../experiments/shf01/parameter-sets.json --claims ../experiments/shf01/published-claims.json --out OUT
python -I ../tools/shf_report.py EVIDENCE_DIR ../research/stateful-hash-feasibility-01-results.md --check
```

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | the two networks, the compilers, the builds, the pins, the probe source, the vectors' digest |
| `deployments.json` | every contract and build: whether it compiles, its size, its deployment gas |
| `inputs.json` | every input: its sizes and digests, the two off-chain opinions, and the hash-chain steps a verification walks |
| `entry.json` | the published entry points: outcome per input, contract and build; the `Meter` reading only beside an accepted signature, with the reading taken when the verifier's account is already warm |
| `probe.json` | the function on whole messages: outcome and gas per input and build |
| `transactions.json` | one direct transaction per valid input with a 32-byte message: receipt gas, calldata and execution |
| `interface.json`, `gaslimits.json` | inputs of a form the entry point does not take; a valid and a rejected input with less and less gas, each against the reading of an accepted signature; every row says whether its outcome is the one its input allows |
## Known answers (stateful hash conformance 01)

`src/shc.mjs` runs the verifier of the section above, pinned and unchanged, on the cases `../tools/shc_vectors.py`
makes from `../experiments/shc01/case-plan.json`: the known answers of RFC 8554 Appendix F and RFC 9858 Appendix A
(extracted from RFC copies pinned by SHA-512 and checked against `../experiments/shc01/known-answers.json`),
thirteen single changes to each published SHA-256 and SHA-256/192 signature, and synthetic HSS inputs. Each case goes to the three published
entry points or, by `probe/LmsProbe.sol`, to the published verification function; NIST's sixteen cases go to the
function. The harness verifies nothing itself: no HSS verification is composed, and the reading rules are
`src/shf_rules.mjs`. Every reading is taken on both networks and under both builds that compile, and must agree.

```text
TOOLS/bin/python -I ../tools/shc_vectors.py build ../experiments/shc01/case-plan.json ../experiments/shc01/known-answers.json RFC_DIR OUT/vectors.json
HARDHAT_DISABLE_TELEMETRY=true node src/shc.mjs --ext EXT --solc-dir SOLC_DIR_LMS --pins lms-upstream.lock.json \
     --plan ../experiments/shc01/case-plan.json --vectors OUT/vectors.json --out OUT/evm
python -m walletwall_quantum.shc analyze --evm OUT/evm --vectors OUT/vectors.json --plan ../experiments/shc01/case-plan.json --out OUT
python -I ../tools/shc_report.py EVIDENCE_DIR ../research/stateful-hash-conformance-01-results.md --check
```

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | the networks, the compilers, the builds run, the pins, the probe source, the plan's and the cases' digests |
| `deployments.json` | every contract and build: whether it compiles, its size, its deployment gas |
| `cases.json` | every case with the two off-chain opinions; the known answers as a whole, with what the two signers reproduced of them |
| `entry.json` | the published entry points: outcome per case, contract and build; the `Meter` reading only beside an accepted input |
| `function.json` | the function on whole messages: outcome per case and build; gas only beside an accepted signature |
| `gaslimits.json`, `replay.json` | a valid and a changed signature with less and less gas; one valid input sent as two transactions |

## Dependencies

`package.json` pins hardhat 3.14.0, ethers 6.17.0, @noble/post-quantum 0.7.0 and @noble/hashes 2.3.0, the versions the
public Vault repository pins. `tools/lock_subset.mjs` verifies the original 97-entry subset from the commit in
`lock-source.json` before updating only semver from 7.8.5 to 7.8.6. To verify the sealed verifier-economics-01
derivation offline against the original lock, use Lab commit `765677ce65c6630adcfefecce19e1711f6766f6c`
and `node tools/verify_lock.mjs --source-dir DIR --evidence ../evidence/verifier-economics-01` from `evm/`.
That evidence check fails by design with the updated lock. `tools/verify_lock.mjs` checks the source files against the pins, re-derives both files and
compares them byte for byte, and checks the derived-lock SHA-512 (and, given `--evidence`, the sealed package's record);
`tools/install.mjs` runs it before `npm ci --ignore-scripts`. `test/lock.test.mjs` tests every check (CI, offline).

CI's advisory audit (`tools/lock_audit.py`) includes every version in this lockfile. OSV reports one advisory,
GHSA-mrhx-c7xc-m3w5 (zod 3.25.76, memory exhaustion on oversized collections; fixed only in zod 4.6.6), reached through
Hardhat. No compatible remediation exists (`docs/DEPENDENCIES.md`). It is accepted only as the research-only exception
VE-X1: for isolated local runs on controlled inputs, bound to this lockfile's full SHA-512, until 2027-03-06T00:00:00Z
UTC, and only while OSV publishes the advisory unchanged. Any change to `package-lock.json` voids it, every audit that
accepts it prints it, and the advisory stays visible (its Dependabot alert is not dismissed).

## Two on-chain ML-DSA verifiers against the batteries (EVM ML-DSA conformance 01)

`src/emc.mjs` runs every case of the case file (built by `python -m walletwall_quantum.emc build` from the pinned ACVP
and Wycheproof files) through the three ZKNOX builds of the section above and through skalenetwork/mldsa-solidity,
pinned in `emc-upstream.lock.json` and compiled with its vendor's profile: its verifier without a factory, the same
verifier with the key's precomputation registered in its factory, the factory's context entry, and the library's full
computation with a context through `probe/EmcSkaleLib.sol`. Every call to a vendor contract goes through
`probe/EmcForward.sol`, which also reports the gas it had; a forwarded call that ran out of gas is asked again directly
with the whole cap, and if that also runs out, without the cap on the uncapped network, only to learn its answer.
Gas is execution gas: for a vendor contract, the forwarded call's (the callee plus the call itself); for the library
entries, the gas `probe/EmcSkaleLib.sol` measures around the library call, arguments copied to memory included. Keys are
prepared by each vendor's own route (the ZKNOX JavaScript expansion; the SKALE factory's registration), and the key
data each verifier reads is written to a scratch directory for the independent comparison.

```text
python -m walletwall_quantum.emc build --acvp ACVP_DIR --wycheproof WYCHEPROOF_DIR --out OUT/cases.json
HARDHAT_DISABLE_TELEMETRY=true node src/emc.mjs --zknox UPSTREAM_DIR --skale SKALE_DIR --oz OZ_DIR --pqvi PQVI_DIR \
     --solc-zknox SOLC_DIR_0830 --solc-skale SOLC_DIR_0837 --zknox-pins upstream.lock.json --pins emc-upstream.lock.json \
     --cases OUT/cases.json --out OUT/evm --blobs BLOBS
python -m walletwall_quantum.emc analyze --cases OUT/cases.json --evm OUT/evm --blobs BLOBS \
     --native ../evidence/crypto-resilience-01/records/wycheproof.json --out OUT
```

| Record (`--out`) | Content |
| --- | --- |
| `environment.json` | the networks, compilers, pins, entries, deployments and the case file's digest |
| `keys.json` | every key: the ZKNOX preparation (or its refusal), the SKALE registration and the digests of the key data |
| `verdicts.json` | every case on every entry: outcome, detail and gas; noble's opinion |
| `derived.json` | the derived inputs on synthetic keys and their outcomes |

## The verifier the Generation-2 closures call (Gen-2 verifier conformance 01)

`src/g2v.mjs` tests one verifier: the ML-DSA-65 build that two experimental closure prototypes of the public Vault
repository call. Results and their interpretation: `research/GEN2-VERIFIER-CONFORMANCE-01.md`,
`research/gen2-verifier-conformance-01-results.md`, `evidence/gen2-verifier-conformance-01`.

| Read | From | Notes |
| --- | --- | --- |
| the verifier's sources as the Vault vendors them, its source pins and its build record; the spend closure | Wallet-Wall/walletwall-vault at `477da34101af4e5b7ffe570359df9966053a1ba7` | the head of a public draft pull request when read |
| the rotation closure | Wallet-Wall/walletwall-vault at `29d88794658906430fcc6ada92dd0da71976b982` | not public when read and sealed; published since as the first commit of the Vault's draft pull request 260 and found unchanged there |
| the upstream sources and key-expansion module | ZKNoxHQ/ETHDILITHIUM at `4c370bb5` (the pin of verifier economics 01) | `upstream.lock.json` |

Both Vault checkouts are refused unless every file read matches `g2v-vault.lock.json` (SHA-512). Nothing of either
repository is carried here, and nothing in them is changed.

The `world` phase compiles the verifier twice with the vendor's compiler and profile, from the Vault's vendored
sources and from the upstream checkout, and stops unless the first build has the digests the Vault's build record
states and the two are the same code once the compiler's metadata tail is set aside. It deploys the first, deposits
three keys made by noble from labelled seeds (the vendor's own expansion and `setKey`), compiles the two closures as
the Vault compiles them (solc 0.8.24, cancun, optimizer 200 runs, the legacy pipeline) and calls only their view
functions, to read the context and the messages each computes for three acts. Each message must equal the
concatenation of its fields, obtained without the closure's encoder, in the order and at the widths of
`../experiments/g2v01/plan.json`.

The `run` phase builds the same world again (the record must come out identical), puts every case of the case file to
the verifier through `probe/EmcForward.sol`, compiled as EVM ML-DSA conformance 01 compiled it, and replays that
study's ML-DSA-65 battery on this deployment. `src/g2v_rules.mjs` holds what needs nothing installed: the files read,
the plan's rules and the reading of a forwarded call, which accepts exactly what the closures accept (the call
succeeds and returns 32 bytes holding 1); a revert is a refusal and a call that ran out of gas gave no verdict, and
neither is a rejection. `test/g2v_rules.test.mjs` tests it offline.

```text
node tools/fetch_solc.mjs SOLC_DIR_VAULT 0.8.24
node src/g2v.mjs --phase world --plan ../experiments/g2v01/plan.json --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json \
     --vault-published VAULT_477DA341 --vault-unpublished VAULT_29D88794 --pins g2v-vault.lock.json \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/world
python -m walletwall_quantum.g2v cases --plan ../experiments/g2v01/plan.json --world OUT/world/world.json --openssl OPENSSL_3_5 --out OUT
python -m walletwall_quantum.emc build --acvp ACVP_DIR --wycheproof WYCHEPROOF_DIR --out OUT/emc-cases.json
HARDHAT_DISABLE_TELEMETRY=true node src/g2v.mjs --phase run (the same arguments) --world OUT/world/world.json \
     --cases OUT/cases.json --battery OUT/emc-cases.json --out OUT/evm
python -m walletwall_quantum.g2v analyze --plan ../experiments/g2v01/plan.json --world OUT/world/world.json --cases OUT/cases.json \
     --native OUT/native.json --evm OUT/evm --emc-cases OUT/emc-cases.json --baseline ../evidence/evm-mldsa-conformance-01 --out OUT
```

| Record | Content |
| --- | --- |
| `world.json` | the build comparison, the deployments, the three keys, the contexts and the twelve messages with their fields |
| `cases.json`, `cases-index.json`, `native.json` | every case; the same without its byte strings; each implementation's keys, signatures and opinions |
| `evm/environment.json` | the simulated EVM, packages, compilers, pins and the digests of the plan, the world, the cases and the battery |
| `evm/verdicts.json` | every case: the forwarded outcome and gas, noble's opinion and signature, and for a valid case a direct transaction |
| `evm/battery.json` | the ML-DSA-65 battery on this deployment: key preparation, outcome, detail and gas per case |
| `analysis.json` | every party's answer on every case, the differences between parties, the replay against the baseline, the costs |

One run takes under a minute on the lab's machine.

## Guardian and recovery messages (Gen-2 guardian conformance 01)

The same runner with a plan of version 2, `../experiments/g2g01/plan.json`, which states what the first study wrote
into the runner: the Vault commits (`--vault NAME=DIR` for each), the closures with their files and constructor
arguments, the parties, and for each profile the message function, its arguments, its signer and its field layout.
`src/g2v_v2.mjs` reads it; `src/g2v_build.mjs` holds what both plan formats share. Results and their
interpretation: `research/GEN2-GUARDIAN-CONFORMANCE-01.md`, `research/gen2-guardian-conformance-01-results.md`,
`evidence/gen2-guardian-conformance-01`.

| Read | From |
| --- | --- |
| the verifier's vendored sources, pins and build record; the guardian closure | Wallet-Wall/walletwall-vault at `9891c747abc13256dccdf51e50857ef5b2dce7e0` |
| the delayed recovery closure | Wallet-Wall/walletwall-vault at `829f7fa1f4d1edae1fda118df8664499571d9be1` |

Both checkouts are refused unless every file read matches `g2g-vault.lock.json` (SHA-512). A party is a deposited
ML-DSA-65 key and a secp256k1 key derived from a public label, and must be the party the closure derives from the
same signer and handle. Each message must equal the concatenation of its fields, obtained without the closure's
encoder. Where the plan states a request, the runner makes that one state-changing call of the closure, once, at the
block time the plan pins (`evm_setNextBlockTimestamp`), and refuses to go on unless it was mined at that time: two
messages of the delayed recovery closure name the recorded request, and one carries the window computed from that
block time. The call is setup; its gas is recorded and is not a figure of the study.

```text
node src/g2v.mjs --phase world --plan ../experiments/g2g01/plan.json --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json \
     --vault guardian=VAULT_9891C747 --vault recovery=VAULT_829F7FA1 --pins g2g-vault.lock.json \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/world
```

The cases, the battery, the `run` phase and the analysis are the commands of the section above with this plan. One
run takes about a minute and a half. Running the first study's commands again with this code must give its sealed
records byte for byte; the sealing run does so and refuses to seal otherwise.

## Messages across state transitions (Gen-2 stateful conformance 01)

The same runner with a plan of version 3, `../experiments/g2s01/plan.json`. Each closure has a `script`: a list of
state-changing calls, each with the block time it is mined at (`at`), the outcome expected (`expect`, `ACCEPT` or the
name of an error of the closure) and what it is meant to show. A step marked `trial` is made on a snapshot
(`evm_snapshot`, `evm_revert`) and leaves no trace; the others form the main line, must be accepted, and move the
closure on. A profile names the step after which its message is read (`stage`), the party bound to each role
(`bind`), the generations and request fields expected there (`expect`) and, where its role or seat changed hands,
the key that held it before (`superseded`). `src/g2v_v3.mjs` reads it. Results and their interpretation:
`research/GEN2-STATEFUL-CONFORMANCE-01.md`, `research/gen2-stateful-conformance-01-results.md`,
`evidence/gen2-stateful-conformance-01`.

The Vault checkouts and the lock file are those of the section above. The chain's first block and every scripted
call are mined at pinned times (`evm_setNextBlockTimestamp`), and the run stops if one is not. After every step and
every restored snapshot the closure's getters must report what the runner's own model holds. A refusal is named by
the same call asked before the transaction and again in the block it was mined in.

```text
node src/g2v.mjs --phase world --plan ../experiments/g2s01/plan.json --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json \
     --vault guardian=VAULT_9891C747 --vault recovery=VAULT_829F7FA1 --pins g2g-vault.lock.json \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/world
```

The cases, the battery, the `run` phase and the analysis are the commands of the first section with this plan. The
analysis reports two verdicts: `ok` (verifier conformance) and `behaviourObserved` (what the closures did with the
scripted calls); it exits nonzero if either fails. One run takes about two and a half minutes. Running the two
earlier studies' commands again with this code must give their sealed records byte for byte; the sealing run does so
and refuses to seal otherwise.

## Remaining authorization behaviour (Gen-2 stateful conformance 02)

The same runner and the same plan format with `../experiments/g2s02/plan.json`, whose scripts begin with those of the
section above and go on. What only this plan uses:

| Field | Where | Meaning |
| --- | --- | --- |
| `storageSlots` | plan | the closure's first slots are hashed before and after every call: unchanged after a refusal, changed after an accepted call, or the run stops |
| `observe`, `boundGetter` | closure | counters and the bound read through the closure's getters after every call, with its asset balance, and held to the runner's model |
| `cancelRecovery` | step `act` | the classical cancellation: `nonce`, `deadline`, `ecdsaBy` |
| `unsigned` | trial expecting `BadSeats` | no signatures are built (a seat outside the roster has no message) |
| `alsoBadSeats` | trial | the seats are improper and something checked earlier is expected to refuse first |
| `keep` | accepted trial | its calldata is kept and can be sent later with `replay` |

After a refused trial the closure's state is read before the snapshot is restored. The analysis derives the state,
the refusal the order of checks gives before a signature is read, and the classical accounting from the plan alone,
and reports them under `behaviourObserved`. The commands are those of the section above with this plan; one run
takes about three minutes. Results and their interpretation: `research/GEN2-STATEFUL-CONFORMANCE-02.md`,
`research/gen2-stateful-conformance-02-results.md`, `evidence/gen2-stateful-conformance-02`.

## The revised recovery closure (Gen-2 stateful conformance 03)

The same runner with `../experiments/g2s03/plan.json` and `g2s03-vault.lock.json`. Both closures are read from one
Vault commit, so both `--vault` names point at the same checkout. What only this plan uses:

| Field | Where | Meaning |
| --- | --- | --- |
| `previous` | plan | the sealed study this one follows, its identity, and what is declared to differ: steps with another outcome, steps no longer made, message fields, deployed code |
| `statements` | plan | quotations; the runner looks for each, as written, on one line of the pinned file and records whether it is there; with `absent`, the plan states that it is on no line |
| `dispositions` | plan | the class given to each finding answered, with the steps and quotations it rests on, and any part classed apart |
| `vault.documents` | plan | files pinned because they are quoted |
| `mixedPrincipals` | plan | a party with one principal's ECDSA key and another key id's ML-DSA-65 key, for trial rosters only |
| `rosterBy` | trial roster replacement | who signs the proof of possession of each incoming seat: one party, or a pair for the ECDSA leg and the ML-DSA-65 leg |

```text
node src/g2v.mjs --phase world --plan ../experiments/g2s03/plan.json --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json \
     --vault guardian=VAULT_0D4F5336 --vault recovery=VAULT_0D4F5336 --pins g2s03-vault.lock.json \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/world
```

The cases, the battery and the `run` phase are as before. The analysis reads the earlier package and this study's lock
as well, and reports a third verdict, `revision`, beside `ok` and `behaviourObserved`; it exits nonzero if any fails:

```text
python -m walletwall_quantum.g2v analyze --plan experiments/g2s03/plan.json ... \
       --previous evidence/gen2-stateful-conformance-02 --pins evm/g2s03-vault.lock.json --out OUT
```

The crossed controls: `python -I ../tools/g2v_revision_controls.py ../experiments/g2s03/plan.json
../experiments/g2s02/plan.json OUT/controls` writes three plans: the earlier script on these sources, this script on
the earlier sources, and this script on the earlier sources with the expectation of each step listed under
`previous.onTheEarlierSources` replaced by what the plan states those sources answer. Each is run with a pin lock
written for it (`--write-pins`). The world phase of the first two must stop at the step the plan declares as
different, with the line `controls.json` names; the third must run to the end. One run of the study takes about four
minutes. Results and their interpretation: `research/GEN2-STATEFUL-CONFORMANCE-03.md`,
`research/gen2-stateful-conformance-03-results.md`, `evidence/gen2-stateful-conformance-03`.

## The verifier lifecycle (Gen-2 verifier conformance 02)

The same runner with `../experiments/g2v02/plan.json` and `g2v02-vault.lock.json`: a plan of version 4
(`src/g2v_v4.mjs`). Both closures, the fixtures and the documents quoted are read from one Vault commit, under one
`--vault` name. What only this plan format has:

| Field | Where | Meaning |
| --- | --- | --- |
| `verifiers` | plan | the verifiers by name: `primary` (the first deployment, where every key is published), `build` (another deployment of the build under test over a named helper: the same helper gives the same code at another address, another helper other code), `raw` (a stand-in given as runtime bytes), `fixture` (compiled from a pinned Vault source; `switchable` with how it starts), `absent` (an address with no code) |
| `supported` | plan | the deployments every case and the battery are put to, the first being the one the conformance verdict is about |
| `republished` | plan | a key published a second time at another deployment: a party of its own with another handle and the same keys |
| `knownAnswer` | plan | the key, the fixed text and the context of the one signature a recovery closure commits to |
| `vault.fixtures` | plan | the fixture sources, pinned with the rest |
| `kind`, `initial.verifier`, `eligible`, `knownAnswer` | closure | which contract it is, the verifier it is born over, the two code hashes named at birth (or `none`), and which answer it commits to |
| `incomingVerifier`, `handle` | step | the verifier a replacement or a replacing recovery names, and the party whose handle a replacement offers |
| `omit`, `unsigned`, `continuity`, `continuityFor`, `signedFor`, `pqFrom`, `keep` | trial | a leg left out; no signature at all; another continuity leg; the continuity leg made for another verifier; the ML-DSA-65 legs made over the message for another verifier, credential, kind of recovery or vault; the ML-DSA-65 legs of an earlier step that was kept |
| `knownAnswer`, `gas` | step | which answer a replacing initiation carries; the gas limit of the transaction. The second derivation refuses a limit in the band just above the probe's allowance, and a call that would go on past the probe under a stated limit |
| `switch` | step of a main line | flips a switchable fixture: no call of the closure |
| `head`, `verifiers` | profile | which verifier the head of a message names (the one in place, the incoming one, or the one a recorded request names) and every verifier the message carries |
| `boundaries`, `discrepancies`, `recordedFigures` | plan | what a property rests on (`dependsOn`: varied here; `read`: stated by the sources, not varied), what is handed to engineering, and which scripted call stands beside which figure of the Vault's records, each tied to steps and quotations |

```text
node src/g2v.mjs --phase world --plan ../experiments/g2v02/plan.json --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json \
     --vault lifecycle=VAULT_24EC370D --pins g2v02-vault.lock.json \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/world
```

The cases and the battery are as before. The `run` phase puts every case to every deployment under `supported`, and
every valid case to each of them again under a handle published a second time. The analysis derives every outcome
and state a second time from the plan alone (`python/walletwall_quantum/g2v/lifecycle.py`) and reports two verdicts
beside `ok`: `lifecycleObserved` and `interoperability`; it exits nonzero if any fails.

The controls: `python -I ../tools/g2v_lifecycle_controls.py ../experiments/g2v02/plan.json OUT/controls` writes five
plans, each the committed plan with one expectation replaced, and `controls.json`, which says what each must do. The
world phase of each, under the committed pin lock, must stop at the step or the profile named, with the committed
plan's answer observed. One run of the study takes about five minutes. Results and their interpretation:
`research/GEN2-VERIFIER-CONFORMANCE-02.md`, `research/gen2-verifier-conformance-02-results.md`,
`evidence/gen2-verifier-conformance-02`.

## A limit of zero, ended requests and boundaries (Gen-2 recovery conformance 04)

The same runner, unchanged, with three plans and only its world phase: the cases and the battery are not made again.
`plan-delayed-zero.json` and `plan-delayed-counted.json` are plans of version 3 on the delayed recovery closure, with a
limit of zero and of two; `plan-verifier.json` is a plan of version 4 with three vaults of the verifier-independent
closure. From `evm/`, every name in capitals standing for an absolute path (the runs are independent and can be made
side by side):

```text
run() { node src/g2v.mjs --phase world --plan ../experiments/g2r04/plan-$1.json --pins g2r04-$2-vault.lock.json \
     --zknox UPSTREAM_DIR --zknox-pins upstream.lock.json --vault vault=VAULT_BD930014 \
     --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT --solc-probe SOLC_DIR_0837 --out OUT/worlds/$1; }
run delayed-zero delayed && run delayed-counted delayed && run verifier verifier
cd .. && python -m walletwall_quantum.g2r analyze --study experiments/g2r04 --worlds OUT/worlds --out OUT/records
```

The runner stops at the first call that is not answered as its plan expects. The analysis writes `analysis.json` and
exits nonzero if any of its checks fails.

The controls, each in a scratch copy or clone, from the repository's root:

```text
python -I tools/g2r_controls.py --controls experiments/g2r04/controls.json --vault VAULT_BD930014 --work WORK_DIR \
     --out OUT/controls.json --jobs 7 -- node "$PWD/evm/src/g2v.mjs" --zknox UPSTREAM_DIR \
     --zknox-pins "$PWD/evm/upstream.lock.json" --solc-zknox SOLC_DIR_0830 --solc-vault SOLC_DIR_VAULT \
     --solc-probe SOLC_DIR_0837
```

The controls R-1 and R-2 make a sealed study's script again at this study's pin: the tool copies that study's plan, sets
its commit to the checkout's and has the runner write a lock for the files that plan reads, some of which this study's
locks do not name. `python -m walletwall_quantum.g2r compare --sealed WORLD --now WORLD` sets the two `world.json`
records side by side. Results and their interpretation: `research/GEN2-RECOVERY-CONFORMANCE-04.md`,
`research/gen2-recovery-conformance-04-results.md`, `evidence/gen2-recovery-conformance-04`.

## Verifier regression (verifier regression 01)

`src/vreg.mjs` runs a suite (`../experiments/vr01/suite.json`): every subject is one build of a pinned upstream
commit, compiled with the vendor's profile and called through the interface the suite declares. It deploys the
baseline's Keccak-f[1600] helper first, as EVM ML-DSA conformance 01 did, so that the baseline's own builds, replayed,
deploy the same runtime bytes; it compiles `probe/EmcForward.sol` exactly as that study did, so gas is read the same
way. The phases are `main` (every case of the case file through every subject, keys prepared by each subject's own
vendor JavaScript, and the binding inputs of EVM ML-DSA conformance 01 plus two length edits of the key), `boundary`
(each listed case given exact gas stipends through `probe/VregGas.sol`: two binary searches locate where the outcome
leaves no verdict and where it reaches the full-gas outcome, located changes rather than proven least stipends, then 8
stipends below the first, 16 between them and 6 above the second; every stipend tried is recorded, the searches'
included) and `controls` (`../experiments/vr01/controls.json`:
each source patch is applied to the compiler input in memory and must match exactly once; an adapter control changes
only the declared interface). `src/vreg_suite.mjs` holds the rules that need nothing installed and is tested by
`test/vreg_rules.test.mjs`; `tools/vreg_gates.mjs` holds the recount's replay gates (the runtime bytes of the replayed
build and of the forwarding probe, and the baseline's complete key inventory) and is tested by
`test/vreg_gates.test.mjs`; `test/vreg_verify.test.mjs` runs the independent recount on the sealed package and on copies
with one figure changed, each of which it must report. `vreg-upstream.lock.json` pins every file read; the runner refuses to compile if any
differs.

```text
python -m walletwall_quantum.emc build --acvp ACVP_DIR --wycheproof WYCHEPROOF_DIR --out OUT/cases.json
HARDHAT_DISABLE_TELEMETRY=true node src/vreg.mjs --suite ../experiments/vr01/suite.json --zknox UPSTREAM_DIR \
     --solc SOLC_DIR_0830 --solc-probe SOLC_DIR_0837 --pins vreg-upstream.lock.json --cases OUT/cases.json \
     --out OUT/evm --phases main,boundary,controls
python -m walletwall_quantum.vreg compare --suite experiments/vr01/suite.json --run OUT/evm --out OUT/comparison.json
node tools/vreg_verify.mjs ../evidence/verifier-regression-01 ../evidence/evm-mldsa-conformance-01
node --test test/vreg_rules.test.mjs test/vreg_gates.test.mjs test/vreg_verify.test.mjs
```

`UPSTREAM_DIR` holds one checkout per commit, named `z-` and the commit's first eight hex digits. The records are
`environment.json`, `observations.json` (every case on every subject: outcome, detail, gas), `keys.json` (the digest of
every key argument), `binding.json`, `boundary.json` and `controls.json`. One run of the first suite takes about two
minutes on the lab's machine.

## What these figures are not

They are gas on a local simulated EVM under Ethereum's current rules: not fees on any network, not a benchmark of the
cryptography's soundness, and not evidence that any verifier is correct or secure. Performance does not establish
security.
