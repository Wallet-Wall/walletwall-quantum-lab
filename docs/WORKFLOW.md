# Local research workflow

Every command runs locally, from the repository root. Nothing needs a cloud account, quantum
hardware or a paid service.

## 1. Environment (once)

```text
cargo build --release -p lab-cli                     # wwql (target/release/wwql)
python -m venv .venv
.venv/Scripts/python -m pip install -r python/requirements-lock.txt      (Linux/macOS: .venv/bin/python)
# make python/ importable (what an editable install does):
.venv/Scripts/python -c "import sysconfig,os; open(os.path.join(sysconfig.get_paths()['purelib'],'walletwall_quantum_dev.pth'),'w').write(os.path.abspath('python'))"
```

## 2. Verify the code

```text
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python -m ruff check python tools && python -m mypy
WWQL_REQUIRED=1 python -m pytest
node --test typescript/test/authorization.test.ts
```

Authorization message format 1: regenerate or check the golden vectors (needs dilithium-py from
`python/requirements-cv-lock.txt`), and run the ML-DSA interface experiment on every implementation:

```text
cd python && python -m walletwall_quantum.authz_vectors --check ../tests/vectors/authorization --signatures
python -m walletwall_quantum.cv authorization --out DIR [--openssl EXE]
python -I tools/authz_report.py evidence/authorization-01 research/authorization-01-results.md
```

## 3. Run the experiments (bounded defaults)

```text
# QL-01: Bell/CHSH control and Grover search, ideal vs synthetic noise (about 10 s)
python -m walletwall_quantum run-ql01 --params experiments/ql01/entanglement-grover.params.json --out OUT/ql01.json --run-id RUN-ID

# QL-02: surface-code model grid (under 1 s). Model 0.2 (guarded code-distance rule, explicit
# quantity kinds) is current; model 0.1 stays available to reproduce the sealed 0.1 artifact.
wwql model surface-code --params experiments/ql02/ecdlp-256-surface-code-v0.2.params.json --out OUT/ql02.json --run-id RUN-ID
python tools/exact_budget_check.py OUT/exact-budget.json OUT/ql02.json   # exact rational budget check

# QL-03: post-quantum signature measurements (default profiles: seconds)
wwql bench pqc --scheme ML-DSA-65 --profile default --out-dir OUT/ql03 --run-id RUN-ID
wwql bench pqc --scheme SLH-DSA-SHA2-192s --profile default --out-dir OUT/ql03 --run-id RUN-ID
# expensive profiles need an explicit opt-in:  --profile full --allow-expensive

# QL-04: security-margin model (under 1 s) and its validation run at toy sizes (about 1 minute);
# both are deterministic, and `check` recomputes an artifact's results from its own inputs
python -m walletwall_quantum.margins model --params experiments/ql04/security-margins-01.params.json --out OUT/ql04/ql04-security-margins-01.json --run-id RUN-ID
python -m walletwall_quantum.margins validate --params experiments/ql04/generic-attack-validation.params.json --out OUT/ql04/ql04-generic-attack-validation-01.json --run-id RUN-ID
python -m walletwall_quantum.margins check OUT/ql04/ql04-security-margins-01.json OUT/ql04/ql04-generic-attack-validation-01.json
python -I tools/margins_report.py evidence/security-margins-01 research/security-margins-01-results.md --check
# signature margins 01: the few-time exponent of SLH-DSA against signatures issued (seconds), the formula checked at
# small sizes (under a minute), the independent recount (Node.js built-ins) and the published figures re-extracted
python -m walletwall_quantum.margins signatures --params experiments/ql04/signature-margins-01.params.json --out OUT/ql04/ql04-signature-margins-01.json --run-id RUN-ID
python -m walletwall_quantum.margins few-time --params experiments/ql04/few-time-validation.params.json --out OUT/ql04/ql04-few-time-validation-01.json --run-id RUN-ID
python -m walletwall_quantum.margins check OUT/ql04/ql04-signature-margins-01.json OUT/ql04/ql04-few-time-validation-01.json
node tools/sigm_recount.mjs OUT/ql04/ql04-signature-margins-01.json
python -I tools/sigm_known_answers.py UPSTREAM_DIR --check experiments/ql04/signature-margins-01.params.json
python -I tools/sigm_report.py evidence/signature-margins-01 research/signature-margins-01-results.md --check
python tools/sigm_negative_controls.py SCRATCH_DIR OUT/negative-controls.json
python -m walletwall_quantum.cv resilience --wycheproof WYCHEPROOF_DIR --crucible CRUCIBLE_EXE --crucible-source CRUCIBLE_DIR --openssl OPENSSL --out OUT
python -I tools/cr_report.py evidence/crypto-resilience-01 research/crypto-resilience-01-results.md --check
# diverse authorization 01: the off-chain steps (under a minute); the EVM measurement is described in evm/README.md
python -m walletwall_quantum.cv diverse --acvp ACVP_DIR --evm-inputs OUT/evm-inputs.json --openssl OPENSSL --out OUT
python -I tools/da_report.py evidence/diverse-authorization-01 research/diverse-authorization-01-results.md --check
# hash-based feasibility 01: the analysis of existing records (seconds); the EVM measurement is described in evm/README.md
python -m walletwall_quantum.hbf analyze --package evidence/diverse-authorization-01 --evm OUT/evm --params experiments/hbf01/parameter-sets.json --out OUT
python -I tools/hbf_report.py evidence/hash-based-feasibility-01 research/hash-based-feasibility-01-results.md --check
# stateful hash feasibility 01: the analysis of existing records (seconds); the vectors and the EVM measurement are described in evm/README.md
python -m walletwall_quantum.shf analyze --evm OUT/evm --vectors OUT/vectors.json --params experiments/shf01/parameter-sets.json --claims experiments/shf01/published-claims.json --out OUT
python -I tools/shf_report.py evidence/stateful-hash-feasibility-01 research/stateful-hash-feasibility-01-results.md --check
# stateful hash conformance 01: the analysis of existing records (seconds); the cases and the EVM measurement are described in evm/README.md
python -m walletwall_quantum.shc analyze --evm OUT/evm --vectors OUT/vectors.json --plan experiments/shc01/case-plan.json --out OUT
python -I tools/shc_report.py evidence/stateful-hash-conformance-01 research/stateful-hash-conformance-01-results.md --check
# EVM ML-DSA conformance 01: the case file, then (from evm/, see evm/README.md) the measurement, then the analysis
python -m walletwall_quantum.emc build --acvp ACVP_DIR --wycheproof WYCHEPROOF_DIR --out OUT/cases.json
python -m walletwall_quantum.emc analyze --cases OUT/cases.json --evm OUT/evm --blobs BLOBS --native evidence/crypto-resilience-01/records/wycheproof.json --out OUT
python -I tools/emc_report.py evidence/evm-mldsa-conformance-01 research/evm-mldsa-conformance-01-results.md --check
# Gen-2 verifier conformance 01: (from evm/, see evm/README.md) the world, then the cases, then the measurement, then
# the analysis; the offline checks need no EVM
python -m walletwall_quantum.g2v cases --plan experiments/g2v01/plan.json --world OUT/world/world.json --openssl OPENSSL_3_5 --out OUT
python -m walletwall_quantum.g2v analyze --plan experiments/g2v01/plan.json --world OUT/world/world.json --cases OUT/cases.json --native OUT/native.json --evm OUT/evm --emc-cases OUT/emc-cases.json --baseline evidence/evm-mldsa-conformance-01 --out OUT
python -I tools/g2v_report.py evidence/gen2-verifier-conformance-01 research/gen2-verifier-conformance-01-results.md --check
node --test evm/test/g2v_rules.test.mjs
# Gen-2 guardian conformance 01: the same commands with experiments/g2g01/plan.json (from evm/, see evm/README.md)
python -I tools/g2v_report.py evidence/gen2-guardian-conformance-01 research/gen2-guardian-conformance-01-results.md --check
# Gen-2 stateful conformance 01: the same commands with experiments/g2s01/plan.json (from evm/, see evm/README.md)
python -I tools/g2v_report.py evidence/gen2-stateful-conformance-01 research/gen2-stateful-conformance-01-results.md --check
# Gen-2 stateful conformance 02: the same commands with experiments/g2s02/plan.json (from evm/, see evm/README.md)
python -I tools/g2v_report.py evidence/gen2-stateful-conformance-02 research/gen2-stateful-conformance-02-results.md --check
# Gen-2 stateful conformance 03: the same commands with experiments/g2s03/plan.json and g2s03-vault.lock.json; the analysis
# also takes --previous evidence/gen2-stateful-conformance-02 --pins evm/g2s03-vault.lock.json (see evm/README.md)
python -I tools/g2v_report.py evidence/gen2-stateful-conformance-03 research/gen2-stateful-conformance-03-results.md --check
# Gen-2 verifier conformance 02: the same commands with experiments/g2v02/plan.json, g2v02-vault.lock.json and one
# --vault lifecycle=DIR; the controls are derived by tools/g2v_lifecycle_controls.py (see evm/README.md)
python -I tools/g2v_report.py evidence/gen2-verifier-conformance-02 research/gen2-verifier-conformance-02-results.md --check
# Gen-2 evidence continuity 01: the inventory against the repository, each sealed Gen-2 package against its recorded
# identities, the sealed reports recomputed from the package's own sealed inputs, and the results tables (no EVM, no
# Vault source, no network); evaluating a revision needs a local Git object store
# (research/gen2-evidence-continuity-01-runbook.md)
python -m walletwall_quantum.gec inventory --check
python -m walletwall_quantum.gec integrity
P=evidence/gen2-evidence-continuity-01
python -m walletwall_quantum.gec --inventory $P/inputs/inventory.json --integrity $P/records/integrity.json \
    cases --cases $P/inputs/cases.json --observations $P/records/observations --out OUT   # OUT: $P/records but for its run record
python -I tools/gec_report.py evidence/gen2-evidence-continuity-01 research/gen2-evidence-continuity-01-results.md --check
# Gen-2 recovery conformance 04: (from evm/, see evm/README.md) the world phase of the three plans of experiments/g2r04,
# then the analysis; the offline check needs no EVM and no Vault source
python -m walletwall_quantum.g2r analyze --study experiments/g2r04 --worlds OUT/worlds --out OUT/records
python -I tools/g2r_report.py evidence/gen2-recovery-conformance-04 research/gen2-recovery-conformance-04-results.md --check
# verifier regression 01: the case file (the baseline's builder), then (from evm/, see evm/README.md) the run, then the
# comparison; the cheap checks below need no EVM and recompute the sealed comparison's numbers
python -m walletwall_quantum.emc build --acvp ACVP_DIR --wycheproof WYCHEPROOF_DIR --out OUT/cases.json
python -m walletwall_quantum.vreg compare --suite experiments/vr01/suite.json --run OUT/evm --out OUT/comparison.json
python -m walletwall_quantum.vreg register-check experiments/vr01/fixtures-v1.json
python -m walletwall_quantum.vreg detect --suite experiments/vr01/suite.json --observations evidence/verifier-regression-01/inputs/release-observation
node evm/tools/vreg_verify.mjs evidence/verifier-regression-01 evidence/evm-mldsa-conformance-01
node --test evm/test/vreg_rules.test.mjs evm/test/vreg_gates.test.mjs evm/test/vreg_verify.test.mjs
# the replay gates through both implementations on the same altered records (needs Node.js: WWQL_NODE, or node on PATH)
python -m pytest -q python/tests/test_vreg.py python/tests/test_vreg_sealed.py -k both_implementations
python -I tools/vreg_report.py evidence/verifier-regression-01 research/verifier-regression-01-results.md --check
# the EIP-8355 vectors against the pinned Wycheproof files (both external inputs; section 2 of the record)
python -I tools/eip8355_check.py EIP8355_VECTORS.json WYCHEPROOF_DIR/testvectors_v1
```

Verifier regression, step by step. A new verifier build is regressed by adding it to a suite as a candidate of a
baseline lineage (its commit, compiler, settings and interface, and the previous candidate it is also compared with), fetching its commit, writing the pin lock
(`node src/vreg.mjs --write-pins ...`), running the runner twice and the comparison, and sealing the package. A newly
found defect becomes a permanent fixture by a new register version (`experiments/vr01/fixtures-v2.json`, naming
`fixtures-v1.json` by its SHA-512 and holding its fixtures unchanged) that a later suite names; sealed packages keep
the register version they used. A sealed regression package can itself be the next run's baseline. The detector
(`detect --live DIR`) is opt-in network use and is not scheduled.

Run benchmarks on an otherwise idle machine and record the conditions; the artifacts record the
platform, compiler, binary digest and dependency versions automatically.

## 4. Verify artifacts (either language)

```text
wwql artifact verify OUT/ql02.json
python -m walletwall_quantum verify OUT/ql02.json      # also checks the JSON Schema
wwql bench summarize --raw OUT/ql03/ml-dsa-65.raw.json # recompute a summary from raw samples
```

## 5. Package and check the evidence

```text
wwql evidence build OUT --kind EVIDENCE_PACKAGE --id SUBJECT-ID
wwql evidence check OUT
python -m walletwall_quantum evidence check OUT
(cd OUT && sha512sum -c SHA512SUMS)                    # independent L0 check
```

The manifest identity printed by `evidence build` is the commitment to record in the review
channel; a check is meaningful only against an identity obtained from a trusted place.

## 6. Negative controls (slow)

```text
python tools/negative_controls.py SCRATCH_DIR OUT/negative-controls.json
```

Copies the repository into SCRATCH_DIR, applies each deliberate defect in turn, and records the
named tests that catch it. The checkout itself is never modified.

```text
python -I tools/gec_mutants.py OUT/mutation.json
```

Makes wrong versions of the Gen-2 evidence continuity checker in a scratch copy of the package, each by one
change of one of ten kinds, runs its tests against each, and fails if one survives without an entry in
`experiments/gec01/mutation-justifications.json` (several minutes).
