# Verifier economics 01: what ML-DSA verification costs inside the EVM, measured

**Status: research record for independent review; not an audit.** This study measures, on a local simulated EVM, what it
costs to verify ML-DSA-65 and ML-DSA-87 signatures with published EVM verifier implementations, using the proposed
371-byte authorization message format 1 (AM-1, `research/AUTHORIZATION-MESSAGE-1.md`) and its class-specific contexts.
It establishes **execution cost, size and capacity figures for the named implementations, inputs and rules only**.
Performance does not establish cryptographic security: nothing here shows that any verifier is correct or sound, and
key-admission assurance remains deferred. No contract was deployed to any network and no production code changed.

## Scope and limitations in brief

| | |
| --- | --- |
| Completed | Three builds of the ZKNOX verifiers measured under one compiler profile and one EVM: ML-DSA-65 with a stored key, ML-DSA-65 and ML-DSA-87 with the key in calldata. AM-1 verification under its three class contexts, the 32-byte digest path, a message-length sweep across SHAKE256 block boundaries, SHAKE256 on the shared Keccak-f[1600] helper, ordinary invalid inputs, direct transactions, k verifications per transaction at the cap, key placement (storage slots, code, keccak256 commitment), deployment sizes, a second compiler. A positive control that reproduces the public Vault spike record, a reconciliation with the vendor's stated figures, two identical runs, one sealed evidence package. A survey of existing EVM verifiers and of the proposed native verification. |
| Not done | No public-network transaction; no rollup (Base, OP Stack) simulation and no L1 data fee in currency; no Glamsterdam simulation (estimates only); no review of any verifier's correctness or soundness; no HashML-DSA verifier (none found); no ERC-4337 bundler measurement; no Vault logic around the verification (decoding, replay protection, policy, transfer). |
| Boundary | Synthetic inputs only: the published AM-1 vectors, keys from public labelled seeds, artificial messages. Established implementations only; the harness adds measurement probes, no cryptographic code. |
| Consequence | The figures size the verification step of a future Vault. They are inputs to architecture decisions, not a security result and not a fee quote for any network. |

Every statement below carries one of six labels: **Documented** (a cited source states it), **Measured** (the evidence
package shows it, for the implementations, inputs and rules named, and nothing else), **Derived** (arithmetic on measured
figures under the rules in force on Ethereum mainnet today), **Estimate** (arithmetic under rules that are scheduled
but not active), **Hypothetical** (a proposal that no network has scheduled), **Unresolved** (an assumption relied on, or
an open decision).

The generated tables are in `research/verifier-economics-01-results.md`, rendered by `evm/src/report.mjs` from the
evidence records; no figure there is typed by hand. The harness is `evm/` (`evm/README.md`).

## 1. Question and scope

What does post-quantum authorization verification cost on the EVM today, and is it deployable under the limits that
apply? The study covers ML-DSA-65 and ML-DSA-87 verification; the 371-byte AM-1 message with full-message verification
under class-specific contexts; the cost of SHAKE256 message preparation; keeping a public key in storage versus passing it
in calldata; contract deployment size and gas; the per-transaction and per-block gas limits; existing EVM verifiers and
proposed native verification support. Measured costs, estimates and hypothetical protocol capabilities are kept apart.

## 2. Existing EVM verifiers and proposed native verification (Documented)

| Implementation or proposal | Parameter sets | State on 2026-12-06 | Used here |
| --- | --- | --- | --- |
| ZKNoxHQ/ETHDILITHIUM (MIT) | default branch: ML-DSA-44 and a non-standard Keccak variant; branch `mldsa-65` (4c370bb5, 2026-09-16): ML-DSA-65 with a stored expanded key; branch `mldsa87` (d46aa700, 2026-10-30): ML-DSA-65 and ML-DSA-87 with the expanded key in calldata | no tags or releases; the vendor's changelog states its own gas figures; the vendor later removed the stored-key path from ML-DSA-65 (its decision record ADR-007) and offers ML-DSA-87 with a calldata key only (ADR-012) | yes: three builds (section 3) |
| fireblocks-labs/evm-ml-dsa-verifier | ML-DSA-44 only | main at cca262b5; its README states 1,226,311 gas per verification and ships formal-verification work for its kernels; the ZKNOX builds bind the same Keccak-f[1600] helper | no: no ML-DSA-65 or ML-DSA-87 |
| Public Vault spike (Wallet-Wall/walletwall-vault, `prototype/vnext-kernel/pq-verifier-spike`, 68ae2c08) | ML-DSA-65 (vendored ZKNOX 4c370bb5) | conformance and gas record of 2026-11-09, local EVM | yes: as the positive control (section 4.8) |
| EIP-8051 | ML-DSA-44 (and the Keccak variant) | Draft; 32-byte message, pre-expanded 20,512-byte key, 4,500 gas | no: Hypothetical |
| EIP-8355 | ML-DSA-44, -65, -87 | Draft (2026-07-30); message of any length, FIPS 204 public key, **empty context only**, 6,500 / 9,000 / 13,500 gas plus 6 per message word; its authors state the figures need benchmarking | no: Hypothetical |
| EIP-7932, EIP-8141, EIP-7885 | transaction-level signature algorithms, frame transactions, an NTT precompile | Draft | no |

None of these proposals is scheduled: the Glamsterdam meta EIP (EIP-7773, Last Call) schedules neither EIP-8051 nor
EIP-8355. No established EVM verifier of HashML-DSA (FIPS 204 section 5.4) was found.

## 3. Method

**Implementations.** `zknox-65-code` (4c370bb5: the expanded key is deposited once by `setKey` as two contracts of
20,161 bytes and verifications pass a 40-byte handle), `zknox-65-calldata` and `zknox-87-calldata` (d46aa700: the
38,112- or 67,680-byte expanded key travels in every verification's calldata and the caller binds it with keccak256).
Every upstream file read (31) is pinned by SHA-512 (`evm/upstream.lock.json`); the vendor's own JavaScript expands each
public key. Compiler profile: the vendor's (`foundry.toml`: evm osaka, via-IR, optimizer runs 1,000,000) with the
vendor's compiler solc 0.8.30; the latest release, solc 0.8.39, as a sensitivity check. Both compilers are official
linux-amd64 builds accepted only when the release list's sha256 and keccak256 both match.

**EVM.** Hardhat 3.14.0 with EDR 0.17.0 (the versions the public Vault repository pins), chain type l1, hardfork osaka
(EIP-7825 per-transaction cap enforced), block gas limit 60,000,000, zero base fee. The npm lockfile is derived as an
exact subset of the public Vault lockfile at 68ae2c08 and checked against `evm/lock-source.json`; it is committed
(`evm/package-lock.json`), verified before every installation (`evm/tools/install.mjs`) and covered by CI's advisory
audit (`docs/DEPENDENCIES.md`, which also records its one open advisory).

**Inputs.** The eleven published AM-1 vectors (signer K-1, 371-byte messages, contexts of 44, 40 and 39 bytes); K-1
re-derived from its published seed by @noble/post-quantum equals the published key, and noble's deterministic signatures
equal the published dilithium-py signatures byte for byte. ML-DSA-87 signs the same eleven message byte strings under
the same contexts with a key from a labelled seed (AM-1 names ML-DSA-65, so these rows measure cost at the same lengths,
not a profile instance). A sweep of message lengths placed on both sides of each SHAKE256 block boundary. Ordinary
invalid inputs derived from one valid vector. Every signature is checked off chain with @noble/post-quantum first.

**Quantities.** *Inside the call*: a `gasleft()` difference around one STATICCALL from a probe contract (the verifier
plus the call opcode). *Direct transaction*: a transaction calling the verifier, its receipt's gas used, split into
calldata gas (EIP-2028) and execution; the EIP-7623 floor is evaluated for each. *k per transaction*: the largest number
of verifications in one probe call whose gas estimate fits the cap, then sent at the cap. Each AM-1 figure is measured
three times and must be identical; the whole campaign runs twice in separate processes and every record must be
byte-identical.

**Reuse of existing measurements.** The public Vault spike measured the stored-key build under the same EVM, compiler
and settings with 32-byte digests. Its figures were reproduced exactly here (section 4.8) and are applicable to the
digest path; they do not apply to AM-1 (a 371-byte message under a non-empty context), which is why AM-1 was measured.
The vendor's stated figures (forge, its KAT vectors) were reconciled, not substituted. Unpublished WalletWall research
measurements were not used.

## 4. Findings

### 4.1 AM-1 verification fits comfortably in one transaction (Measured)

| Build | Inside the call, mean (min - max) | Direct transaction, mean | Calldata bytes |
| --- | --- | --- | --- |
| `zknox-65-code` | 1,668,027 (1,663,514 - 1,672,233) | 1,745,572 | 4,100 |
| `zknox-65-calldata` | 1,321,497 (1,317,575 - 1,325,617) | 1,882,173 | 42,148 |
| `zknox-87-calldata` | 1,753,658 (1,750,679 - 1,757,490) | 2,710,502 | 73,028 |

A direct transaction uses 10.4%, 11.2% and 16.2% of the 16,777,216 cap. Inside the call the newer ML-DSA-65 build
executes 20.8% less than the older one (vendor kernel work) but pays 483,852 gas of key calldata. ML-DSA-87 costs 32.7%
more than ML-DSA-65 inside the call (same build) and 44.0% more as a direct transaction. The gas of a verification
depends on the signature: across the eleven messages of identical length the spread is 6,811 to 8,719 gas (at most
0.61%).

### 4.2 Full-message verification and class contexts are cheap (Measured)

Against the same key, verifying the 371-byte message under its class context costs 124,340 (`zknox-65-calldata`),
124,534 (`zknox-65-code`) and 124,996 (`zknox-87-calldata`) gas more than the 32-byte digest path: 7.7% to 10.4%.
The difference is three Keccak-f[1600] permutations: mu = SHAKE256(tr || M') absorbs 481 bytes (four 136-byte blocks)
instead of 98 (one block). The three class contexts (39 to 44 bytes) add no block: the AM-1 mu input has four blocks with
any of them or with the empty context. The digest path is a different construction from verifying the message (FIPS 204
section 5.4 defines pre-hashing as HashML-DSA; EIP-8355's rationale calls a bare 32-byte digest an unnamed third
construction); it was measured only to isolate the cost.

### 4.3 SHAKE256 in EVM bytecode is a large share of the cost (Measured, Derived)

One permutation on the vendor's Keccak-f[1600] helper costs 41,364 gas (one block alone 45,430; each further block
41,364 to 41,368, measured at four boundaries). Derived from these figures, the three SHAKE256 evaluations of one AM-1
verification (mu, the c~ check over mu and w1, SampleInBall) cost 508,660 to 508,672 gas for ML-DSA-65 (38.5% of the
calldata build's verification) and 591,412 to 591,424 for ML-DSA-87 (33.7%). The message format can change the mu part
only; the c~ check is fixed by the parameter set.

### 4.4 Invalid input is cheap to refuse only when it is malformed (Measured)

A short signature, an over-long context or a malformed key argument is refused for 3,771 to 38,739 gas; a hint count
above omega for 15,725 to 51,335; a z coefficient outside the norm bound for 82,086 to 140,127. A flipped message bit, the
wrong class context, a flipped c~ bit or another key's valid signature is detected only by the full computation, at the
cost of an accepted verification (100.1% or more of the cheapest acceptance). Whoever pays for submitted signatures pays
full price for well-formed forgeries.

### 4.5 Keeping the key: storage, code or calldata (Measured, Derived)

For a FIPS 204 public key (1,952 / 2,592 bytes) the measured costs are: storage slots 1,360,669 / 1,806,689 to write and
142,125 / 188,511 to read cold; code (the SSTORE2 layout) 423,509 / 551,795 to write and 3,899 / 4,205 to read; a keccak256
commitment 23,246 / 23,492 to write and 3,249 / 3,495 to check against a key in calldata. The expanded keys the measured
verifiers consume are 19.5x (ML-DSA-65) and 26.1x (ML-DSA-87) larger: 38,112 bytes cost 483,852 gas of calldata per
verification and 67,680 bytes cost 859,032; their keccak256 check costs 19,599 and 36,675.

Break-even between the stored key and the calldata key, ML-DSA-65 (Derived): placement alone, 18.3 verifications per key
(the setKey deposit of 8,710,261 against 476,293 gas saved per verification); the two published builds, which also differ
in kernel speed, 55.8 verifications. Both count L1 execution and calldata gas only; on a rollup the L1 data fee grows with
calldata bytes (Documented: Base's fee is computed from the compressed size of the signed transaction) and favours the
stored key further. ZKNOX offers no stored-key ML-DSA-87 build; storing its expanded key as code would take three
contracts and 13,665,303 gas of deployment at today's prices (Measured, probe).

### 4.6 Deployment (Measured)

| Build | Runtime bytes (EIP-170 headroom) | Deployment gas |
| --- | --- | --- |
| `zknox-65-code` | 24,272 (304) | 5,242,460 |
| `zknox-65-calldata` | 23,642 (934) | 5,094,537 |
| `zknox-87-calldata` | 23,803 (773) | 5,128,398 |

Each needs the shared 21,622-byte Keccak-f[1600] helper (4,716,328 gas, deployed once). Everything deploys in one
transaction under the cap. solc 0.8.39 instead of 0.8.30 changes runtime sizes by at most 13 bytes and AM-1 gas by at
most 373, so the compiler can be chosen on its bug list rather than on cost.

### 4.7 Transaction and block capacity (Measured, Derived)

Under the 16,777,216 cap, one transaction holds 9 (`zknox-65-code`), 8 (`zknox-65-calldata`) or 6 (`zknox-87-calldata`)
AM-1 verifications; one more fails at the cap, and a transaction asking for 16,777,217 gas is refused by the node. The
128 KiB per-transaction size that geth and reth accept into their pools (Documented: `txMaxSize` and
`DEFAULT_MAX_TX_INPUT_BYTES`, each 4 x 32 KiB; a node policy, not a consensus rule) limits calldata-key batches to 3
(ML-DSA-65) or 1 (ML-DSA-87) verifications per transaction (Derived). At the block gas limits read on 2026-12-06
(Ethereum 60,000,000; Base 40,000,000 per 200 ms block; OP Mainnet 40,000,000), one block holds 22 to 34 single
verifications on Ethereum and 14 to 22 on Base, ignoring all other traffic (Derived).

### 4.8 Controls (Measured)

The two complete runs produced byte-identical records. The positive control reproduced the public Vault spike's record
exactly: setKey gas over its 8 keys, inside-call gas over its 32 digest vectors (mean 1,543,262), runtime size, and the
code without its metadata; compiling the same upstream files with CRLF line endings, as the spike's Windows checkout did,
reproduces its full runtime and creation hashes. On the vendor's own KAT vectors this harness measures 1,196,490 and
1,628,656 gas inside the call against the vendor's stated 1,198,467 and 1,633,524 (ML-DSA-65 and ML-DSA-87), and full
transactions of 1,752,747 and 2,581,177 against 1,756,537 and 2,584,979: 0.15% to 0.30% below. The source of these small
differences (the vendor measures with forge from its own test contract) was not investigated.

### 4.9 Scheduled rule changes move both key placements (Estimate)

Glamsterdam is active on Sepolia since 2026-10-06 and has no mainnet date (EIP-7773, Last Call). Applying one scheduled
parameter at a time to the measured figures: EIP-7976's calldata floor of 64 gas per byte would bind for every
calldata-key verification, raising it to about 2,718,472 (+44.4%, ML-DSA-65) and 4,694,792 (+73.2%, ML-DSA-87) gas, and
leave the stored-key verification unchanged; EIP-8037's 1,530 gas per new state byte would raise the stored-key deposit
to about 62.6 million gas, more than one block's 60 million today, and storing a public key as code to 3.2 or 4.2 million;
EIP-7954 would raise the runtime limit to 65,536 bytes, enough for the ML-DSA-65 expanded key in one contract but not the
ML-DSA-87 one. EIP-2780 and EIP-8038, also scheduled, are not modelled.

### 4.10 Native verification would change the scale, but none is available (Hypothetical)

EIP-8355 as drafted would charge 9,072 gas (ML-DSA-65) or 13,572 (ML-DSA-87) for a 371-byte message, plus at most 90,112
or 121,440 gas of calldata: about two orders of magnitude below the measured verifiers. As drafted it cannot verify an
AM-1 signature, because it fixes the context to empty while AM-1 signs each class under its own context; EIP-8051 accepts
only ML-DSA-44 and a 32-byte message. Neither is scheduled for any network upgrade.

## 5. Comparative feasibility matrix

Per AM-1 authorization, the verification step only, under the rules in force on Ethereum mainnet today unless labelled.

| Option | Parameter set | Verifies AM-1 as specified | Gas per verification (direct transaction) | Calldata per verification | One-time per key | Per transaction at the cap | Implementation status | Label |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A. ZKNOX, stored key | ML-DSA-65 | yes | 1,745,572 | 4,100 bytes | setKey 8,710,261 | 9 | vendor branch, untagged; path later removed by the vendor | Measured |
| B. ZKNOX, calldata key | ML-DSA-65 | yes | 1,882,173 + 19,599 caller check | 42,148 bytes | commitment write 39,596 | 8 (3 within 128 KiB) | vendor branch head, untagged | Measured |
| C. ZKNOX, calldata key | ML-DSA-87 | same lengths (an ML-DSA-87 profile would be a new profile) | 2,710,502 + 36,675 caller check | 73,028 bytes | commitment write 56,672 | 6 (1 within 128 KiB) | vendor branch head, untagged | Measured |
| D. Stored ML-DSA-87 key | ML-DSA-87 | - | not offered | - | about 13.7 million over three contracts | - | no established build | Measured (probe) |
| B or C after Glamsterdam | as B, C | as B, C | about 2,718,472 / 4,694,792 (calldata floor) | as B, C | as B, C | fewer | scheduled, no mainnet date | Estimate |
| A after Glamsterdam | ML-DSA-65 | yes | unchanged by the floor | 4,100 bytes | about 62.6 million (more than one block) | as A | scheduled, no mainnet date | Estimate |
| E. EIP-8355 precompile | 44 / 65 / 87 | no (empty context only) | 9,072 / 13,572 plus calldata | 5,632 / 7,590 bytes | none | many | Draft, not scheduled | Hypothetical |
| F. EIP-8051 precompile | 44 | no (32-byte message) | 4,500 plus calldata | 22,964 bytes | none | many | Draft, not scheduled | Hypothetical |
| G. HashML-DSA on chain | - | different construction | no established EVM verifier | - | - | - | not available | Documented |

Feasible today, in gas terms: A, B and C. None of them is evidence of security.

## 6. Execution and deployment constraints

| Constraint | Value | Applies to | Label |
| --- | --- | --- | --- |
| Per-transaction gas cap (EIP-7825) | 16,777,216 | Ethereum since Osaka; Base since Azul (deposits exempt); OP Stack chains through the Karst upgrade, whose activation was not confirmed here | Documented |
| Block gas limit | 60,000,000 (Ethereum), 40,000,000 per 200 ms block (Base), 40,000,000 (OP Mainnet) | read 2026-12-06 from public endpoints; set by validators or the chain operator and changes over time | Documented (read) |
| Runtime size (EIP-170) / initcode (EIP-3860) | 24,576 / 49,152 bytes | every measured verifier fits (headroom 304 to 934 bytes) | Documented, Measured |
| Calldata floor (EIP-7623) | 10 / 40 gas per zero / non-zero byte | never binding for these transactions | Documented, Measured |
| Pool size per transaction | 131,072 bytes (geth, reth) | node policy, not consensus | Documented |
| ERC-4337 user operations | bundler policies, not consensus | the vendor expects a 41,824-byte ML-DSA-65 signature field to meet bundler limits before the 128 KiB pool size | Documented (vendor) |
| Rollup L1 data fee | computed from the compressed size of the signed transaction and Ethereum's fees | Base; not measured in currency | Documented |
| Scheduled (Glamsterdam) | EIP-7976 floor 64 per byte; EIP-8037 1,530 per state byte; EIP-7954 65,536 / 131,072 bytes | Sepolia since 2026-10-06; no mainnet date | Documented, Estimate |

## 7. Recommendations for Vault architecture research

These are research recommendations for the owner and for review, not decisions.

1. Keep full-message verification of AM-1 with its class contexts. It costs 124,340 to 124,996 gas (7.7% to 10.4%) more
   than a digest path, the contexts add nothing, and it stays within pure ML-DSA instead of an unnamed digest construction.
2. Treat ML-DSA-65 as the practical default and ML-DSA-87 as feasible but calldata-heavy: with the only established
   ML-DSA-87 build the key travels in every transaction (73,028 bytes, one verification per pooled transaction).
3. Decide key placement per chain and per expected number of verifications per key, and keep AM-1 independent of it
   (AM-1 already binds the key identity tr, not a storage location). Today a stored key repays its deposit after about 18
   verifications on L1 gas; rollup data fees favour the stored key; the scheduled Glamsterdam rules penalise calldata
   keys (EIP-7976) and stored keys (EIP-8037). Revisit when Glamsterdam has a mainnet date.
4. If a calldata key is chosen, its on-chain binding is the caller's commitment. keccak256 is the EVM-native choice
   (19,599 / 36,675 gas to check); SHA-512 has no native EVM support and was not measured, so the binding hash would be
   a justified exception to the SHA-512 default (as the AM-1 destination code hash already is) or a separate measurement.
5. Budget gas from the maximum observed for the exact message length plus the signature-dependent spread (up to 0.61%
   here), not from a mean; never let a third party make the Vault pay for submitted signatures, because a well-formed
   forgery costs a full verification.
6. Do not design around an undeployed precompile. If future compatibility with EIP-8355 matters, the choice between
   keeping class-specific contexts and moving class separation into the message alone is a security decision for review.
7. Pin and independently review any verifier build before use: the measured ML-DSA-65 and ML-DSA-87 builds are on
   untagged vendor branches, and these figures say nothing about their soundness. Gas does not distinguish solc 0.8.30
   from 0.8.39, so the compiler can be chosen on its known-bug list.
8. The Keccak-f[1600] permutation (41,364 gas in bytecode) is the largest single cost driver; native support for it would
   cut more than any message-format change. No such proposal was evaluated here.

## 8. Unresolved security and economic assumptions

| Id | Assumption or open question | Label |
| --- | --- | --- |
| VE-U1 | The measured verifiers are correct and sound for every input. Not assessed here; conformance runs (the public spike's) are not a proof; the helper's Keccak-f bytes have no surviving generator upstream (Documented by the public spike record). | Unresolved |
| VE-U2 | An expanded key, stored or in calldata, corresponds to a canonical FIPS 204 public key. The verifiers check its shape only; correspondence is established off chain. Key-admission assurance stays deferred. | Unresolved |
| VE-U3 | Rollup costs. The L1 data fee depends on the compressed transaction size, Ethereum's fees and operator scalars; no currency figure is given. | Unresolved |
| VE-U4 | Glamsterdam. Estimates apply one parameter at a time; EIP-2780, EIP-8038 and EIP-7778 interactions are not modelled; Last Call parameters can still change; no mainnet date. | Unresolved |
| VE-U5 | Gas limits and pool policies change over time; per-block counts are a snapshot of 2026-12-06 and ignore other traffic. | Unresolved |
| VE-U6 | Other clients charge the same gas as EDR 0.17.0 under Osaka (consensus rules); no second client was run. | Unresolved |
| VE-U7 | Worst-case gas over all signatures. The spread was measured on 11 AM-1 vectors and a sweep; rare paths (for example SampleInBall's fallback) were not forced. | Unresolved |
| VE-U8 | The Vault's own logic (decoding, replay protection, nonce and expiry, policy, transfer) adds gas not measured here. | Unresolved |
| VE-U9 | Who pays for rejected verifications, and how submission is rate-limited, is a Vault design question. | Unresolved |
| VE-U10 | The proposed precompiles' gas schedules are unbenchmarked drafts; their availability on any network is unknown. | Unresolved |

## 9. Reproduction

`evm/README.md` lists the commands. The evidence was produced under Linux (WSL2, Node.js 24.16.0) from a clean checkout
of the commit named in `inputs/pipeline.json`: derive and check the lockfile, `npm ci --ignore-scripts`, check the
upstream pins, verify the compilers, query OSV, run the campaign twice, compare the runs byte for byte, assemble the
package, build its manifest with `wwql`, check it four ways (wwql, the Python twin, GNU `sha512sum`, the public WWIP 0.1
verifier) and render the results tables. `node evm/src/report.mjs evidence/verifier-economics-01
research/verifier-economics-01-results.md --check` re-renders the tables from the package with Node.js built-ins only.
Since review item VE-R01 the same lockfile is committed and `evm/tools/install.mjs` verifies it before installation;
`node evm/tools/verify_lock.mjs --fetch --evidence evidence/verifier-economics-01` (from the repository root) confirms
that the committed lockfile is the one the package records.

## 10. Evidence

`evidence/verifier-economics-01` (subject `ql-verifier-economics-01`), WWIP Manifest 0.1 identity
`c2e25fe21e0a62e91c709a51625d4bb30ac0ab88de9827b5db88b3a335dba1c5b66118cf5bb40a6a5d777799da7f4fffe8b9519dfbb169a63a4afac9759f7cc1`,
produced from a clean checkout of commit d77b92f5cb7adb7c40a2888ee07f6d8ad436c918 and checked by `wwql`, the Python
twin, GNU `sha512sum` and the public WWIP 0.1 verifier. `records/` holds the measurement records of the first run;
`verification/reproduction.json` shows the second run byte-identical; `inputs/` holds the pipeline steps, the SHA-512
of every committed file the run read, the lockfile derivation, the compiler verification, the OSV answer and the public
sources (pinned files, fetched pages, chain reads). How to verify a package: `docs/EVIDENCE.md`.

## 11. Limitations

Local simulated EVM only; one EVM implementation; three builds from one vendor; synthetic inputs; the ML-DSA-87 rows
use AM-1's lengths, not an ML-DSA-87 profile; the digest path is a comparison point, not a recommendation; estimates
apply published parameters to measured figures and are not simulations; the hypothetical precompiles are drafts. The
study measures cost and capacity, never security.
