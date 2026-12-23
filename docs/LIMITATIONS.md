# Limitations

## Scientific

- **QL-01 is classical simulation.** Circuits of 2 to 4 qubits run on Qiskit Aer; nothing is
  physical quantum computation and nothing describes hardware performance. "Noisy" results come
  from a synthetic noise model, not from measurements of quantum hardware.
- **Synthetic noise.** Depolarizing gate errors and symmetric readout flips at chosen rates; no
  correlated, coherent, leakage or crosstalk errors; not calibrated to any device.
- **No extrapolation.** Grover search over 4 to 16 items shows the algorithm's mechanics only. It
  says nothing about searching for keys or hash preimages at cryptographic sizes.
- **CHSH on a simulator** checks the simulator and the circuits against quantum predictions; it
  is not a Bell test and says nothing about nature or devices. A finite-shot estimate can lie
  above 2*sqrt(2) by sampling variation (the ideal run's 2.8391 is within its 95% interval of the
  bound); the simulation never exceeds the quantum bound.
- **Reproduction scope.** QL-01 samples reproduce exactly for the same seeds, platform and
  dependency versions; across platforms or versions only the statistics are comparable.
- **QL-02 is a closed-form model**, not a simulation: magic-state factories (qubits and
  throughput), rotation synthesis, routing beyond the layout formula, decoding and control
  latency are not modelled. Within the model, physical qubit counts and runtimes are therefore
  lower bounds for the given logical counts; because those counts are 2017 algorithmic upper
  bounds, the rows are conditional model outputs, neither upper nor lower bounds on any real
  attack. No row is a minimum attack time.
- **QL-02 inputs are 2017 upper bounds.** Later constructions reduce the logical cost of
  ECDLP-256 substantially; the rows describe this one published estimate, not the best known
  attack, and are not predictions of any date.
- **QL-02 boundary rounding (model 0.2).** Model 0.1 used the estimator's closed-form distance
  formula, which rounding can move by one odd step at an exact boundary. Model 0.2 uses a guarded
  rule (relative margin 1e-9). Exact rational checks confirm every sealed 0.1 row, every 0.2 row of
  the published grid and 39 constructed boundary cases: coverage of tested inputs. That no input
  can make the guarded rule select a budget-violating distance is argued from a floating-point
  error estimate that assumes `f64::powi` behaves like repeated multiplication (Rust gives no
  precision guarantee for it); it is not proven (C-010). At an exact boundary the guarded rule is
  conservative by one odd step.
- **QL-03 measures one implementation on one host.** The host was not isolated (other
  processes, antivirus and other agent sessions ran), had no CPU pinning or frequency control,
  and runs Windows. Absolute times are indicative only; ratios between operations measured in
  the same run are more robust than absolute values.
- **Heap figures** count only allocations through the Rust global allocator, including the
  benchmark adapter's own output buffers (for example the signature `Vec`); stack use, where
  these implementations keep most of their state, is not measured.
- **Rejection checks** exercise specific malformed inputs (11 cases for ML-DSA-65, 7 for
  SLH-DSA-SHA2-192s); passing them does not show that every invalid signature is rejected.
- **No cross-implementation interoperability test yet**: both schemes are measured with one
  implementation each (roadmap R-4).
- **QL-04 is arithmetic on published figures.** Security margins 01 computes generic and published
  costs; none is the cost of an attack anyone can run, and none predicts a date. Its quantum rows
  are query counts, not circuits or resources. Its lattice figures are the designers' estimates of
  2021, taken as published and not recomputed. A NIST category is a floor defined by a reference
  attack and is never turned into an attack cost.
- **QL-04 composition is a model.** The weakest-link results depend on stated rules (series,
  hybrid, alternatives), assume sound combination and correct implementations, and cover generic
  attacks only. The profiles are a message layout published in an earlier record of this lab, the
  authorization interface of a published research prototype with a verifier assumed behind it, and
  hypothetical variants; none is a deployed system, and only the goals written in the parameter
  file are modelled.
- **QL-04 validation runs at toy sizes.** Collisions and preimages are searched on hash values
  truncated to 8 to 32 bits, and Grover's closed-form success probability is compared with a
  classical simulation of at most 2^14 amplitudes: a check of the arithmetic in floating point,
  not a quantum computation. Nothing there may be extrapolated to full-length functions.

## Security

- **Not audited.** Neither the lab's code nor the measured implementations have been
  independently audited for this use; the RustCrypto `ml-dsa` and `slh-dsa` crates are pre-1.0.
- **No side-channel evaluation.** Nothing here tests constant-time behaviour.
- **Integrity, not authenticity.** SHA-512 manifests show that bytes match a commitment; nothing
  is signed, and a manifest identity must come from a trusted channel to mean anything.
- **Not a WWIP verifier.** The lab writes WWIP 0.1 formats and checks its own packages; WWIP
  conformance is for the WWIP verifier to judge. The public WWIP 0.1 verifier accepted both
  packages (C-012); that verifier is itself experimental, pre-release and unaudited.
- **Lab-owned domain tags** (`walletwall.quantum-lab/0.1/...`) use the WWIP construction but are
  not WWIP registry entries; WWIP 0.1's registry is closed, and registration would need a new
  WWIP version (D-03, C-012).
- **Advisory checks are point-in-time.** Dependency advisory results cover only the exact versions
  in the two lockfiles at the time of the query; they are not proof that no vulnerability exists.

## External conformance batteries (crypto resilience 01)

- **A battery pass covers the battery.** The defect-class controls show that the two batteries see different
  classes: one of them did not notice three of seven controls. A pass on either is not a statement about classes
  it does not exercise, and neither measures execution time, side channels or fault behaviour.
- **SLH-DSA has no external negative battery** at the pinned revisions; pre-hash ML-DSA has none either.
- **The OpenSSL results are those of its command line**, which refuses every empty message; that limit is measured
  with a valid input, and the cases with an empty message are recorded as unsupported, whatever the vectors expect.
- **Published-defect statuses are probe results**, for the locked versions on one x86_64 machine. "Unaffected
  within the tested conditions" is not "free of the class"; timing defects are not evaluated at all.
- **The batteries are not redistributed.** Reproduction needs the two upstream repositories at the pinned
  revisions; the run refuses any other bytes.
- **The measured empty-message limit is specific to what was tested** (D-21): the interfaces and configurations of
  that study, with a positive control on one parameter set (ML-DSA-44). It is not proof for every parameter set.

## Two signatures on different foundations (diverse authorization 01)

- **Nothing is proved.** The composition checks record what component signatures verify as on finite inputs. They
  are not evidence of unforgeability, strong non-separability, simultaneous verification, key independence or the
  downgrade resistance of any system; the record lists each of these as not measured.
- **No construction, pair or profile is defined or selected.** Only published constructions are executed, and the
  context strings used are test labels.
- **The on-chain SLH-DSA verifier is third-party research code that its authors state is unaudited**, at one commit,
  compiled with one profile. Agreement on 49 cases per parameter set is not a correctness claim, and every cost
  stated is that one verifier's, not SLH-DSA's in general. The NIST pre-hash vectors do not apply to it and are
  counted as not run.
- **Gas above the per-transaction cap is not a transaction.** The category 3 and 5 figures come from a simulated
  network without the cap. Under the rules in force the verifier measured returns no verdict for any well-formed
  input of those sets; it answers only malformed ones.
- **Only the SHA2 parameter sets and pure signing were measured.** The SHAKE sets, pre-hash signing, execution time
  and side channels were not.
- **The negative vectors made for the measurement are not a battery.** Their expectations are what the validated
  implementations answer; they add no conformance evidence about those implementations (R-21 stays open).
- **Two sources were not read**, NIST SP 800-230 and NSA's CNSA 2.0 questions and answers (retrieval failed), and
  two papers were read in their abstracts only.
- **One statement is a short derivation, not a published result**: that a pair accepted only when both components
  verify over the same message is message-bound to the extent ML-DSA is.

## Category 3 and 5 hash-based verification (hash-based feasibility 01)

- **No verifier of the draft parameter sets was run.** The verifier measured fixes its Winternitz parameter and
  cannot verify them, and none was found. Every figure for a set of NIST SP 800-230 is arithmetic on counts and on
  per-call costs measured for other sets: derived, given as a range, never a measurement.
- **The draft may change.** SP 800-230 is an initial public draft. Its parameter sets, its conditions of use and the
  hash functions of its sets (which it does not restate, and which are assumed here to be those of FIPS 205) are as
  read on 8 December 2026.
- **The counting is checked on sets unlike the ones it is then applied to.** Out of sample it reproduces the six
  measured transactions to within 0.3 percent, all of them with the Winternitz parameter and the many tree layers of
  FIPS 205. The draft sets have one layer and shorter chains. Their figures are ranges between two bounds on what a
  verification costs beyond its hash calls; the upper bound is an assumption.
- **A compression costs more in a verifier than in a probe.** The same SHA-512 source read 59,806 gas per block in a
  probe contract of its own and 61,662 inside the verifier's build. An implementation that was only measured in a
  probe is priced as a range for that reason, and its cost inside a verifier is not known.
- **A cost is that of one source under one compiler profile.** The same published SHA-512 source differs by a factor
  of sixteen between the compiler's two pipelines. The implementations are third-party code that their authors do
  not state to be audited; a correct digest on the inputs tried is not a correctness claim.
- **Routes are described, not tested.** Native, proof-based, optimistic and stateful routes are assessed from their
  specifications and from published claims that were not checked here, among them the gas of a published LMS
  verifier. Proposals are described as their text and status stood on 8 December 2026.
- **Two terms are this record's reading.** "Independent verifier" is not defined elsewhere in the repository; the
  record states the reading it uses.
- **Not read:** NSA's CNSA 2.0 documents (retrieval refused); four papers were read in their abstracts only.
- **Only the SHA2 parameter sets and pure signing are covered.** The SHAKE sets, signing cost and side channels are
  not.

## Stateful hash-based signatures (stateful hash feasibility 01)

- **Only verification was measured.** Signing, key generation and state keeping were not, on any hardware: none was
  bought or examined. Everything said about hardware, backups and state comes from the documents cited.
- **One verifier, unaudited.** The measured code is third-party research code at one commit, which its authors call
  unaudited. It agrees with two Python implementations and with NIST's sixteen verification cases on every input
  tried; that is not a correctness claim. One of the two, `hsslms`, is the library its authors validated it against
  and the signer of every input here, and NIST's cases cover n = 24 with w = 1 and 2 only. No second on-chain
  implementation was found to compare it with.
- **A cost is a relation, not a number.** The gas of one verification depends on the message digest. Figures at the
  fewest and the most hash-chain steps, at tree heights that were not measured, and for a transaction at the most
  steps are derived from relations that are exact on the readings, and are labelled.
- **The verifier's entry point takes a 32-byte value.** Whole-message verification was measured through a probe that
  inherits the published source; the compiled code differs from the published contract's (15 gas less per hash-chain
  step; the fixed parts are read at different places, so only the difference per step is the compiler's), and those
  figures are the probe build's. The probe is measurement code, not a verifier.
- **Reuse was provoked, not attacked.** Three pairs of synthetic inputs share a leaf. The count of digests two signatures
  reveal is a count, not an attack cost, and no forgery was constructed.
- **No XMSS or XMSS^MT verifier was measured,** because none was found for the hash functions NIST SP 800-208
  approves; their rows are hash-call counts. The SHAKE256 parameter sets were not measured for any scheme.
- **Published figures are the authors'.** They were compared with the measurement, never fitted to. Nine of their ten
  single readings are possible readings of the measured relation; why the tenth is not, and why the fit their paper
  quotes departs from the relation, was not established. Their fitted lines were not reproduced: their signatures
  were not available and their harness was not run.
- **One NSA document was read by hand and in part,** because every scripted retrieval was refused: three pages of the
  CNSA 2.0 questions and answers, transcribed. The CNSA 2.0 advisory was not read.
- **Verifier independence is assessed in five dimensions** that this record defines for itself. They are a reading,
  not a standard's definition.

## Stateful hash conformance (stateful hash conformance 01)

- **Few known answers exist.** RFC 8554 Appendix F publishes two cases and RFC 9858 Appendix A four; they hold eight
  LMS signatures, six of parameter sets the verifier implements. Neither appendix publishes a negative case: the
  negative cases run are NIST's twelve ACVP sample vectors (SHA-256/192 with w = 1 and 2 only) and changes made here,
  which are derived and labelled as such. The two libraries judged the cases made here, not NIST's.
- **HSS on a whole message was not verified.** The published code verifies HSS only inside its entry points, with a
  32-byte value as the message. Each LMS signature of a two-level known answer was verified at its own level by the
  function, and the HSS reading of the published entry points only with a 32-byte stand-in. The harness composes no
  HSS verification.
- **One contract has no whole-message function, and another's was not run.** `LMSVerifier` verifies only inside its
  entry point, on a 32-byte value; `LMSVerifier2` has an internal function that takes a whole message, as
  `LMSVerifier3` does, and it was not probed.
- **The scope is the one each contract states.** Every answer is read against the contract's own header; an
  authorization profile's scope would be narrower, and this increment defines none.
- **Not every signer check could run.** The first case of RFC 8554 publishes no private key, a height-20 tree was not
  rebuilt, and hsslms implements no SHAKE256 parameter set.
- **Agreement on these inputs is not a correctness claim** for the verifier, and the verifier stays one unaudited
  implementation.

## EVM ML-DSA conformance (EVM ML-DSA conformance 01)

- **The batteries are finite.** No wrong answer on the executed cases bounds nothing beyond them; no fuzzing, formal
  analysis or source review of the verifiers was done.
- **Not every case was run.** Every ML-DSA-44 case and the internal-interface groups of ACVP are outside this
  increment's scope, although published verifiers expose them; the external-mu and HashML-DSA groups have no entry
  point in either verifier. All are listed with their reasons and none is counted as passed.
- **Two entries are a harness contract.** The SKALE library's full computation with a context, and its verification
  against caller-supplied key data, are reached through a harness contract compiled with the vendor's profile; their
  code and gas are the harness's, not the vendor's deployed contracts'.
- **The forwarding probe passes on 63/64 of its gas.** A forwarded call that ran out of gas is asked again directly
  with the whole cap; one case answered only that way, and its forwarded gas is not used as a cost.
- **The derived inputs show that a property exists, not every way it appears.** One coefficient and one bit of tr
  are changed; the substituted signature is made with a published signer on an edited secret key.
- **The code-key build's deposit was not decoded;** its verdicts equal the calldata build's on every case.
- **Both verifiers are unaudited research code** by their authors' own statements; agreement on these inputs is not a
  correctness claim.

## The verifier the Generation-2 closures call (Gen-2 verifier conformance 01)

- **Agreement on these inputs is not correctness.** The cases are finite: the battery of EVM ML-DSA conformance 01
  and edits of valid signatures by one stated change. No fuzzing, formal analysis or review of the verifier's source
  was done, and its authors state that it is unaudited research code.
- **The negative cases have no published expectation.** Each is an edit of a valid case whose rejection follows from
  FIPS 204 as read; the expectation stands on that reading and on no party accepting, not on a vector.
- **The key data is taken as given.** The verifier reads an expanded key that its vendor's module computes off chain.
  Every key here comes from KeyGen on a labelled seed; key data that is not the expansion of such a key is outside
  this increment, and EVM ML-DSA conformance 01 records what binds key data to a key.
- **Only the verifier is tested, not the closures.** The closures are compiled and deployed to read the messages and
  contexts they compute through view functions. No spend and no rotation is executed, no ECDSA signature is made, and
  nothing is concluded about the closures' own logic, their trust model or any Vault requirement.
- **One of the two closures was not public when the evidence was sealed.** The rotation closure's commit has since
  been published in the Vault repository, and every file pinned under it was found unchanged there (section 10 of the
  record). The plan and the pin lock inside the sealed package keep the wording of the time; the later commits of that
  Vault branch were not tested.
- **The closures were compiled here.** Their runtime sizes equal the sizes the Vault records; their code hashes, which
  enter the messages, are those of this build and were not compared with a Vault build.
- **Gas is execution gas on a local simulated EVM** (Hardhat EDR, Osaka rules), read through a forwarding probe or as a
  direct transaction to the verifier: not the cost of a spend or a rotation, and not a fee on any network.
- **noble is not independent of the verifier's key expansion,** which is built on it; the six other implementations
  are.

## Guardian and recovery messages (Gen-2 guardian conformance 01)

- **Verifier conformance, not end-to-end authorization assurance.** The closures' functions that count a quorum,
  enforce a delay and an expiry, advance a generation or bound a cancellation were not exercised. One recovery was
  initiated, once, as setup, and nothing is concluded from its being accepted.
- **Every generation is zero.** No recovery is executed and no roster replaced, so no message after such an act was
  read, and the comparison of a message with its fields cannot tell the generation slots apart; which generation
  sits where is taken from the Vault's source.
- **One request, one pinned block time, one delay and one expiry.** The possession message is reproduced for that
  window only; the window's boundaries were not exercised. The pinned time must lie after the simulated chain's
  clock, which the value chosen does until July 2036.
- **The cases are finite and the invalid ones have no published expectation,** as in Gen-2 verifier conformance 01,
  whose other limits (key data and key handles taken as given, closures compiled here, gas on a simulated EVM, noble
  not independent of the key expansion, two libcrux builds of one code base) apply unchanged.
- **The classical cancellation is outside the study.** It is signed with ECDSA alone and never reaches the verifier.
- **The two Vault commits were heads of draft pull requests.** A later change to a closure's messages, the verifier
  pin or the vendored sources makes this evidence describe something else.

## Messages across state transitions (Gen-2 stateful conformance 01)

- **Two kinds of result, kept apart.** Verifier conformance: the messages each closure computes after executed
  recoveries and roster replacements, the signatures over them and the parties' verdicts. Behaviour observed: what
  the closures did with 46 scripted calls. The second is an observation on those inputs and is not end-to-end
  authorization assurance; it is not a review of the closures.
- **Not exercised.** The classical cancellation and its bound; repeated or decreasing seats and the threshold beyond
  two valid approvals (every guardian refusal observed is at the first seat given); deadlines of functions other
  than the initiation and every deadline of the guardian closure; an incoming party that shares a key with a seated
  one; other orders of the same acts.
- **One script per closure, one delay and one expiry.** The window's boundaries were exercised for those values only.
- **Timing rules are read from the pinned sources.** Where the README is silent (whether a deadline is inclusive) the
  rule is the comparison in the code, so agreement with it says what the code does, not what was intended.
- **A refusal's reason is asked, not traced.** It is the error the same call gives before the transaction and again
  in the block the transaction was mined in; the two must agree. The transaction itself is not traced.
- **Every block time is pinned,** the chain's first included; the values chosen lie after the simulated chain's
  clock until May 2033.
- **The other limits of Gen-2 guardian conformance 01 apply unchanged** (finite cases without published
  expectations, key data and handles taken as given, closures compiled here, gas on a simulated EVM, noble not
  independent of the key expansion, two libcrux builds of one code base, commits that were heads of draft pull
  requests).

## Remaining authorization behaviour (Gen-2 stateful conformance 02)

- **Behaviour observed on 162 calls, in one order, with one delay, one expiry and one limit.** It is not end-to-end
  authorization assurance and not a review of the closures. A limit of zero and other parameters were not tried.
- **"Intended" is what the prototype's own README and comments say** at the pinned commits (Read). It is not a
  requirement, and the lab neither sets nor assesses one. Agreement between Read and Measured is agreement on the
  calls made.
- **A refused call leaving the state unchanged is the EVM's doing, not a finding.** What is observed is that each
  scripted refusal was a revert with the expected error. The storage hash around each call is a check on the harness;
  it reads 64 slots, which cover every state variable the two sources declare.
- **An order of checks is observed only where a call carries two faults,** for the ten pairs the record lists.
- **Not rebuilt independently:** the classical cancellation's message and digest are the closure's own. The
  recipient's balance after a spend is not read.
- **Not exercised:** a spend to the zero address; an asset that misreports a transfer; a key blob or a verifier
  whose code changes; a wrong proof of possession of an incoming guardian; a party sharing one key with a seated one;
  a classical cancellation in the second of its request's initiation; malformed cancellation signatures.
- **The ambiguities reported are questions.** The lab changed no contract and proposes no change.
- **The other limits of Gen-2 stateful conformance 01 apply unchanged.**

## The revised recovery closure (Gen-2 stateful conformance 03)

- **Behaviour observed on 199 calls at one pinned revision,** in one order, with one delay, one expiry and one limit.
  Not end-to-end authorization assurance, not a review of the change, and no statement that the change is right.
- **Intent is quoted, not assessed.** A quotation found in a pinned file shows that the sources say it. A class given
  to a finding is the lab's reading; the analysis refuses a class the measurement contradicts and cannot show that a
  class is the best one.
- **The comparison rests on the same labels in both studies** and compares outcomes, reported states, message fields,
  deployed code and gas. It does not compare traces.
- **Of the three kinds of key the revised check compares, two were told apart.** A party sharing only its key hashes,
  at other key handles, was not built, and the mixed parties were tried against a live request's incoming credential
  only.
- **"Unreachable" is not shown.** The one path by which an execution was refused for the roster in the earlier study
  now stops earlier; no other path was tried.
- **Not measured:** a classical cancellation in the block of its request's initiation; a limit of zero; the Vault's
  own suite; any closure other than the two read.
- **The earlier packages describe the revisions they pinned.** They are unchanged, and are not evidence about this
  revision.
- **The other limits of Gen-2 stateful conformance 02 apply unchanged.**

## The verifier lifecycle (Gen-2 verifier conformance 02)

- **Behaviour observed on 227 calls at one pinned revision,** in one order, with one delay, one window, one limit and
  two probe allowances. Not end-to-end authorization assurance, not a review of either closure.
- **Measured interoperability is not implementation assurance.** The four deployments compared are one build: one
  source, one compiler, one set of settings. That they answer alike on 2,432 cases says nothing of another
  implementation, of inputs not tried, or of whether the build is correct beyond those cases.
- **A failing verifier is stood in for.** Stand-ins of a few bytes and two fixtures of the Vault's own sources model
  ways a verifier can fail. The second derivation takes what each does from what the plan says it is, not from its
  code. A verifier that answers its known answer and refuses everything else, and one of another key format, were
  not built.
- **What a property rests on is the lab's reading** of what was measured, tied to the steps that show it. It is not a
  proof that the property rests on nothing else. Where the sources state a dependence and nothing here varied it,
  the row says "read".
- **What is kept and sent again was shown good for a spend only.** The same bytes were accepted before the change
  and refused after it, in three vaults. For a kept replacement, kept approvals and a kept proof, that they would
  have been accepted is derived.
- **Intent is quoted, not assessed.** A quotation found in a pinned file shows that the sources say it.
- **Where a refusal is decided is derived,** from the order of the source. It is observed only where a call that
  carries no signature, or two faults, shows it. A refusal's reason is asked of the node and not traced.
- **The probe's funding was tried on either side of a band, not in it.** Two gas limits that cannot fund the probe
  and four that certainly do; between them the source's own comparison decides, and nothing is derived or tried
  there. That the probe cannot be starved at any limit is not shown.
- **Not measured:** code that changes after it was pinned; a limit of zero; the least gas of any call; the boundary
  of the probe allowance; one recovery carried from initiation to execution on ECDSA alone; a spend to the zero
  address; an asset that misreports a transfer; the Vault's own suites. Five errors each contract declares were met
  by no scripted call.
- **The earlier packages describe the closures and revisions they pinned.** They are unchanged.
- **The other limits of the earlier Gen-2 studies apply unchanged.**

## Which evidence still applies (Gen-2 evidence continuity 01)

- **Bytes are compared; behaviour is not measured.** A study that "applies" pinned the bytes now at the revision.
  That is not a statement that the contract is correct, and identical compiled code is expected, never observed.
- **Dispositions are recommendations by fixed rules,** not decisions, and not admissions of anything.
- **The inventory covers what the harness reads by name and by import.** A file opened by a computed path would be
  missed; third-party packages are pinned by lockfiles, not kept.
- **Succession is only what a plan declares.** Another study that measured the same bytes supersedes nothing by
  itself; that judgment is left to a person.
- **Comment-only detection is textual and conservative;** quotations are matched as exact bytes on one line.
- **Producing commits are reachable through pull request heads only,** since each study was merged squashed.
- **A run is known by its record.** The checker runs nothing; a run record is taken as supplied, and the sealed
  reports are evaluated without one.
- **Git only, Linux only.** Submodules and large-file pointers are not followed; an object a partial store lacks is
  unreadable, never fetched (reads run with no transport allowed); nothing was measured on Windows.

## A limit of zero, ended requests and boundaries (Gen-2 recovery conformance 04)

- **Behaviour observed on 299 calls at one pinned revision,** with one delay, one window and two limits, zero and two.
  Not end-to-end authorization assurance and not a review of either closure.
- **"As documented" is the lab's reading,** stated before the run: what the quoted sentences say of each call. A
  sentence found in a pinned file shows that the file says it, not that it is true of a call nobody made.
- **A dead verifier is stood in for** by the Vault's own switchable fixture, which passes every question on to the real
  verifier or answers none. A verifier that answers its known answer and refuses the rest was not put in place.
- **The clock is the runner's.** Every call has a block of its own, at a set second later than its parent block's. A
  cancellation in the second of its own initiation was therefore not made, and nothing is said of a real chain's clock.
- **That the expectations came before the first run** rests on the date of a commit and on the lane's own log.
- **Not measured:** a limit of five; a cancellation signed by an outsider; a call that leaves a signature out, a used
  approval sent again and a proof tried on another request, which the documents state; a dead verifier under the delayed
  closure; the view `recoveryIsLive()`; the Vault's own suites; the verifier, whose deployed code is that of the two
  latest sealed studies.
- **The earlier packages describe the revisions they pinned.** They are unchanged, and the other limits of the earlier
  Gen-2 studies apply unchanged.

## Verifier regression (verifier regression 01)

- **No regression detected means none on these inputs.** The batteries and the binding inputs are those of EVM ML-DSA
  conformance 01, finite and unchanged; no fuzzing, formal analysis or source review of the candidates was done.
- **One vendor's lineage, through one entry.** The candidates are newer builds of the ZKNOX calldata verifiers the
  baseline measured; the second verifier of the baseline is unchanged upstream and was not run again, no other
  verifier was added (the runner reads one upstream repository per suite, so each needs an adapter), and the vendor's
  stored-key entry, which its pull request 46 concerned, is not a subject.
- **Cost is relative to a reference.** Each candidate is compared with the sealed baseline and, when the suite names
  one, with its predecessor in the same run. Against the sealed baseline alone, a defect cheaper than a candidate's own
  saving would not show (control DC-07: 221 inputs dearer than its base build, 65 dearer than the baseline).
- **The controls are defects of one build.** They show that each regression class is detected when it occurs on these
  inputs; they do not show that every defect of a class would be. DC-04 and DC-06 are declaration-level. One relaxed
  norm bound was accepted on one of the two boundary cases.
- **The gas sweep tries stipends; it proves no minimum.** 31 to 74 stipends on each of four cases per build (eight
  cases in all), and nothing is said of the others; its thresholds are where the binary searches located a change, not
  proven least stipends, and on two ML-DSA-65 cases the outcome is not monotone in the stipend (a no verdict between
  reverts), which the searches assume.
- **The release-change detector reads branch heads.** It cannot tell a documentation commit from a code change, it
  trusts what the remote reports, and nothing schedules it.
- **Simulated EVM.** Hardhat EDR under Osaka rules, as in the baseline; no verification ran on a network.
- **The EIP-8355 comparison is outside the package.** `tools/eip8355_check.py` gives it from two external inputs.
- **The measured builds only.** The named upstream commits, compiled from their pinned bytes; the results do not carry
  over to another revision, a local patch or another build of these verifiers.
- **Run identity.** A run is bound to its suite, controls, pin lock, compiler version and case file; its compiler
  settings are not recomputed from its records.
- **Empty reverts read as refusals,** as the baseline read them; the exact replay and control DC-06 guard against a
  harness fault that would read the same way.
- **Chained baselines are recounted in Python only.** The Node.js recount reads a conformance package as the baseline;
  extending it is part of R-32. The replay gates apply to a chained baseline in the Python comparison.
- **The replay gates cover the replayed builds and the forwarding probe.** The gas-sweep probe is not gated: a sweep
  is judged on its own stipends, not against a sealed sweep, and the baseline holds none.

## Signatures issued and the few-time component (signature margins 01)

- **One formula under one model.** Every figure follows from the published coverage formula with the message digest
  treated as a random function. It covers the few-time component of one key: attacks on the hash functions, the
  one-time signatures, the hypertree or an implementation, and any multi-key setting, are outside it.
- **The exponent is not the security of SLH-DSA.** Above 8n it says only that the few-time component is not the
  smaller one; below 8n it bounds that set from above in this model. 8n is the scale of a set and never an attack cost.
- **Quantum rows are ideal query counts.** No circuit, logical or physical resource, depth limit or run time is
  estimated, and no observed capability is described.
- **The 2^24 sets are a draft's.** They are those of the initial public draft of NIST SP 800-230 and may change.
- **Agreement is not proof.** Reproducing 132 published figures shows that the same formula is computed. The papers
  that state it at its origin were not retrieved and not read; the formula is taken from a third party's
  parameter-search tool the draft cites, at a commit later than the draft's date of access.
- **The checks of the formula run at toy sizes** and may not be extrapolated; no signature scheme was run and no
  signature, key or forgery was made.
- **A signature count is whatever was actually signed.** The model cannot see how a limit is kept, and nothing on a
  chain can: a signature made after a limit verifies like one made before it.
- **The second implementation confirms thresholds, it does not search for them**: it checks that a level holds at the
  sealed value and fails one hundredth on. The collision comparison uses 8n as a stand-in for the claimed category.

## Platform

- Developed and measured on Windows 11 (x86_64, MSVC toolchain, Rust 1.96.0, CPython 3.13.14).
  CI targets Linux; a Linux run is recorded only after the public repository exists.
- `python/pylock.toml` carries hashes for the Windows wheels used on the lab host; Linux uses the
  same pinned versions from `python/requirements-lock.txt`.
- Python is the Microsoft Store build of CPython on the lab host.
