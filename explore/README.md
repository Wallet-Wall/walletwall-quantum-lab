# Quantum Lab exhibit (explore/)

An interactive exhibit of the lab's merged, public research, built as one self-contained HTML page for Claude
Artifacts (and, if approved later, other surfaces). It presents existing results; it is not new research. Every figure
it shows is taken from a sealed evidence artifact or a research document of this repository and is checked against
that source every time the page is built.

> **Status: private prototype, for owner review (December 2026).** Not shared, not public, not listed on Explore, not
> deployed. Nothing here is a production-security claim, and nothing in it concerns any real wallet, key or person.

## Three rooms and a ledger

| Room | Experience | Sources |
| --- | --- | --- |
| The bench | Grover's search on 2 to 4 qubits, computed exactly in the browser as signed amplitudes and as one arrow turning between "others" and "marked", beside the lab's sealed QL-01 runs with and without synthetic noise; the CHSH control with its measurement directions; the QL-02 surface-code model as a conditional "what would the computation need" instrument | `evidence/ql-foundation-01`, `evidence/ql-foundation-01-r1`, `research/interpretations/` |
| The margin | The eight authorization profiles of QL-04 as an elevation: one course per part, one brick for every 32 classical bits, the binding course in brick red and the floor as a dimensioned datum; NIST's depth-limited reference figures; the model's open questions | `evidence/security-margins-01`, `research/SECURITY-MARGINS-01.md` |
| The verifier | The proposed 371-byte authorization message byte by byte; measured ML-DSA verification gas laid as one course up to the EIP-7825 cap, the verification that did not fit drawn across it; what independent verifiers agree on, and the limits of that agreement | `evidence/verifier-economics-01`, `research/AUTHORIZATION-MESSAGE-1.md`, `research/evm-mldsa-conformance-01-results.md`, `research/crypto-resilience-01-results.md` |
| The ledger | Every figure with its kind and source; the sealed packages' manifest identities; queued research; an in-browser SHA-512 comparison, byte by byte, of the data the page carries with the digest embedded in it, and a separate demonstration of what one changed byte does | all of the above |

Every figure carries one of six kinds: measured, simulated, published, derived, conditional, open (an unresolved
question), each with its own brick mark beside its word (`DESIGN.md` lists them). Every figure is a button that opens its source: file and line, or sealed artifact and JSON pointer, the raw
value and the evidence package's manifest identity. Method notes, caveats and large tables are folded behind
summaries, so each room opens on its instrument.

## Build and verify

Node.js 24 and git, no other dependencies, from the repository root:

```text
node explore/tools/build.mjs                    verify every claim, then write explore/dist/ and explore/PROVENANCE.md
node explore/tools/build.mjs --check            verify every claim and compare with the committed files (no writes)
node explore/tools/build.mjs --research-commit  print the pinned research commit
node --test --test-reporter=tap explore/test/qsim.test.mjs explore/test/page.test.mjs explore/test/ci-mode.test.mjs
```

`page.test.mjs` imports `ui.test.mjs`, the tests of the page's interactions, so the command above runs them too.

**The exhibit presents one research commit, and is verified against exactly that commit.** The commit is named in
`claims/registry.mjs`. The build reads every cited research file at that commit from the repository's git objects
(`git cat-file`, offline), requires the bytes to equal their SHA-512 pins in `claims/pins.json` (which record the same
commit), re-verifies every figure, quote and table row against them, and requires the committed `explore/dist/` and
`PROVENANCE.md` to be exactly what those bytes produce. A committed bundle is never trusted on its own: a changed
figure with regenerated checksums and page is refused. The build also refuses typed numerals, non-ASCII bytes and any
external load.

**Research changes stay independent of exhibit changes.** Later changes to research files in the working tree never
enter the check; the build only reports them. Presenting newer research is a deliberate exhibit change: name the new
commit in `claims/registry.mjs`, run `--pin`, rebuild and review.

**Shallow checkouts.** If the pinned commit or one of its files is not in the local objects, the build refuses with
exit code 2. CI fetches the pinned commit at depth one when its shallow checkout lacks it
(`git fetch --no-tags --depth=1 origin COMMIT`); the build itself never uses the network.

## Layout

```text
explore/src/          page template, rooms, styles, the exact simulator (qsim.js) and the page script (app.js), whose
                      first section, LXUI, is the pure logic of the interactions and is loaded by the tests
explore/claims/       registry.mjs: every figure, quote, dataset and table with its source; pins.json
explore/tools/        build.mjs: verification against the pinned research commit and the single-file build
explore/test/         the simulator against the sealed QL-01 artifact; page and bundle invariants; the interactions
                      (ui.test.mjs); provenance controls
explore/fonts/        Sora, Manrope and IBM Plex Mono (Latin subsets) as base64 text, with their SIL OFL 1.1 licences
explore/dist/         the built page, its data bundle and SHA512SUMS (committed, so the page never depends on Claude)
explore/PROVENANCE.md generated provenance matrix
explore/DESIGN.md     visual and interaction direction
explore/READINESS.md  publication-readiness checklist
```

## The data bundle

`dist/exhibit-data.json` is the page's data: JCS-WW canonical text (RFC 8785 with JSON numbers refused, as in the
lab's artifact contract), written without a final LF so that its SHA-512 equals the digest the page recomputes in the
browser. It is a presentation bundle of this exhibit, not a lab research artifact: it defines no commitment tag and
is not a WWIP manifest. The digest the page compares against travels inside the page, so agreement shows only that the
data and the digest it carries correspond; `dist/SHA512SUMS` in a trusted copy of the repository is the independent check.

## Publishing (owner decisions)

The page is published as a private Claude artifact from `dist/quantum-lab-exhibit.html`. Sharing it, making it
public, listing it on Explore, deploying it to the WalletWall website or packaging it for other assistants are
separate decisions for the owner; see `READINESS.md`.
