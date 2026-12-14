# Publication-readiness checklist: Quantum Lab exhibit

Review date 2026-12-13. Research sources: Wallet-Wall/walletwall-quantum-lab at public main
`0ddd37e30bbe609eda1f59e5ac3a36816166e247` (pull requests #1 to #15, all merged).

## Verdict

| Use | Ready? | What stands in the way |
| --- | --- | --- |
| Source in this repository under `explore/` (draft pull request) | **For owner review** | Owner review and merge |
| Private Claude artifact for the owner | **Yes** | Nothing; it stays private |
| Shared with the organization, listed on its Explore page | **Not yet** | Owner decisions O-2 to O-4 and the checks marked "open" below |
| Public link | **Not yet** | As above, plus O-5 |
| Anthropic's public Explore gallery | Not applicable | Curated by Anthropic; there is no submission route, and none was attempted |
| WalletWall website, OpenAI or Copilot distribution | **Not yet** | Separate work, each needing the owner's approval (section 5) |

## 1. Checklist

Legend: [x] done and verified; [ ] open, with the reason.

**Research integrity**

- [x] Only merged public research at the pinned commit; no private research, credential or
  wallet record. A text scan of the built page finds none.
- [x] Every figure checked at build time against its source at the exact pinned research commit, read from git
  objects: 106 figures, 33 verbatim quotes, 17 datasets (6 of them table rows copied verbatim), 34 research files
  whose bytes must equal their SHA-512 pins for that commit. `node explore/tools/build.mjs --check`.
- [x] A committed bundle is never trusted on its own: the committed `explore/dist/` and `PROVENANCE.md` must be
  exactly what the pinned research produces, so a changed figure with regenerated checksums, page and matrix is
  refused (tested, also while research has moved on).
- [x] Every evidence file the page reads matches its package's `SHA512SUMS`; the 13 packages' manifest identities are
  in the page and in `PROVENANCE.md`.
- [x] No figure typed into the page: the build refuses any numeral in the template that is not a registered figure, a
  verbatim quote or an identifier.
- [x] Six kinds of figure on visible tags (measured, simulated, published, derived, conditional, open); each source's
  own label is shown in its source dialog.
- [x] No date, countdown or "years until". The QL-02 model runtime appears only as "days inside the model", beside the
  lab's statement that it is "not a prediction of when, or whether, any key can be computed" (O-6 can remove it).
- [x] WalletWall's avoid-list enforced by a test. "Quantum-vulnerable" appears only in the lab's verbatim open question
  U-8 and in QL-04 data, as NIST's name for a class of algorithms, never of a wallet.

**Scientific wording (reviewed in this increment)**

- [x] CHSH: the local limit is stated for local hidden-variable models; the measurement directions are named as
  directions in the Z-X plane of each qubit's Bloch sphere (the lab's own convention); the noiseless estimate above
  2 sqrt 2 is explained with the lab's sentence that the bound limits the expectation value, not an estimate.
- [x] Security margins: floors are in classical bits with a category; the caption no longer says the shortest part
  always binds (a pair of required signatures counts as the stronger); the digest rule is stated for an attacker who
  can shape the content.
- [x] Implementation diversity: independent code is said to guard against a defect one implementation does not
  share, with the lab's finding that, on these cases, requiring both would have caught nothing a single verifier
  missed; and that it gives no protection against an advance on the scheme.
- [x] Verifier conformance: "no wrong answer on 481 cases" now stands beside its limits, each in the lab's words: no
  production security claim; 150 cases not executed (not passed); no ML-DSA-44 or internal-interface case; running out
  of gas is not a rejection; unaudited verifiers; a simulated EVM.
- [x] The lede no longer says costs were measured "on Ethereum": they were measured in a simulated Ethereum virtual
  machine. The QL-02 lede no longer makes an unsourced claim about today's hardware.

**Build, tests and CI**

- [x] 21 of 21 tests. Provenance controls, run in temporary repositories built from the pinned commit's git objects
  (never from the current checkout, so they mean the same after later research merges): unchanged research verifies
  strictly; legitimate research changes (edited, removed and added files, or every cited file replaced) pass and are
  reported; a consistently regenerated tamper is rejected, also with research changes present; a figure changed in
  the registry is refused; a pinned commit that is not available, a cited file missing from it, an incorrect pin and
  pins written for another commit are each refused. Also: the simulator against the sealed QL-01 artifact (read at the
  pinned commit); build reproducibility; canonical number-free bundle; no external loads, storage, network or modal
  calls; unique ids; every element the script looks up exists; labelled controls; no looping motion; avoid-list.
- [x] One CI step, placed before the dependency-advisory step so that it keeps running if that step fails by design;
  Node.js built-ins and git, nothing installed. The build itself is offline; when the shallow checkout lacks the
  pinned research commit, the step fetches that one commit at depth one (the workflow header says so). No other
  shared file is changed.
- [x] Research lanes are never blocked by `explore/`: later research changes are reported, never verified against.
  Simulated by merging the verifier-regression research branch (R-31: new CI steps, a `docs/ROADMAP.md` change) into
  this branch in a throwaway clone: the merge is clean and every exhibit check and test passes.
- [x] Repository hygiene: ASCII only, no CR; fonts committed as base64 text (no binary files); the lab's secret scan
  finds nothing; no machine-specific paths, internal identifiers or session records.

**Browsers and accessibility** (local Playwright 1.61.1 builds: Chromium, Firefox and WebKit)

- [x] Mobile overflow: the earlier revision overflowed by **54 px at 390 px in all three engines** (the depth-bar labels
  ran past their track). Now **0 px** at 390, 768 and 1280 px in all three engines, also after cycling every verifier
  design, every profile and every depth limit.
- [x] No console errors in any engine (the page also declares an empty icon, so no browser requests one).
- [x] Keyboard: in all three engines, Tab reaches the first figure, Enter opens its source dialog with focus inside,
  Escape closes it and focus returns. Figures are buttons, so Safari's default settings (which skip links) still reach
  them.
- [x] Reduced motion: in all three engines, transitions are removed and an iteration completes at once.
- [x] Contrast: WCAG AA in every pairing used (lowest 4.64:1).
- [ ] **Safari itself** (macOS, iOS): only the WebKit engine was tested, not Safari or a phone.
- [ ] **Screen readers** (NVDA first, then VoiceOver): none was available. The structure is built for them (native
  controls, labelled groups, a polite live region for every result, a native dialog, text equivalents for charts), but
  no screen-reader claim is made until one is run.
- [ ] **The Claude artifact runtime itself**, signed in. The page needs nothing the runtime refuses (no network,
  storage, downloads, `alert` or `window.open`), but that rests on the documentation and on a stricter local policy,
  not on a signed-in test.

## 2. Artifact runtime and distribution constraints (official documentation read 2026-12-13)

- One HTML page under a strict content security policy: no requests to other hosts; at most 16 MiB. This page inlines
  its fonts and loads nothing at all.
- A new artifact is private to its owner, who shares it from the page: specific people, the organization, or a public
  link. On Team and Enterprise plans a public link needs external sharing enabled by an owner. Viewers outside the
  organization see the label "Content is user-generated and unverified."
- Explore (beta, 9 December 2026): an organization's Explore page lists artifacts shared with the organization whose
  creator left "Show on Explore" on. The public gallery is chosen by Anthropic. "Make your own" gives a viewer a private
  copy; copies from the public page carry no saved data. This page keeps no saved data. A copy that changes figures
  shows a different digest from `dist/SHA512SUMS`.

## 3. Explore presentation

Featured Explore artifacts open on one working object with one sentence of what is simulated and one instruction. This
page does the same: its first screen is the title and the live Grover plate with its instruction line.

Suggested listing text (O-2): **Quantum Lab exhibit**. "Run a quantum search, find the weakest link of an
authorization and see what post-quantum signature checks cost in a simulated EVM, using WalletWall Quantum Lab's
published research. Every figure opens its source."

## 4. Residual risks

| Risk | Mitigation in place | Remaining |
| --- | --- | --- |
| A figure read out of context (for example the QL-02 runtime) | Kind tag, caveat in the source dialog, the lab's non-claims verbatim | O-6 |
| Research changes after publication | Pins; `--ci` reports drift; the page names its research commit | Present newer research only by a reviewed exhibit change |
| Brand has no dark theme | One palette in every viewer theme | A night palette is a brand decision |
| Remixed copies | Embedded digest and repository fingerprints | Copies cannot be prevented |

## 5. Portability (evaluation only; nothing was changed in other repositories)

The page is one ASCII file with no dependencies, network, storage or runtime model call, so moving it is a packaging
question, not a rewrite.

- **WalletWall website:** the built file as a static page served with a policy that allows its inline script and
  style, or with the script moved to a file. A production deployment, so it needs the owner's approval and the site's
  own review and suites.
- **OpenAI:** an Apps SDK app can render an HTML widget that an MCP server returns as a resource; the data bundle could
  also be served as a tool result. Not tested.
- **Copilot (the WalletWall engine and plugin):** the engine could serve the same bundle as an evidence resource, and
  clients that render MCP UI resources could show the page. Pending engine changes should settle first.
- **Claude:** the same page is the artifact.

## 6. Owner decisions

- **O-1** Home of the source: decided, this repository under `explore/`.
- **O-2** Listing text, and whether to share with the organization with "Show on Explore" on.
- **O-3** Whether to add a gallery thumbnail (otherwise a screenshot of the first screen is used).
- **O-4** Whether the open checks (Safari, screen readers, the signed-in runtime) must precede any sharing.
- **O-5** Whether a public link is wanted at all; it shows the "unverified" label to outside viewers.
- **O-6** Keep or remove the QL-02 model runtime row.
- **O-7** Whether to plan website, OpenAI or Copilot distribution as separate work.
