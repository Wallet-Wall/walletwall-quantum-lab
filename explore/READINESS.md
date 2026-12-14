# Publication-readiness checklist: Quantum Lab exhibit (the Living Exhibit)

Review date 2026-12-14. Code baseline: Wallet-Wall/walletwall-quantum-lab at public main
`f717f21daab5be79443040ac761e3a5c096c35d1` (pull requests #1 to #18). Research presented: commit
`0ddd37e30bbe609eda1f59e5ac3a36816166e247` (pull requests #1 to #15), unchanged by this revision.

This revision redraws the exhibit in WalletWall's Living Record language (see `DESIGN.md`). It changes how the
research is shown, not the research: the claims registry, the pins, the build tool, the simulator and the data bundle
are untouched, and the bundle is byte-identical.

## Verdict

| Use | Ready? | What stands in the way |
| --- | --- | --- |
| Source in this repository under `explore/` | **Merged** (pull request #18, after an independent review of the whole branch) | This revision adds one thing found in release verification: the page scrollbar was still the browser's default, and now follows the WalletWall site |
| Original private Claude artifact | **Kept as the rollback reference** | Not replaced, not written to |
| Release artifact, "WalletWall \| Quantum Lab", private to the owner | **Staged** | The gates below that are still open; then the owner shares it. Its page is this build plus one line in the head naming its gallery thumbnail, which the platform requires for a thumbnail |
| Shared with the organization, listed on its Explore page | **Not yet** | The open gates below, then owner decisions O-2 to O-4 |
| Public link | **Not yet** | As above, plus O-5 |
| Anthropic's public Explore gallery | Not applicable | Curated by Anthropic; there is no submission route, and none was attempted |
| WalletWall website, OpenAI or Copilot distribution | **Not yet** | Separate work, each needing the owner's approval (section 5) |

**Public-release gates.** The owner decided on 2026-12-14 to proceed toward publication. What was actually checked:

| Environment | Outcome | Notes |
| --- | --- | --- |
| Signed in to claude.ai, desktop (the Claude desktop app's browser, Chromium) | **Checked 2026-12-14** | Fonts and layout as in the local build; the SHA-512 check ran and reported 64 of 64, so the artifact frame provides `crypto.subtle`; room links scroll inside the frame; the source dialog opens, and Escape closes the dialog and not the artifact; the profile list works by mouse and by keyboard and closes on an outside click; the demonstration leaves the check untouched; a source link to GitHub asks the viewer for a new tab (seen asked, not followed). Not checked there: reduced motion, the console inside the frame |
| Signed out | **Checked** | A private artifact answers "Sign in to view this page" |
| What the page hands to assistive technology | **Checked, 28 of 28** | Chromium's accessibility tree, and computed ARIA in Firefox and a WebKit build: one level-1 heading and 25 headings with no level skipped, navigation "Rooms", every control and image named, kind marks as words, pressed states, a named combobox with a listbox, polite live regions, a named modal dialog. This is not a screen reader |
| Claude mobile app | **Unverified** | Needs a phone |
| Safari on iOS | **Unverified** | Needs a phone |
| Safari on macOS | **Unverified** | Needs a Mac. A WebKit build on Windows was used; it is not Safari, and it draws the variable fonts at their lightest weight |
| NVDA on Windows | **Unverified** | Not run |
| VoiceOver on macOS and iOS | **Unverified** | Not run |

Questions carried to the screen-reader passes: profile options are read as, for example, "01 digest-then-sign-hybrid 3
128", without column names; the paragraph about the lab precedes the level-1 heading; and whether a reader, having
announced the seal, the gas course or the comparator by its name, reads on into the bytes inside it.

## 1. Checklist

### What was checked

| Check | How | Result |
| --- | --- | --- |
| Every claim against the pinned research commit | `node explore/tools/build.mjs --check` | PASS: 106 figures, 33 quotes, 17 datasets, 34 pinned files |
| Data bundle unchanged | SHA-512 of `dist/exhibit-data.json` | `f6a5bca7e426...8af434c6`, as before |
| Existing tests | the three test files the workflow runs | 21 of 21, with one added line (an import) in `page.test.mjs` |
| New interaction tests | `explore/test/ui.test.mjs`, run through that import by the same command | 28 of 28 |
| The workflow's test command really runs the new tests | a temporary failing test added to `ui.test.mjs`, then removed | the command exited 1 and named it; without it, 49 of 49 |
| Browser behaviour | scripted runs in Chromium, Firefox and a WebKit build, at 390, 768 and 1280 px, with and without reduced motion, plus two runs per engine with the browser's digest replaced in the test browser | see the table below |

### Browser matrix

The page has no test hook. To reach the unavailable and differing states, the test browser's own
`SubtleCrypto.digest` is replaced before the page loads (to reject, and to return 64 zero bytes).

| Behaviour | Result |
| --- | --- |
| No console or page error; no element and no stop label wider than its place; the document never wider than the screen, in every verifier design (the page hides no sideways overflow) | pass |
| Board of options by keyboard: open, Home, End, type-ahead, Enter, Escape; focus stays on the field; a press elsewhere closes it even without a change of focus | pass |
| Source dialog: opened from a figure with Enter; closed with Escape and with its button; focus returns both times | pass |
| Stops by keyboard, then seven rapid alternations and nine rapid board keys: the floor shown equals the data's value for the final choice; no animation or overlay left behind | pass |
| Grover pressed five times at once: the count and the chance agree with the arithmetic | pass |
| SHA-512 pressed three times at once, then again during registration: one result, 64 of 64, no animation left | pass |
| Registration: each brick runs 420 ms (140 held, 280 settling); the brick at the edge starts first; the next row follows 112 ms later (55 ms later on a phone, where there are eight rows) | pass |
| Agreement (the whole sentence compared), difference and unavailable states (their opening words and counts compared) | pass |
| The demonstration leaves the check's state and count untouched, in the agreement and the difference state | pass |
| The cap, for all three verifier designs: the measured bricks end before it; the unfitted brick crosses it, ends on screen inside the course, and its number is visible | pass |
| A table that scrolls sideways is a focusable named region and scrolls with the arrow keys (390 px) | pass |
| On a phone the paragraph about the lab precedes the first claim, the disclosure precedes the first instrument, and the room rule stays on screen | pass |
| The ripple appears on empty paper and never on a control | pass |
| Reduced motion, from the start and switched on mid-session: no animation, no ripple, results unchanged | pass |

Run again on 2026-12-14, on this revision, with Playwright in Chromium 149.0.7827.55, Firefox 151.0 and a WebKit 26.5 build (not Safari): 21
contexts, 21 pass. SHA-256 of the page tested, `dist/quantum-lab-exhibit.html`: `d7bbf8e13eda7d2e01152a3c98560c3c93b29870520c9d232bfdc5ec3d0a08af`.
SHA-256 of the result file, which is kept outside the repository with the screen captures: `773302c4e5b955db6f29d7f5c3d28480f9a88638f1d50ecf1fd46971ab0fccb7`.
The test tool is not part of this repository and does not run in CI; the node tests above do.

### What the integrity check claims

The page compares the SHA-512 of the data it carries with a digest embedded in the same page. Agreement shows that
the two correspond, and nothing more: not who built the page, not that nothing was changed after it was built, not
that it is the latest version, not that the research is correct. The page says this in its result, and points to
`explore/dist/SHA512SUMS` in a trusted copy of the repository for an independent check. The previous wording said a
match showed the data "was not changed after the build"; that overstated it and was corrected.

### Research that has moved since the pinned commit

Pull request #17 (verifier regression 01) merged after the pinned commit. Of the 34 files the exhibit cites it changes
one, `docs/ROADMAP.md`: the row R-31 now records a first increment as done, and rows R-32 to R-34 are new. The build
reports this and still verifies every claim against the pinned commit.

Assessed effect on the exhibit: no figure, quotation, calculation or dataset value shown in the three rooms comes from
that file or from the new study, so none changes. One folded table in the ledger, "Open research the lab has queued",
lists R-31 among items of which the page says "None was done at that commit". That sentence is true of the pinned
commit, as it says, but R-31 is no longer wholly open on main. The pin was not advanced here: presenting newer
research is a deliberate exhibit change with its own review (`README.md`, "Research changes stay independent of
exhibit changes"), and it would also have to decide whether the new study is presented at all.

### Not checked

Real Safari, screen readers and the signed-in artifact runtime (the gates above); print; motion timing by eye at full
frame rate.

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
page no longer does: its first screen is the paragraph that says what the lab is, three claims that name the rooms,
and the embedded digest; the live Grover plate follows the disclosures. Whether that suits an Explore listing is part
of O-2.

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
- **O-4** Decided 2026-12-14: real Safari, screen-reader and signed-in runtime checks are gates for public release.
- **O-5** Whether a public link is wanted at all; it shows the "unverified" label to outside viewers.
- **O-6** Keep or remove the QL-02 model runtime row.
- **O-7** Whether to plan website, OpenAI or Copilot distribution as separate work.
