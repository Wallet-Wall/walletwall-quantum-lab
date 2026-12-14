# Visual and interaction direction

## Idea

**A laboratory catalogue you can operate.** The exhibit reads like a research institution's printed catalogue: cream
paper, charcoal plates and a terracotta accent, set in WalletWall's own type. Each room opens on a working instrument
rather than a picture of one, and every number is a specimen with a label saying what kind of thing it is. The brand's
masonry idea, "a wall you can read", becomes literal where the research is about composition: the parts of a security
profile, the bytes of an authorization message, the verifications that fill one transaction.

## Brand

WalletWall's brand documents set the palette (cream canvas, stone washes, terracotta with a darker variant for small
text, charcoal contrast panels, brick, stone and mortar materials, warm ink), the three type voices (Sora for display,
Manrope for interface text, IBM Plex Mono for data with tabular numerals), sharp 1 to 2 px corners with 1 px warm
hairlines, and the motion language: stillness by default, motion only in answer to the reader, short weighted timings
with no overshoot, nothing that loops, nothing at all under reduced motion, and no motion that implies signing,
custody, verification, security or readiness. The messaging rules' avoid-list is enforced by a test.

The brand defines no dark theme. The page keeps one palette in every viewer theme; a night palette would be a brand
decision.

## Three rooms, three identities

| Room | Ground and material | Instrument | What the reader does |
| --- | --- | --- | --- |
| The bench | Cream paper; instruments are charcoal plates, like lab equipment on a bench | Signed amplitude bars beside the same state drawn as an arrow between "others" and "marked"; the CHSH directions beside S for every angle | Applies the oracle, the diffusion or a whole iteration; marks another item; turns the second party's angle |
| The margin | Stone wash; mortar-coloured plates; parts drawn as bricks, the binding one in brick red, the floor as a dashed joint | Courses of component bricks per security goal | Chooses one of QL-04's eight profiles and whether the attacker can shape the content |
| The verifier | Mortar-light ground; paper plates under a charcoal rail, like a ruled ledger | The message byte by byte; verifications laid into one transaction up to the cap | Picks a field; picks a verifier design |
| The ledger | The deepest stone wash with charcoal rules | The in-browser SHA-512 check | Recomputes the digest; opens any table of sources |

Each room head carries a small emblem drawn from its subject (a turning arrow, a course of bricks, a filled
transaction with its cap, ruled lines).

## Progressive disclosure

Each section leads with one or two sentences and its instrument. Method notes, the lab's caveats, the long tables
(every verifier's answers, the deliberate defects, the reference figures, every figure and quote) sit behind
summaries that say what they hold. The key caveat of each room stays visible: the Grover limitation, the QL-02
non-prediction, the conformance limits.

## Feedback and illustration

- Every action on the bench answers in words as well as in the picture ("Oracle: the marked amplitude changed sign.
  The arrow mirrored across 'others'."), announced politely to screen readers.
- The Grover arrow shows the mechanism the bars only imply: two reflections make one rotation, and past the best
  count the arrow turns beyond "marked".
- The CHSH figure shows the four measurement directions and where S exceeds the local limit.
- Model, profile and gas changes each report what changed in one line.

## Motion

Grover bars and the arrow move by transforms over 280 ms with the brand's travel curve: the oracle's sign flip passes
visibly through zero, and the diffusion follows after a 140 ms hold. Depth bars answer their control. Nothing else
moves, nothing appears or loops on its own, and under `prefers-reduced-motion` every change is immediate. The SHA-512
check reports in words, with no seal, lock or tick animation.

## Accessibility

Keyboard operation throughout: figures are buttons (reachable by Tab even in Safari's default settings), segmented
controls are buttons with `aria-pressed`, amplitude columns use a roving tab stop with arrow keys, and the source
dialog is a native `<dialog>` that Escape closes, returning focus. Targets are 44 px; focus rings use the accent;
charts carry text equivalents; static tables carry every figure for readers without scripts. Text contrast meets WCAG
AA in every pairing used.
