# Visual and interaction direction: the Living Exhibit

## Idea

**Architecture as information.** The exhibit is drawn in WalletWall's Living Record language: mortar paper, charcoal
registers, terracotta brick, hairline rules, split-flap figures. Every brick, course, register, datum and transition
on the page stands for something in the research: a quantity, a kind of evidence, a boundary or a relation. A shape
that carries none of these is not drawn.

It should read as a specialised research environment, not an editorial page: four rooms that are recognisably
different places, built of the same materials.

## The system

**Module.** The WalletWall wall's course is 28 px and its brick 56 by 28. A numbered tag, a stop's brick and an
instrument's brick are that brick at half scale, 28 by 14. The margin's courses take 28 px per brick (19 px on a
phone), the depth courses 16 px, and an evidence mark is 16 by 8. The page grid has 24 columns.

**Materials.**

| Material | Where it is | What it means here |
| --- | --- | --- |
| Mortar (the paper) | the ground of the opening, the bench and the margin | the record's page |
| Brick (terracotta) | tags, stops, binding courses, verification bricks, the marked amplitude, a differing byte | the thing pointed at: the chosen stop, the part that sets the floor, the item searched for |
| Joints (hairlines, datums, dimension lines) | rules, the floor datum, dimensions, axes | a relation or a measured length |
| Charcoal | instrument plates, the model room, the cap, the ledger's register, the foot | a boundary or a register: an instrument, a conditional model, a hard limit, the record |
| Ink | all text | never moved, covered or recoloured for motion |

**Type.** Sora for display, Manrope for text, IBM Plex Mono for every measurement, identifier and register. Corners
are square (1 px at most). There is one palette in every viewer theme; the brand defines no dark theme.

## The six kinds of figure and their marks

Every figure carries one of six kinds, and the kinds are never merged. Each is drawn as a brick mark, 16 by 8, that
always stands beside its word; the mark never carries the meaning alone.

| Kind | Mark | Meaning |
| --- | --- | --- |
| measured | solid brick | measured by the lab on its own setup |
| simulated | left half solid | a classical computer simulating a small quantum circuit; not hardware |
| published | outline with a centre rule | taken as published from a standard or a paper |
| derived | filled below the diagonal | the lab's arithmetic on published or measured figures |
| conditional | hatched | holds only under stated assumptions |
| open | dashed outline | an unresolved question; no figure is claimed |

The solid, diagonal and dashed marks are the WalletWall site's marks for observed, derived and not known. The marks
for simulated, published and conditional were drawn for this exhibit, because the site has no mark for those kinds.
A test requires six different drawings.

## Composition

**Opening.** Three stacked claims, "Run the search.", "Find the floor.", "Count the gas.", each with a numbered brick
tag and a note naming its room and the kind of its figures. The fourth room, the ledger, is the seal: the digest
embedded in the page, in mono. Directly beneath, before any room, the disclosures: a charcoal notice headed
"Experimental research", three boundary notes, and the legend of the six kinds. On a narrow screen the paragraph that
says what the lab is comes first, before the claims.

**Masthead.** The four rooms are stops on one rule, and a brick marks the room the reader is in. On a phone only the
rule stays on screen.

| Room | Ground | Identity | Principal instruments |
| --- | --- | --- | --- |
| The bench | paper | charcoal plates set into the paper, drawn like bench drawings | Grover's register of amplitudes on a ruled grid, the state as an arrow, the curve of chance; the CHSH directions and S |
| The model (QL-02) | charcoal | a room of its own, because every figure in it is conditional | the surface-code patch, one cell per data qubit; three assumptions as stops |
| The margin | paper | an elevation: courses of brick | the floor in split-flap digits; one course per part, one brick per 32 classical bits; the dimensioned floor datum |
| The verifier | stone band | the course and the cap: charcoal as a boundary | the message as a lattice of its bytes; one transaction as one course to the cap |
| The ledger | charcoal, then paper | the register room | the comparator of 64 two-storey bytes; registers of every figure, quote and package |

**The margin's elevation.** Each part a security goal relies on is one course laid from zero to one scale, one brick
for every 32 classical bits; alternate courses start on a half brick, as a wall in running bond does, so lengths stay
exact. The binding course is brick red. A dashed datum through the courses marks the goal's floor, with its
dimension above. Nothing is filled or proportioned by eye.

**The gas course.** One transaction is one course from no gas to the cap. Each brick is as long as the gas the
simulated node estimated for that verification. The course is drawn long enough for the longest unfitted brick to end
inside it, to one scale for every design, so the cap sits at one place and nothing runs off the page; charcoal fills
the course beyond the cap. The brick that did not fit is drawn dashed and over the charcoal, so both the measured
bricks and the whole of the overflow stay visible.

**Brickwork behind words.** The wall's own tile appears behind one word of the opening and one word of each room
heading, and nowhere else. It is never laid behind an instrument, a label or a figure; a test forbids it.

## Controls

| Control | Used for | Form |
| --- | --- | --- |
| Stops on a rule | qubits, attacker, depth limit, verifier design, the model's three assumptions, the rooms | named stops on a rule; a brick on the chosen one; nothing is filled |
| Board of options | the eight profiles | a charcoal field and list; each option shows its nominal category and its floor in aligned columns |
| Rule and brick | the CHSH angle | the native range input, fully drawn |
| Buttons | actions | a brick on a course: hover shows the course under it, pressing seats it; no scale, no lift |
| Ruled list | message fields | rows under one rule; the chosen row carries a terracotta edge |

The board is the select-only combobox pattern: focus stays on the field; arrows, Home, End, typing, Enter, Space,
Escape and Tab all work; each option announces its selected state.

## Motion: registration

Motion follows the WalletWall site's registration language. A piece is shown one whole unit out of register, held
140 ms, then travels the whole unit in 280 ms and stops, 112 ms after its neighbour, the outer piece first. A set of
data-keyed pieces follows at 55 ms, capped at 500 ms. A split-flap card falls in 85 ms and lands in 102 ms, as on the
WalletWall site; its fall keeps the site's curve and its landing uses the ease-out curve. Nothing overshoots, loops or
plays on load. A run starts on a painted frame, and a new run ends the one before it.

| What the reader does | What moves | Unit |
| --- | --- | --- |
| Chooses a stop | the brick travels to that stop | one whole stop |
| Crosses into another room | the masthead brick travels to that room's stop | one whole stop |
| Chooses a profile or an attacker | each goal's courses register from one course low, top course first | one course |
| Chooses a depth limit | the quantum courses register | one course |
| Chooses a verifier design | the verification bricks register from the cap inward | one course |
| Computes the SHA-512 | every computed byte that equals the embedded one registers against it, upper row first, from the edge inward | one course, 14 px |
| Produces a value (iteration, chance, floor, model, gas) | a split-flap card turns through three shuffled cards to the new value | one card |
| Applies the oracle or the diffusion | amplitude columns and the arrow travel | the exact new heights and angle |
| Clicks empty paper | a brick and a short ripple of fragments, in the other half of the screen | decoration |

A stop's brick answers a press, so it travels at once, without the hold. In every case the final state is written to
the page first: motion is an overlay or a transform on a piece already in place, and a failure to animate leaves the
page correct. Under `prefers-reduced-motion` nothing plays and every state is simply there.

The ripple is decoration and is kept that way: a pointer click on empty paper only, never a key press, never over a
control, an instrument, a figure, a register or the embedded digest, one at a time. It encodes nothing and verifies
nothing, and it is kept off those places so that its fragments cannot be read as data.

In the comparator the bricks of one row follow each other 6 ms apart (96 ms at most) and the rows follow 112 ms apart;
on a phone, where there are eight rows, the rows follow 55 ms apart, so every row still starts after the one above.

No motion implies signing, custody, verification, security or readiness: there is no lock, tick, shield or progress
figure anywhere. What the opening calls the seal is the embedded digest printed as text, not a picture of a seal.

## The integrity check

The comparator shows 64 bytes, each as one two-storey unit: the byte of the digest embedded in the page above, and
below it the slot its computed byte is laid into.

| State | What is shown | Words |
| --- | --- | --- |
| Before computing | embedded bytes above; empty dashed slots below | "Not yet computed." |
| Agreement | every computed byte laid and registered flush against its counterpart | "The two agree: 64 of 64 bytes. ..." |
| Difference | differing bytes stay one course out of register, in terracotta, with their computed value | "The two differ: N of the 64 bytes. ..." |
| Unavailable | slots stay empty | "Your browser did not compute the digest here ..., so nothing was compared." |

The digest is computed by the browser's Web Crypto over the data the page carries. Nothing is shown as computed
before it is, and no byte registers before all 64 are compared. The words, the count and both digests as text are
written at once; the registration plays afterwards, over values already on the page.

**What agreement means.** The digest travels inside the same page as the data, so agreement is agreement with that
embedded commitment and nothing more. The page says so, and says what it does not show: who built the page, that
nothing was changed after it was built, that it is the latest version, or that the research is correct. For an
independent check it points to `explore/dist/SHA512SUMS` in a copy of the repository the reader trusts.

**The demonstration** is a separate bordered panel on paper, outside the charcoal register, headed "A demonstration,
not a check". It changes one character of an in-memory copy, hashes the copy for real, and shows both digests with
the differing bytes marked. It writes only into its own panel and cannot change the check or its result; a test
reads the source to require that.

**Scrollbars.** As on the WalletWall site: narrow and quiet, a track the colour of the surface it scrolls, a charcoal
thumb, terracotta while engaged, square. The page scrollbar is never hidden, and scrolling itself is unchanged.

## Accessibility and narrow screens

Keyboard operation throughout: figures are buttons, stops are buttons with `aria-pressed`, the board is a combobox,
amplitude columns keep a roving tab stop, and the source dialog is a native `<dialog>` that returns focus when it
closes. A table too wide for the screen scrolls inside its own frame, and while it does that frame is a named,
focusable region, so the keyboard can scroll it. The results of Grover's search, the margin, the message fields, the
gas course, the integrity check and the demonstration are stated in words in live regions; the depth figure, and a
model choice that leaves the code distance unchanged, update without an announcement, as before. Bricks and courses
are decorative or carry a text equivalent; the two digests are available as text, and the demonstration announces its
sentence, not its digests.

There are three layouts, each composed for its width. On a phone the opening stacks claim by claim after the
paragraph that says what the lab is, plates run edge to edge, courses take a smaller brick with labels above, and the
comparator takes eight bytes a row.
