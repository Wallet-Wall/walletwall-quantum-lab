# Provenance of the public history

The laboratory was built and reviewed in a local repository before publication. This public
history replays it with three changes: the documentation of one commit was sanitized, the commit
that added the corrections evidence was replaced, and that evidence was regenerated from public
source. Code, tests, parameter files, tools, lockfiles and the sealed foundation evidence are
unchanged. This file maps every original commit to its public counterpart, so that each evidence
package can be traced to public source code. The original history is preserved by the maintainer.

## Commits

| Original commit | Public commit | Relationship |
| --- | --- | --- |
| `9af45db0f8ed972224f3f9d1640d506d0af34571` | `9af45db0f8ed972224f3f9d1640d506d0af34571` | the same commit (tree `e4ce84a350d4be0de114657294332b69b435d21a`) |
| `5588591143d7a94971c97aab7d64b8bcf5b21922` | `a581448afc29ef9682a330b7151d3ac370954ffd` | not tree-equivalent: three documents were sanitized and two internal documents were omitted; every other file, including all code, tests, tools and `evidence/ql-foundation-01`, has the same Git blob identifier; the commit message was shortened |
| `39d9c2551406545ba309cc04cc052254ad16e129` | `79a8bab191e01aab6c11c44d727d13733ced90d9` | identical trees, `20dfd3fb4cb39e6e5899bb24097d727c3304e9f5`: the same files byte for byte; only the parent commit differs |
| `ca0de01b7d7230606d0be005fd7edcfd8569f571` | the commit that adds this file | replaced: its evidence package was regenerated (below), and interpretation R1 cites the regenerated package |

The original commits are not public, so their trees are recorded here; `git rev-parse
79a8bab1^{tree}` shows the public side of the one tree equivalence.

## Evidence packages

`evidence/ql-foundation-01` is the original sealed package, byte for byte. It was produced from
the public commit `9af45db0` and its manifest identity is
`1b4769e7b06b18b57b281e37acdd06cbabf3823d356df05f05901d6cd2ce29a22a7316518836de75b67a4df825b95b965d244edd3d02811aa5998df14e074b00`.

`evidence/ql-foundation-01-r1` is a regeneration, not the original corrections package.

| | Original (not public) | Regenerated (this repository) |
| --- | --- | --- |
| Source commit | `39d9c2551406545ba309cc04cc052254ad16e129` | `79a8bab191e01aab6c11c44d727d13733ced90d9` |
| Source tree | `20dfd3fb4cb39e6e5899bb24097d727c3304e9f5` | `20dfd3fb4cb39e6e5899bb24097d727c3304e9f5` |
| Subject | `quantum-lab-foundation-01-r1` | `quantum-lab-foundation-01-r1-regenerated` |
| Manifest identity | `44cf2bee32db264b4deccd2c4b805cb0bbd7fcc0360af3a5765ca1663c28f909e5e39be425c07ed84eb77a37e42d8c8d0f8cc33076781782c5cd0d33ab2cd23a` | `55d52fe2d582443f650768e5ffb26991aee95cf1e123ce2eb41adcf7c5f3fc169221d96673d9cbb5e39cb15b56165c1c69eada57cae69517baa04e5c37912a1b` |
| Model 0.2 artifact identity | `90cb33fc190509abd506001c6a80f2cea4c83f525d2808c26e651780b3bc8bcd278e98542e4f76820ef9124c9f0ee83a3d05879e3395d8054504403b090d6db3` | `d53cf7f34a06ca34b18067072949c1ca18e34df51a1b5f379ac665a4367d56068fbf898be38e92a1a3543deed00b4aa1006c6113e6fca227324935cd41e29ba6` |
| Results commitment | `57e885e7f453329a6aef52dc3e2fa8614357006f2cdfb3008f386c7a6ca5b15f659cf81768a46418d777de18380008511a6214e975941bb6e49f9c85da3a6bac` | identical |
| Inputs commitment | `becf073c43645f87a265b51fd32357c4f283d6dafde54cab9d62162558750fd079fe1c85caad058d4fe8e655bec07a1958a846b17b7d32a6f9dcd443d6f2fc20` | identical |
| Tests at the source commit | 53 of 53 Rust, 98 of 98 Python | 53 of 53 Rust, 98 of 98 Python |

The regeneration ran the same steps, parameters and run identifiers as the original run, from a
clean checkout of `79a8bab1`. Its record, `verification/regeneration.json`, is covered by the
package manifest. It names the original package and compares every file of the two packages. The
only differences are the recorded source commit, the SHA-512 of the executable that produced the
artifact, and the identities that depend on them. The record was written by the publication
process, not by the laboratory pipeline; anyone holding both packages can repeat the comparison.

## Reading the earliest commit

Commit `9af45db0` is published unchanged so that the sealed evidence names a public commit. Its
README status line, one source comment and one document mention internal work-package labels, and
`docs/ARTIFACT-CONTRACT.md` cites a decision record that is not part of the public history. Each
mention was reviewed before publication and kept because it discloses no sensitive operational
information, private architecture or unpublished decision. The decision it cites is D-03 in
`docs/DECISIONS.md`; current documents carry no such labels (C-008 in `research/CORRECTIONS.md`).
