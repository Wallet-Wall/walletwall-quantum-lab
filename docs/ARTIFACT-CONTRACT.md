# Research artifact contract 0.1

Normative schema: `schemas/artifact-0.1.schema.json` (JSON Schema 2020-12). Implementations:
`crates/lab-core/src/artifact.rs` (Rust) and `python/walletwall_quantum/artifact.py` (Python).

## 1. Document rules (strict admission)

An artifact file is admitted only if:

1. it is at most 8 MiB;
2. it does not start with a UTF-8 byte-order mark;
3. it is valid UTF-8 (decoded fatally, never repaired);
4. it is exactly one RFC 8259 JSON value (no comments, trailing commas, NaN, trailing text);
5. no string or member name encodes an unpaired surrogate;
6. nesting is at most 64 levels (the root is level 0);
7. no object repeats a member name (compared after escape decoding);
8. **it contains no JSON number**.

Codes: `TOO_LARGE`, `BOM_NOT_ALLOWED`, `INVALID_UTF8`, `JSON_SYNTAX`, `LONE_SURROGATE`,
`NESTING_TOO_DEEP`, `DUPLICATE_MEMBER`, `NUMBER_NOT_ALLOWED`. Rules 6 to 8 report the first
violation in document order with an RFC 6901 JSON Pointer.

**Cross-language agreement.** For a document with exactly one violation, Rust and Python report
the same code (and, for rules 6 to 8, the same pointer); the fixture corpus in
`tests/vectors/artifacts/` checks this. A document with several violations at the syntax level
(rules 4 and 5, or extreme nesting) is refused by both, possibly with different codes, because
the two JSON parsers detect them in different orders.

Rules 1 to 7 follow WWIP 0.1 section 3.1 and rule 8 WWIP 0.1 section 3.2. Why no numbers:
canonical JSON of binary floating-point numbers depends on a number formatter that differs
between languages; a decimal string is committed exactly as written, so Rust and Python never
need to agree on how to print a float.

## 2. The envelope

All members are required; no other member is allowed at any level except inside `inputs`,
`results` and `environment`.

| Member | Value |
| --- | --- |
| `type` | `"walletwall.quantum-lab.artifact"` |
| `artifactVersion` | `"0.1"` |
| `kind` | `SIMULATION_RESULT`, `RESOURCE_ESTIMATE`, `BENCHMARK_RAW`, `BENCHMARK_SUMMARY` or `TEST_FIXTURE` |
| `experiment` | `id` (Id), `capability` (`QL-01` to `QL-04`), `title` (Text), `runId` (Id) |
| `provenance.producer` | `name` (Id), `version`, `language` (`rust` or `python`) |
| `provenance.sourceRevision` | `vcs` (`git`), `commit` (40 or 64 hex, or `unknown`), `dirty` (boolean) |
| `provenance.dependencies` | array of `{ecosystem, name, version}` |
| `provenance.environment` | object of Text values (platform, toolchain, binary digest) |
| `provenance.recordedAt` | `YYYY-MM-DDTHH:MM:SSZ` (UTC) or `null` for deterministic artifacts |
| `inputs` | object: everything the result depends on |
| `assumptions` | at least one `{id, statement, source}` |
| `results` | object: raw measurements kept apart from derived values |
| `commitments` | `digestAlgorithm` `"SHA-512"`, `canonicalization` `"RFC8785"`, `inputs`, `results` (Hex512) |
| `verification` | `deterministic` (boolean), `procedure` (Text), `reproduce` (Text) |
| `limitations` | at least one Text |
| `nonClaims` | at least one Text: what the artifact explicitly does not claim |

Grammars: Id `[a-z0-9][a-z0-9._-]{2,127}`; Text 1 to 4096 printable ASCII characters; every
member name and string in an artifact is printable ASCII (U+0020 to U+007E). Quantities use the
decimal grammar `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`; counts are plain decimal
integers.

Validation order (both implementations): not an object; `type`; `artifactVersion`; the ASCII
rule; unknown members (document order) and missing members (schema order); then every member in
schema order. Codes: `NOT_AN_OBJECT`, `WRONG_TYPE`, `UNSUPPORTED_VERSION`, `NON_ASCII_TEXT`,
`UNKNOWN_MEMBER`, `MISSING_MEMBER`, `WRONG_JSON_TYPE`, `INVALID_VALUE`, `EMPTY_LIST`, then
`COMMITMENT_MISMATCH` at verification.

## 3. Commitments and identity

```text
L1(tag, object) = SHA-512( UTF-8(tag) || 0x00 || UTF-8(JCS-WW(object)) )

commitments.inputs  = L1("walletwall.quantum-lab/0.1/inputs",   inputs)
commitments.results = L1("walletwall.quantum-lab/0.1/results",  results)
artifact identity   = L1("walletwall.quantum-lab/0.1/artifact", whole artifact)
```

JCS-WW and the construction are those of WWIP 0.1, section 3.4 (TU-4) and section 8, as
published at commit `3c2474e6` (experimental, pre-release and unaudited; `research/SOURCES.md`).
The three tags are lab-owned, as WallPrint owns its tags under the same construction; they are
not WWIP registry entries. WWIP 0.1's registry is closed (section 8, invariant I-5), and a WWIP
0.1 verifier never computes an L1 digest under them (TU-6). Registering them, or naming their
namespace in WWIP, would need a new WWIP version, a decision not taken (`docs/DECISIONS.md`,
D-03); no document claims normative registration. The identity is not stored inside
the artifact; it is recorded outside it (command output, the evidence report, a manifest).

## 4. Determinism

`verification.deterministic = true` means: the same inputs and the same model version give the
same `results` (and so the same results commitment). For QL-01 this holds on the same platform
and dependency versions (seeded sampling). Benchmark raw artifacts are not deterministic; their
summaries are a deterministic function of the raw artifact.

## 5. Chaining

A summary artifact commits to its raw artifact by putting the raw artifact's identity in its
`inputs`; changing one raw sample changes the raw identity and therefore the summary's inputs
commitment.

## 6. Versioning

Any change to a rule, grammar, tag or member set creates a new `artifactVersion`. An artifact is
never reinterpreted under a version it was not made under.
