# Contributing

Thank you for helping the lab stay rigorous. Read `SECURITY.md` and
`research/METHODOLOGY.md` first: their rules are binding.

## Ground rules

- **Synthetic inputs only.** Never add a real address, key, person or system to code, tests,
  fixtures, data or documents.
- **No custom cryptography.** Use maintained implementations of standardized algorithms.
  Implementing a hash, a signature scheme or a canonicalization from scratch needs an owner
  decision first.
- **SHA-512 by default.** Use SHA-512 for every lab-controlled commitment, fingerprint and
  manifest. Keep algorithms fixed by a standard or an ecosystem, and record each as an
  exception with its justification in `docs/DEPENDENCIES.md`.
- **No JSON numbers in artifacts.** Quantities are decimal strings (`docs/ARTIFACT-CONTRACT.md`).
- **ASCII sources.** Source files, schemas, documents and artifacts are printable ASCII plus LF.
  `python -I tools/check_ascii.py FILE...` checks this.
- **Honest results.** Report measured values with their uncertainty and conditions. Never round
  a result towards a hoped-for value, never drop an inconvenient sample, and keep raw
  measurements separate from interpretation.
- **Sources.** Cite primary sources with their dates and classification
  (`research/SOURCES.md`). Never cite a source you have not read.

## Workflow

1. Change code together with its tests. Every capability needs known-answer tests and negative
   controls, and an intentionally wrong implementation must make a test fail
   (`tools/negative_controls.py` keeps a list of such mutations).
2. Run the checks:

   ```text
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo build --release -p lab-cli
   python -m ruff check python tools
   python -m mypy
   WWQL_REQUIRED=1 python -m pytest
   python tools/negative_controls.py      # slow: rebuilds once per mutation
   ```

3. Never edit a sealed evidence package. Record corrections as new entries at the end of
   `research/CORRECTIONS.md` (append-only) and as a new interpretation version in
   `research/interpretations/`.
4. When an artifact format changes, change the version: an artifact made under one version is
   never reinterpreted under another. Regenerate fixtures with
   `python tools/make_artifact_fixtures.py` and say why in the change description.

## Heavy runs

Expensive experiment and benchmark profiles never run in CI. Run them locally with the explicit
opt-in flags (`--allow-expensive`, `--allow-large`) and record the host conditions.

## Commits

Use a public-safe identity (the GitHub no-reply address) in this repository. Never commit
secrets, private keys, local paths or internal references.
