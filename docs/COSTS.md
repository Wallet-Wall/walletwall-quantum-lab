# Costs

Principle: **Build Before Subscribe.** The lab needs no paid quantum hardware, no IBM Quantum or
Azure account, no new cloud subscription, no warehouse and no hosting.

## Recurring costs

| Item | Cost | Basis |
| --- | --- | --- |
| Quantum hardware / cloud quantum services | 0 | not used; all simulation is local |
| Cloud subscriptions, warehouse, hosting | 0 | not used |
| Software | 0 | all dependencies are open source (`docs/DEPENDENCIES.md`) |
| CI on a **public** GitHub repository | 0 | GitHub-hosted runners are free for public repositories |
| CI on a **private** repository | about 6 to 10 runner minutes per push or pull request | one Linux job (`.github/workflows/ci.yml`): Rust build and tests about 3-5 min cold, Python install and tests about 2-3 min; counted against the account's included Actions minutes, and blocked if the account's Actions spending limit is reached |
| Local compute | negligible | default experiments finish in seconds; the full verification (tests, experiments, negative controls) takes under 15 minutes on the lab host |

## Measured on the lab host (2026-12-05)

| Step | Wall time |
| --- | --- |
| Rust workspace tests | 31 s (warm build cache) |
| Python tests | 7 s |
| QL-01 experiment | 7.5 s |
| QL-02 model grid | under 1 s |
| QL-03 ML-DSA-65 default profile | 1.5 s |
| QL-03 SLH-DSA-SHA2-192s default profile | 8.5 s |

Heavy profiles (`--profile full --allow-expensive`, `--allow-large`) are opt-in, local only, and
never part of CI.

## Verifier regression (measured 2026-12-14 UTC; `evidence/verifier-regression-01/verification/timings.json`)

| Step | Where | Wall time | Recurring |
| --- | --- | --- | --- |
| One run of the first suite (six builds, three per parameter set, each on every case of its set; binding inputs; gas sweep; eight controls) | lab host, by hand | 116,530 and 114,614 ms (the two evidence runs) | no: run when a release is chosen for regression |
| The sealing pipeline's steps before the package is built (lint, types, the whole Python suite, the Node.js tests, 65 mutation controls (316,082 ms of it), two case builds, two runs, two comparisons, assembly, the recount) | lab host, by hand | 607,813 ms in all | no |
| The comparison, from the run's records | lab host; CI recomputes it in the existing test step | 255 and 222 ms | per push, within the existing job |
| The independent recount | lab host; CI (one of two steps added to the existing job, with its positive controls, the runner's rule tests and the results-table check) | 85 ms | per push, within the existing job |
| The release-change detector (one `git ls-remote` per watched repository, four repositories) | by hand | not timed | not scheduled |

No paid service, subscription, network transaction or new CI workflow is involved.
