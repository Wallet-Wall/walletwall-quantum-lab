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
