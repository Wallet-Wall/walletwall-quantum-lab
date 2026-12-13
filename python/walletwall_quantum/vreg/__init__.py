"""Verifier regression (roadmap R-31): a reusable, versioned framework that compares post-quantum verifier builds with
sealed historical baselines.

- taxonomy: the observation classes (three pass; unsupported and unexecuted inputs never do) and the regression classes;
- baseline: the sealed evidence package a run is compared with, checked before it is read;
- register: the append-only fixture register, so a newly found defect becomes a permanent fixture without changing
  historical evidence;
- compare: the comparison of one run (replay exactness, per-case classes, cost, binding, fixtures, controls);
- detect: a release-change detector over `git ls-remote` output (not scheduled).

The expensive part (building and running the verifiers on a simulated EVM) is evm/src/vreg.mjs; everything here is
cheap and deterministic, so CI can recompute a sealed comparison from its records.
"""
