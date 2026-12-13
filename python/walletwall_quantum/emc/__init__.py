"""EVM ML-DSA conformance 01: two published on-chain ML-DSA verifiers against standard known answers.

The cases come from the lab's pinned NIST ACVP ML-DSA sigVer file and its pinned Wycheproof ML-DSA verify files; the
expectations are theirs. dilithium-py gives a second, off-chain opinion on every case, the sealed crypto resilience 01
record gives the six implementations' outcomes on the Wycheproof cases, and the key data each on-chain verifier reads
(its expanded or precomputed public key) is compared with an independent expansion. Nothing here defines a
cryptographic construction.
"""
