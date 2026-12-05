"""Crypto validation: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) across separately written implementations.

Every implementation is driven through one operation format (the ``wwcv-batch/0.1`` protocol of the
Rust tool ``wwcv``): key generation from the standard's seeds, signing with an explicit ``rnd`` /
``opt_rand``, and verification, over the external, internal and (ML-DSA) external-mu interfaces and
the pre-hash variants an implementation provides. Agreement between implementations is
interoperability evidence (differential testing); it is not a proof of correctness or security.
"""
