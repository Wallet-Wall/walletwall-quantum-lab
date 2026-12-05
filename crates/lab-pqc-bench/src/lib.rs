//! lab-pqc-bench (QL-03): bounded measurements of ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-192s
//! (FIPS 205) using maintained RustCrypto implementations, with invalid-signature rejection
//! checks. Performance measurements are not security validation; no private key is recorded.

#![deny(unsafe_code)]

pub mod artifacts;
pub mod harness;
pub mod heap;
pub mod rejection;
pub mod schemes;
