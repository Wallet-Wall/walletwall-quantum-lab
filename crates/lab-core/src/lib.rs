//! lab-core: the foundations every WalletWall Quantum Lab component shares.
//!
//! - [`json`]: strict JSON admission into a number-free value model;
//! - [`jcs`]: JCS-WW canonical text (RFC 8785, numbers refused), as WWIP 0.1 defines it;
//! - [`digest`]: SHA-512 fingerprints (L0) and domain-separated commitments (L1);
//! - [`artifact`]: the versioned research artifact contract;
//! - [`decimal`]: how quantities are written as strings;
//! - [`provenance`]: source revision, toolchain and platform facts.
//!
//! The canonicalization and commitment construction are those of the WalletWall Integrity
//! Profile (WWIP) 0.1; this crate implements them for the lab and claims no WWIP conformance.

#![forbid(unsafe_code)]

pub mod artifact;
pub mod decimal;
pub mod digest;
pub mod jcs;
pub mod json;
pub mod provenance;
