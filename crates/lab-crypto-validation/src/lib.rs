//! Cross-implementation validation of ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
//!
//! Every implementation under test sits behind the same byte-level interface: key generation from
//! the standard's seeds, signing with an explicit `rnd` (ML-DSA) or `opt_rand` (SLH-DSA), and
//! verification. The interface covers the external ("pure") functions, the internal functions the
//! NIST ACVP tests use, ML-DSA's externally computed message representative (mu), and the
//! pre-hash variants (HashML-DSA, HashSLH-DSA) where an implementation provides them. A
//! capability an implementation lacks is reported as unsupported, never emulated.
//!
//! Agreement between implementations is evidence of interoperability, not of correctness or
//! security; the NIST vectors are the reference, and agreement on them is still not a proof.

pub mod batch;
pub mod bench;
pub mod hexs;
pub mod mldsa;
pub mod prehash;
pub mod rng;
pub mod slhdsa;

/// Why an operation produced no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// The implementation does not provide this function (or this pre-hash).
    Unsupported(String),
    /// The implementation (or the adapter, when an input cannot even be passed to it) refused.
    Error(String),
}

/// A verification outcome. `detail` names the rejecting check when the implementation says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub valid: bool,
    pub detail: String,
}

impl Verdict {
    pub fn from_bool(valid: bool) -> Self {
        Verdict {
            valid,
            detail: if valid { "accepted" } else { "rejected" }.to_string(),
        }
    }

    pub fn reject(why: &str) -> Self {
        Verdict {
            valid: false,
            detail: why.to_string(),
        }
    }
}

/// Which function of the standard an operation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    /// ML-DSA.Sign / Verify, SLH-DSA.Sign / Verify (with a context string).
    External,
    /// ML-DSA.Sign_internal / Verify_internal, slh_sign_internal / slh_verify_internal.
    Internal,
    /// ML-DSA with the message representative mu supplied by the caller.
    Mu,
}

impl Interface {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "external" => Some(Interface::External),
            "internal" => Some(Interface::Internal),
            "mu" => Some(Interface::Mu),
            _ => None,
        }
    }
}

/// The implementations this crate can drive.
pub const IMPLEMENTATIONS: [&str; 4] = [
    "rustcrypto",
    "integritychain",
    "libcrux-portable",
    "libcrux-avx2",
];

/// Resolved versions of the code under test (from Cargo.lock at build time).
pub fn dependency_versions() -> Vec<(&'static str, &'static str)> {
    vec![
        ("ml-dsa", env!("CV_DEP_ML_DSA")),
        ("slh-dsa", env!("CV_DEP_SLH_DSA")),
        ("fips204", env!("CV_DEP_FIPS204")),
        ("fips205", env!("CV_DEP_FIPS205")),
        ("libcrux-ml-dsa", env!("CV_DEP_LIBCRUX_ML_DSA")),
        ("libcrux-sha3", env!("CV_DEP_LIBCRUX_SHA3")),
        ("libcrux-intrinsics", env!("CV_DEP_LIBCRUX_INTRINSICS")),
        ("module-lattice", env!("CV_DEP_MODULE_LATTICE")),
        ("sha2", env!("CV_DEP_SHA2")),
        ("sha3", env!("CV_DEP_SHA3")),
        ("shake", env!("CV_DEP_SHAKE")),
        ("keccak", env!("CV_DEP_KECCAK")),
        ("hybrid-array", env!("CV_DEP_HYBRID_ARRAY")),
        ("rand_core", env!("CV_DEP_RAND_CORE")),
        ("zeroize", env!("CV_DEP_ZEROIZE")),
    ]
}

pub const CARGO_LOCK_SHA512: &str = env!("CV_CARGO_LOCK_SHA512");
