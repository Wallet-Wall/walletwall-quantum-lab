//! Adapters that expose each standardized signature scheme through the byte-string interface of
//! its standard: KeyGen with OS randomness, Sign returning the encoded signature, Verify taking
//! the encoded signature (decoding is part of verification, as in FIPS 204 Algorithm 3 and
//! FIPS 205 Algorithm 24).
//!
//! Private keys never leave this module except inside the opaque `Sk` values, which are dropped
//! (and zeroized by the implementations' `zeroize` feature) after use. Nothing here serializes a
//! private key.

use ml_dsa::{
    Keypair, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use slh_dsa::{
    Sha2_192s, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};

/// Errors from the operating system RNG or the implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeError(pub &'static str);

impl std::fmt::Display for SchemeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SchemeError {}

/// One standardized signature scheme, as the benchmark uses it.
pub trait Scheme {
    /// The parameter set name used by the standard.
    const NAME: &'static str;
    const STANDARD: &'static str;
    /// Sizes in bytes from the standard's parameter table (FIPS 204 Table 2, FIPS 205 Table 2).
    const PK_LEN: usize;
    const SK_LEN: usize;
    const SIG_LEN: usize;
    /// The implementation crate and its resolved version (from Cargo.lock at build time).
    const CRATE: &'static str;
    const CRATE_VERSION: &'static str;
    /// How KeyGen draws its randomness, stated in the artifact.
    const KEYGEN_NOTE: &'static str;
    /// Which signing variant is measured, stated in the artifact.
    const SIGN_NOTE: &'static str;

    type Sk;
    type Vk;

    fn keygen() -> Result<(Self::Sk, Self::Vk), SchemeError>;
    fn sign(sk: &Self::Sk, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SchemeError>;
    /// Decode and verify; any malformed encoding is a rejection (`false`).
    fn verify(vk: &Self::Vk, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
    fn vk_bytes(vk: &Self::Vk) -> Vec<u8>;
}

fn os_random(buf: &mut [u8]) -> Result<(), SchemeError> {
    getrandom::fill(buf).map_err(|_| SchemeError("OS_RNG_FAILED"))
}

/// ML-DSA-65 (FIPS 204), RustCrypto `ml-dsa`.
pub struct MlDsa65Scheme;

impl Scheme for MlDsa65Scheme {
    const NAME: &'static str = "ML-DSA-65";
    const STANDARD: &'static str = "FIPS 204 (August 2024)";
    const PK_LEN: usize = 1952;
    const SK_LEN: usize = 4032;
    const SIG_LEN: usize = 3309;
    const CRATE: &'static str = "ml-dsa";
    const CRATE_VERSION: &'static str = env!("LAB_DEP_ML_DSA");
    const KEYGEN_NOTE: &'static str = "ML-DSA.KeyGen (FIPS 204 Algorithm 1): a 32-byte seed from the OS RNG, then KeyGen_internal (SigningKey::from_seed). The timed region includes the OS RNG call.";
    const SIGN_NOTE: &'static str = "Hedged ML-DSA.Sign (FIPS 204 Algorithm 2) with an empty context string: sign_randomized with the OS RNG, then sigEncode.";

    type Sk = MlDsaSigningKey<MlDsa65>;
    type Vk = MlDsaVerifyingKey<MlDsa65>;

    fn keygen() -> Result<(Self::Sk, Self::Vk), SchemeError> {
        let mut seed = [0u8; 32];
        os_random(&mut seed)?;
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_dsa::B32::from(seed));
        seed.fill(0);
        let vk = sk.verifying_key();
        Ok((sk, vk))
    }

    fn sign(sk: &Self::Sk, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SchemeError> {
        let sig = sk
            .expanded_key()
            .sign_randomized(msg, ctx, &mut getrandom::SysRng)
            .map_err(|_| SchemeError("ML_DSA_SIGN_FAILED"))?;
        Ok(sig.encode().to_vec())
    }

    fn verify(vk: &Self::Vk, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(encoded) = ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        let Some(decoded) = MlDsaSignature::<MlDsa65>::decode(&encoded) else {
            return false;
        };
        vk.verify_with_context(msg, ctx, &decoded)
    }

    fn vk_bytes(vk: &Self::Vk) -> Vec<u8> {
        vk.encode().to_vec()
    }
}

/// SLH-DSA-SHA2-192s (FIPS 205), RustCrypto `slh-dsa`.
pub struct SlhDsaSha2_192sScheme;

impl Scheme for SlhDsaSha2_192sScheme {
    const NAME: &'static str = "SLH-DSA-SHA2-192s";
    const STANDARD: &'static str = "FIPS 205 (August 2024)";
    const PK_LEN: usize = 48;
    const SK_LEN: usize = 96;
    const SIG_LEN: usize = 16224;
    const CRATE: &'static str = "slh-dsa";
    const CRATE_VERSION: &'static str = env!("LAB_DEP_SLH_DSA");
    const KEYGEN_NOTE: &'static str = "slh_keygen (FIPS 205 Algorithm 21): SK.seed, SK.prf and PK.seed (24 bytes each) from the OS RNG, then slh_keygen_internal (Algorithm 18). The timed region includes the OS RNG call.";
    const SIGN_NOTE: &'static str = "Hedged slh_sign (FIPS 205 Algorithm 22) with an empty context string and a fresh 24-byte addrnd from the OS RNG.";

    type Sk = SlhSigningKey<Sha2_192s>;
    type Vk = SlhVerifyingKey<Sha2_192s>;

    fn keygen() -> Result<(Self::Sk, Self::Vk), SchemeError> {
        let mut seeds = [0u8; 72];
        os_random(&mut seeds)?;
        let sk = SlhSigningKey::<Sha2_192s>::slh_keygen_internal(
            &seeds[0..24],
            &seeds[24..48],
            &seeds[48..72],
        );
        seeds.fill(0);
        let vk: SlhVerifyingKey<Sha2_192s> = sk.as_ref().clone();
        Ok((sk, vk))
    }

    fn sign(sk: &Self::Sk, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SchemeError> {
        let mut addrnd = [0u8; 24];
        os_random(&mut addrnd)?;
        let sig = sk
            .try_sign_with_context(msg, ctx, Some(&addrnd))
            .map_err(|_| SchemeError("SLH_DSA_SIGN_FAILED"))?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify(vk: &Self::Vk, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(decoded) = SlhSignature::<Sha2_192s>::try_from(sig) else {
            return false;
        };
        vk.try_verify_with_context(msg, ctx, &decoded).is_ok()
    }

    fn vk_bytes(vk: &Self::Vk) -> Vec<u8> {
        vk.to_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<S: Scheme>() {
        let (sk, vk) = S::keygen().expect("keygen");
        let msg = b"synthetic message";
        let sig = S::sign(&sk, msg, b"").expect("sign");
        assert_eq!(sig.len(), S::SIG_LEN, "{} signature length", S::NAME);
        assert_eq!(
            S::vk_bytes(&vk).len(),
            S::PK_LEN,
            "{} public key length",
            S::NAME
        );
        assert!(
            S::verify(&vk, msg, b"", &sig),
            "{} positive control",
            S::NAME
        );
        assert!(
            !S::verify(&vk, b"other message", b"", &sig),
            "{} wrong message",
            S::NAME
        );
    }

    #[test]
    fn ml_dsa_65_round_trip_and_sizes() {
        round_trip::<MlDsa65Scheme>();
        assert_eq!(
            std::mem::size_of::<ml_dsa::ExpandedSigningKeyBytes<MlDsa65>>(),
            MlDsa65Scheme::SK_LEN
        );
    }

    #[test]
    fn slh_dsa_sha2_192s_round_trip_and_sizes() {
        round_trip::<SlhDsaSha2_192sScheme>();
        let (sk, _) = SlhDsaSha2_192sScheme::keygen().expect("keygen");
        assert_eq!(sk.to_bytes().len(), SlhDsaSha2_192sScheme::SK_LEN);
    }
}
