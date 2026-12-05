//! ML-DSA (FIPS 204) adapters: RustCrypto `ml-dsa`, integritychain `fips204`, and Cryspen
//! `libcrux-ml-dsa` (its portable and AVX2 back ends separately).
//!
//! Keys cross the interface in the standard's byte encodings: the 32-byte seed xi for KeyGen, the
//! encoded public key (pkEncode) and the expanded private key (skEncode).

use crate::rng::Fixed;
use crate::{Fail, Interface, Verdict, prehash};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Param {
    P44,
    P65,
    P87,
}

impl Param {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ML-DSA-44" => Some(Param::P44),
            "ML-DSA-65" => Some(Param::P65),
            "ML-DSA-87" => Some(Param::P87),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Param::P44 => "ML-DSA-44",
            Param::P65 => "ML-DSA-65",
            Param::P87 => "ML-DSA-87",
        }
    }

    /// (public key, private key, signature) sizes from FIPS 204 Table 2.
    pub fn sizes(self) -> (usize, usize, usize) {
        match self {
            Param::P44 => (1312, 2560, 2420),
            Param::P65 => (1952, 4032, 3309),
            Param::P87 => (2592, 4896, 4627),
        }
    }
}

pub struct SignInput<'a> {
    pub iface: Interface,
    pub prehash: Option<&'a str>,
    /// M for the external interface, M' for the internal one, mu (64 bytes) for `Mu`.
    pub msg: &'a [u8],
    pub ctx: &'a [u8],
    /// `rnd`; all zeros is the deterministic variant.
    pub rnd: [u8; 32],
}

pub struct VerifyInput<'a> {
    pub iface: Interface,
    pub prehash: Option<&'a str>,
    pub msg: &'a [u8],
    pub ctx: &'a [u8],
    pub sig: &'a [u8],
}

pub type Keys = (Vec<u8>, Vec<u8>);

fn mu_of(msg: &[u8]) -> Result<[u8; 64], Fail> {
    msg.try_into()
        .map_err(|_| Fail::Error("mu must be 64 bytes".to_string()))
}

fn digest_and_oid(name: &str, msg: &[u8]) -> Result<(Vec<u8>, &'static [u8]), Fail> {
    match (prehash::digest(name, msg), prehash::oid(name)) {
        (Some(d), Some(o)) => Ok((d, o)),
        _ => Err(Fail::Unsupported(format!("pre-hash function {name}"))),
    }
}

// ---------------------------------------------------------------- RustCrypto ml-dsa

mod rc {
    use super::*;
    use hybrid_array::{Array, sizes::U64};
    use ml_dsa::{
        B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
        Keypair, MlDsaParams, Signature, SigningKey, VerifyingKey,
    };

    pub fn keygen<P: MlDsaParams>(seed: &[u8; 32]) -> Keys {
        let sk = SigningKey::<P>::from_seed(&B32::from(*seed));
        let pk = sk.verifying_key().encode();
        #[allow(deprecated)]
        let esk = sk.expanded_key().to_expanded();
        (pk.as_slice().to_vec(), esk.as_slice().to_vec())
    }

    fn private<P: MlDsaParams>(bytes: &[u8]) -> Result<ExpandedSigningKey<P>, Fail> {
        let enc = ExpandedSigningKeyBytes::<P>::try_from(bytes)
            .map_err(|_| Fail::Error("private key length".to_string()))?;
        #[allow(deprecated)]
        let key = ExpandedSigningKey::<P>::from_expanded(&enc);
        Ok(key)
    }

    pub fn sign<P: MlDsaParams>(skb: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
        if i.prehash.is_some() {
            return Err(Fail::Unsupported(
                "HashML-DSA (pre-hash) is not implemented".to_string(),
            ));
        }
        let k = private::<P>(skb)?;
        let sig = match i.iface {
            Interface::External => {
                let mut r = Fixed::new(&i.rnd);
                let s = k
                    .sign_randomized(i.msg, i.ctx, &mut r)
                    .map_err(|_| Fail::Error("signing refused".to_string()))?;
                if !r.drained_exactly() {
                    return Err(Fail::Error("rnd was not drawn exactly once".to_string()));
                }
                s
            }
            Interface::Internal => k.sign_internal(&[i.msg], &B32::from(i.rnd)),
            Interface::Mu => {
                let mu = Array::<u8, U64>::from(mu_of(i.msg)?);
                let mut r = Fixed::new(&i.rnd);
                let s = k
                    .sign_mu_randomized(&mu, &mut r)
                    .map_err(|_| Fail::Error("signing refused".to_string()))?;
                if !r.drained_exactly() {
                    return Err(Fail::Error("rnd was not drawn exactly once".to_string()));
                }
                s
            }
        };
        Ok(sig.encode().as_slice().to_vec())
    }

    pub fn verify<P: MlDsaParams>(pkb: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
        if i.prehash.is_some() {
            return Err(Fail::Unsupported(
                "HashML-DSA (pre-hash) is not implemented".to_string(),
            ));
        }
        let Ok(pk) = EncodedVerifyingKey::<P>::try_from(pkb) else {
            return Ok(Verdict::reject("public key length"));
        };
        let vk = VerifyingKey::<P>::decode(&pk);
        let Ok(se) = EncodedSignature::<P>::try_from(i.sig) else {
            return Ok(Verdict::reject("signature length"));
        };
        let Some(s) = Signature::<P>::decode(&se) else {
            return Ok(Verdict::reject("signature decoding failed"));
        };
        let ok = match i.iface {
            Interface::External => vk.verify_with_context(i.msg, i.ctx, &s),
            Interface::Internal => vk.verify_internal(i.msg, &s),
            Interface::Mu => vk.verify_mu(&Array::<u8, U64>::from(mu_of(i.msg)?), &s),
        };
        Ok(Verdict::from_bool(ok))
    }
}

// ---------------------------------------------------------------- integritychain fips204

macro_rules! integritychain {
    ($name:ident, $m:ident) => {
        mod $name {
            use super::*;
            use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
            use fips204::$m as m;

            pub fn keygen(seed: &[u8; 32]) -> Keys {
                let (pk, sk) = m::KG::keygen_from_seed(seed);
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }

            fn private(bytes: &[u8]) -> Result<m::PrivateKey, Fail> {
                let arr: [u8; m::SK_LEN] = bytes
                    .try_into()
                    .map_err(|_| Fail::Error("private key length".to_string()))?;
                m::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| Fail::Error(format!("private key rejected: {e}")))
            }

            pub fn sign(skb: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
                let sk = private(skb)?;
                let refused = |e: &str| Fail::Error(e.to_string());
                let sig: [u8; m::SIG_LEN] = match (i.iface, i.prehash) {
                    (Interface::External, None) => sk
                        .try_sign_with_seed(&i.rnd, i.msg, i.ctx)
                        .map_err(refused)?,
                    (Interface::External, Some(h)) => {
                        let (d, oid) = digest_and_oid(h, i.msg)?;
                        sk.try_hash_sign_with_seed(&i.rnd, &d, i.ctx, oid)
                            .map_err(refused)?
                    }
                    (Interface::Internal, None) => {
                        let mut r = Fixed::new(&i.rnd);
                        #[allow(deprecated)]
                        let s = sk.sign_internal(&mut r, i.msg, true).map_err(refused)?;
                        if !r.drained_exactly() {
                            return Err(Fail::Error("rnd was not drawn exactly once".to_string()));
                        }
                        s
                    }
                    (Interface::Mu, None) => {
                        let mu = mu_of(i.msg)?;
                        let mut r = Fixed::new(&i.rnd);
                        #[allow(deprecated)]
                        let s = sk.sign_mu(&mut r, &mu, true).map_err(refused)?;
                        if !r.drained_exactly() {
                            return Err(Fail::Error("rnd was not drawn exactly once".to_string()));
                        }
                        s
                    }
                    (_, Some(_)) => {
                        return Err(Fail::Unsupported(
                            "pre-hash applies to the external interface only".to_string(),
                        ));
                    }
                };
                Ok(sig.to_vec())
            }

            pub fn verify(pkb: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
                let Ok(arr) = <[u8; m::PK_LEN]>::try_from(pkb) else {
                    return Ok(Verdict::reject("public key length"));
                };
                let pk = match m::PublicKey::try_from_bytes(arr) {
                    Ok(k) => k,
                    Err(e) => return Ok(Verdict::reject(&format!("public key rejected: {e}"))),
                };
                let Ok(sig) = <[u8; m::SIG_LEN]>::try_from(i.sig) else {
                    return Ok(Verdict::reject("signature length"));
                };
                let ok = match (i.iface, i.prehash) {
                    (Interface::External, None) => pk.verify(i.msg, &sig, i.ctx),
                    (Interface::External, Some(h)) => {
                        let (d, oid) = digest_and_oid(h, i.msg)?;
                        pk.hash_verify(&d, &sig, i.ctx, oid)
                    }
                    (Interface::Internal, None) => {
                        #[allow(deprecated)]
                        let v = pk.verify_internal(i.msg, &sig);
                        v
                    }
                    (Interface::Mu, None) => {
                        let mu = mu_of(i.msg)?;
                        #[allow(deprecated)]
                        let v = pk.verify_mu(&mu, &sig);
                        v
                    }
                    (_, Some(_)) => {
                        return Err(Fail::Unsupported(
                            "pre-hash applies to the external interface only".to_string(),
                        ));
                    }
                };
                Ok(Verdict::from_bool(ok))
            }
        }
    };
}

integritychain!(ic44, ml_dsa_44);
integritychain!(ic65, ml_dsa_65);
integritychain!(ic87, ml_dsa_87);

// ---------------------------------------------------------------- Cryspen libcrux-ml-dsa

macro_rules! libcrux {
    ($name:ident, $m:ident, $sk:ident, $vk:ident, $sig:ident) => {
        mod $name {
            use super::*;
            use libcrux_ml_dsa::$m::{avx2, portable};
            use libcrux_ml_dsa::$m::{$sig as Sig, $sk as Sk, $vk as Vk};

            pub fn keygen(avx: bool, seed: &[u8; 32]) -> Keys {
                let kp = if avx {
                    avx2::generate_key_pair(*seed)
                } else {
                    portable::generate_key_pair(*seed)
                };
                (
                    kp.verification_key.as_slice().to_vec(),
                    kp.signing_key.as_slice().to_vec(),
                )
            }

            pub fn sign(avx: bool, skb: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
                let sk = Sk::new(
                    skb.try_into()
                        .map_err(|_| Fail::Error("private key length".to_string()))?,
                );
                let r = match (i.iface, i.prehash) {
                    (Interface::External, None) => {
                        if avx {
                            avx2::sign(&sk, i.msg, i.ctx, i.rnd)
                        } else {
                            portable::sign(&sk, i.msg, i.ctx, i.rnd)
                        }
                    }
                    (Interface::External, Some("SHAKE-128")) => {
                        if avx {
                            avx2::sign_pre_hashed_shake128(&sk, i.msg, i.ctx, i.rnd)
                        } else {
                            portable::sign_pre_hashed_shake128(&sk, i.msg, i.ctx, i.rnd)
                        }
                    }
                    (Interface::Internal, None) => {
                        if avx {
                            avx2::sign_internal(&sk, i.msg, i.rnd)
                        } else {
                            portable::sign_internal(&sk, i.msg, i.rnd)
                        }
                    }
                    (Interface::External, Some(h)) => {
                        return Err(Fail::Unsupported(format!(
                            "HashML-DSA with {h} (only SHAKE-128 is implemented)"
                        )));
                    }
                    (Interface::Mu, _) => {
                        return Err(Fail::Unsupported(
                            "an external mu is not exposed".to_string(),
                        ));
                    }
                    (Interface::Internal, Some(_)) => {
                        return Err(Fail::Unsupported(
                            "pre-hash applies to the external interface only".to_string(),
                        ));
                    }
                };
                r.map(|s| s.as_slice().to_vec())
                    .map_err(|e| Fail::Error(format!("{e:?}")))
            }

            pub fn verify(avx: bool, pkb: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
                let Ok(pa) = pkb.try_into() else {
                    return Ok(Verdict::reject("public key length"));
                };
                let vk = Vk::new(pa);
                let Ok(sa) = i.sig.try_into() else {
                    return Ok(Verdict::reject("signature length"));
                };
                let sig = Sig::new(sa);
                let r = match (i.iface, i.prehash) {
                    (Interface::External, None) => {
                        if avx {
                            avx2::verify(&vk, i.msg, i.ctx, &sig)
                        } else {
                            portable::verify(&vk, i.msg, i.ctx, &sig)
                        }
                    }
                    (Interface::External, Some("SHAKE-128")) => {
                        if avx {
                            avx2::verify_pre_hashed_shake128(&vk, i.msg, i.ctx, &sig)
                        } else {
                            portable::verify_pre_hashed_shake128(&vk, i.msg, i.ctx, &sig)
                        }
                    }
                    (Interface::Internal, None) => {
                        if avx {
                            avx2::verify_internal(&vk, i.msg, &sig)
                        } else {
                            portable::verify_internal(&vk, i.msg, &sig)
                        }
                    }
                    (Interface::External, Some(h)) => {
                        return Err(Fail::Unsupported(format!(
                            "HashML-DSA with {h} (only SHAKE-128 is implemented)"
                        )));
                    }
                    (Interface::Mu, _) => {
                        return Err(Fail::Unsupported(
                            "an external mu is not exposed".to_string(),
                        ));
                    }
                    (Interface::Internal, Some(_)) => {
                        return Err(Fail::Unsupported(
                            "pre-hash applies to the external interface only".to_string(),
                        ));
                    }
                };
                Ok(match r {
                    Ok(()) => Verdict::from_bool(true),
                    Err(e) => Verdict::reject(&format!("{e:?}")),
                })
            }
        }
    };
}

libcrux!(
    lc44,
    ml_dsa_44,
    MLDSA44SigningKey,
    MLDSA44VerificationKey,
    MLDSA44Signature
);
libcrux!(
    lc65,
    ml_dsa_65,
    MLDSA65SigningKey,
    MLDSA65VerificationKey,
    MLDSA65Signature
);
libcrux!(
    lc87,
    ml_dsa_87,
    MLDSA87SigningKey,
    MLDSA87VerificationKey,
    MLDSA87Signature
);

// ---------------------------------------------------------------- dispatch

fn libcrux_backend(implementation: &str) -> Option<bool> {
    match implementation {
        "libcrux-portable" => Some(false),
        "libcrux-avx2" => Some(true),
        _ => None,
    }
}

fn unknown(implementation: &str) -> Fail {
    Fail::Unsupported(format!("unknown implementation {implementation}"))
}

pub fn keygen(implementation: &str, p: Param, seed: &[u8; 32]) -> Result<Keys, Fail> {
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    if let Some(avx) = libcrux_backend(implementation) {
        return Ok(match p {
            Param::P44 => lc44::keygen(avx, seed),
            Param::P65 => lc65::keygen(avx, seed),
            Param::P87 => lc87::keygen(avx, seed),
        });
    }
    match (implementation, p) {
        ("rustcrypto", Param::P44) => Ok(rc::keygen::<MlDsa44>(seed)),
        ("rustcrypto", Param::P65) => Ok(rc::keygen::<MlDsa65>(seed)),
        ("rustcrypto", Param::P87) => Ok(rc::keygen::<MlDsa87>(seed)),
        ("integritychain", Param::P44) => Ok(ic44::keygen(seed)),
        ("integritychain", Param::P65) => Ok(ic65::keygen(seed)),
        ("integritychain", Param::P87) => Ok(ic87::keygen(seed)),
        _ => Err(unknown(implementation)),
    }
}

pub fn sign(implementation: &str, p: Param, sk: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    if let Some(avx) = libcrux_backend(implementation) {
        return match p {
            Param::P44 => lc44::sign(avx, sk, i),
            Param::P65 => lc65::sign(avx, sk, i),
            Param::P87 => lc87::sign(avx, sk, i),
        };
    }
    match (implementation, p) {
        ("rustcrypto", Param::P44) => rc::sign::<MlDsa44>(sk, i),
        ("rustcrypto", Param::P65) => rc::sign::<MlDsa65>(sk, i),
        ("rustcrypto", Param::P87) => rc::sign::<MlDsa87>(sk, i),
        ("integritychain", Param::P44) => ic44::sign(sk, i),
        ("integritychain", Param::P65) => ic65::sign(sk, i),
        ("integritychain", Param::P87) => ic87::sign(sk, i),
        _ => Err(unknown(implementation)),
    }
}

pub fn verify(implementation: &str, p: Param, pk: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    if let Some(avx) = libcrux_backend(implementation) {
        return match p {
            Param::P44 => lc44::verify(avx, pk, i),
            Param::P65 => lc65::verify(avx, pk, i),
            Param::P87 => lc87::verify(avx, pk, i),
        };
    }
    match (implementation, p) {
        ("rustcrypto", Param::P44) => rc::verify::<MlDsa44>(pk, i),
        ("rustcrypto", Param::P65) => rc::verify::<MlDsa65>(pk, i),
        ("rustcrypto", Param::P87) => rc::verify::<MlDsa87>(pk, i),
        ("integritychain", Param::P44) => ic44::verify(pk, i),
        ("integritychain", Param::P65) => ic65::verify(pk, i),
        ("integritychain", Param::P87) => ic87::verify(pk, i),
        _ => Err(unknown(implementation)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every implementation derives the same keys from the same seed and produces the same
    /// deterministic signature, and each accepts the others' signatures.
    #[test]
    fn implementations_agree_on_a_seeded_example() {
        for p in [Param::P44, Param::P65, Param::P87] {
            let seed = [7u8; 32];
            let msg = b"synthetic message";
            let ctx = b"ctx";
            let mut first: Option<(Keys, Vec<u8>)> = None;
            for imp in crate::IMPLEMENTATIONS {
                let keys = keygen(imp, p, &seed).expect("keygen");
                let (pkl, skl, sigl) = p.sizes();
                assert_eq!(
                    (keys.0.len(), keys.1.len()),
                    (pkl, skl),
                    "{imp} {}",
                    p.name()
                );
                let s = SignInput {
                    iface: Interface::External,
                    prehash: None,
                    msg,
                    ctx,
                    rnd: [0u8; 32],
                };
                let sig = sign(imp, p, &keys.1, &s).expect("sign");
                assert_eq!(sig.len(), sigl);
                if let Some((k0, s0)) = &first {
                    assert_eq!(&keys, k0, "{imp} keys differ");
                    assert_eq!(&sig, s0, "{imp} signature differs");
                } else {
                    first = Some((keys.clone(), sig.clone()));
                }
                for other in crate::IMPLEMENTATIONS {
                    let v = VerifyInput {
                        iface: Interface::External,
                        prehash: None,
                        msg,
                        ctx,
                        sig: &sig,
                    };
                    assert!(verify(other, p, &keys.0, &v).expect("verify").valid);
                    let wrong = VerifyInput { ctx: b"cty", ..v };
                    assert!(!verify(other, p, &keys.0, &wrong).expect("verify").valid);
                }
            }
        }
    }
}
