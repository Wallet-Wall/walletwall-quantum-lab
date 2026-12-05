//! SLH-DSA (FIPS 205) adapters: RustCrypto `slh-dsa` and integritychain `fips205`, all twelve
//! parameter sets. libcrux has no SLH-DSA.
//!
//! Keys cross the interface as the standard's encodings: KeyGen from SK.seed, SK.prf and PK.seed
//! (n bytes each), the public key PK.seed || PK.root (2n) and the private key (4n).

use crate::rng::Fixed;
use crate::{Fail, Interface, Verdict, prehash};

macro_rules! params {
    ($( $v:ident => $name:literal, $n:literal, $rc:ident, $ic:ident; )*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Param { $($v),* }

        impl Param {
            pub const ALL: [Param; 12] = [$(Param::$v),*];

            pub fn parse(s: &str) -> Option<Self> {
                match s { $($name => Some(Param::$v),)* _ => None }
            }

            pub fn name(self) -> &'static str {
                match self { $(Param::$v => $name),* }
            }

            /// The security parameter n in bytes.
            pub fn n(self) -> usize {
                match self { $(Param::$v => $n),* }
            }
        }

        pub fn keygen(implementation: &str, p: Param, seeds: [&[u8]; 3]) -> Result<Keys, Fail> {
            match (implementation, p) {
                $(("rustcrypto", Param::$v) => Ok(rc::keygen::<slh_dsa::$rc>(seeds)),)*
                $(("integritychain", Param::$v) => $ic::keygen(seeds),)*
                _ => Err(unsupported(implementation)),
            }
        }

        pub fn sign(implementation: &str, p: Param, sk: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
            match (implementation, p) {
                $(("rustcrypto", Param::$v) => rc::sign::<slh_dsa::$rc>(sk, i),)*
                $(("integritychain", Param::$v) => $ic::sign(sk, i),)*
                _ => Err(unsupported(implementation)),
            }
        }

        pub fn verify(implementation: &str, p: Param, pk: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
            match (implementation, p) {
                $(("rustcrypto", Param::$v) => rc::verify::<slh_dsa::$rc>(pk, i),)*
                $(("integritychain", Param::$v) => $ic::verify(pk, i),)*
                _ => Err(unsupported(implementation)),
            }
        }

        $( integritychain!($ic, $n); )*
    };
}

pub struct SignInput<'a> {
    pub iface: Interface,
    pub prehash: Option<&'a str>,
    /// M for the external interface, M' for the internal one.
    pub msg: &'a [u8],
    pub ctx: &'a [u8],
    /// `opt_rand` (n bytes) for hedged signing; `None` is the deterministic variant
    /// (FIPS 205 Algorithm 19 then uses PK.seed).
    pub addrnd: Option<&'a [u8]>,
}

pub struct VerifyInput<'a> {
    pub iface: Interface,
    pub prehash: Option<&'a str>,
    pub msg: &'a [u8],
    pub ctx: &'a [u8],
    pub sig: &'a [u8],
}

pub type Keys = (Vec<u8>, Vec<u8>);

fn unsupported(implementation: &str) -> Fail {
    Fail::Unsupported(format!("{implementation} has no SLH-DSA"))
}

fn digest_and_oid(name: &str, msg: &[u8]) -> Result<(Vec<u8>, &'static [u8]), Fail> {
    match (prehash::digest(name, msg), prehash::oid(name)) {
        (Some(d), Some(o)) => Ok((d, o)),
        _ => Err(Fail::Unsupported(format!("pre-hash function {name}"))),
    }
}

// ---------------------------------------------------------------- RustCrypto slh-dsa

mod rc {
    use super::*;
    use slh_dsa::{ParameterSet, Signature, SigningKey, VerifyingKey};

    pub fn keygen<P: ParameterSet>(seeds: [&[u8]; 3]) -> Keys {
        let sk = SigningKey::<P>::slh_keygen_internal(seeds[0], seeds[1], seeds[2]);
        let vk: &VerifyingKey<P> = sk.as_ref();
        (vk.to_vec(), sk.to_vec())
    }

    pub fn sign<P: ParameterSet>(skb: &[u8], i: &SignInput) -> Result<Vec<u8>, Fail> {
        if i.prehash.is_some() {
            return Err(Fail::Unsupported(
                "HashSLH-DSA (pre-hash) is not implemented".to_string(),
            ));
        }
        let sk = SigningKey::<P>::try_from(skb)
            .map_err(|_| Fail::Error("private key rejected".to_string()))?;
        let sig: Signature<P> = match i.iface {
            Interface::External => sk
                .try_sign_with_context(i.msg, i.ctx, i.addrnd)
                .map_err(|_| Fail::Error("signing refused".to_string()))?,
            Interface::Internal => sk.slh_sign_internal(&[i.msg], i.addrnd),
            Interface::Mu => return Err(Fail::Unsupported("mu is an ML-DSA notion".to_string())),
        };
        Ok(sig.to_vec())
    }

    pub fn verify<P: ParameterSet>(pkb: &[u8], i: &VerifyInput) -> Result<Verdict, Fail> {
        if i.prehash.is_some() {
            return Err(Fail::Unsupported(
                "HashSLH-DSA (pre-hash) is not implemented".to_string(),
            ));
        }
        let Ok(vk) = VerifyingKey::<P>::try_from(pkb) else {
            return Ok(Verdict::reject("public key rejected"));
        };
        let Ok(sig) = Signature::<P>::try_from(i.sig) else {
            return Ok(Verdict::reject("signature rejected"));
        };
        let r = match i.iface {
            Interface::External => vk.try_verify_with_context(i.msg, i.ctx, &sig),
            Interface::Internal => vk.slh_verify_internal(&[i.msg], &sig),
            Interface::Mu => return Err(Fail::Unsupported("mu is an ML-DSA notion".to_string())),
        };
        Ok(Verdict::from_bool(r.is_ok()))
    }
}

// ---------------------------------------------------------------- integritychain fips205

macro_rules! integritychain {
    ($m:ident, $n:literal) => {
        mod $m {
            use super::*;
            use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
            use fips205::$m as m;

            pub fn keygen(seeds: [&[u8]; 3]) -> Result<Keys, Fail> {
                let arr = |s: &[u8]| -> Result<[u8; $n], Fail> {
                    s.try_into()
                        .map_err(|_| Fail::Error("seed length".to_string()))
                };
                let (pk, sk) = m::KG::keygen_from_seed::<$n>(
                    &arr(seeds[0])?,
                    &arr(seeds[1])?,
                    &arr(seeds[2])?,
                );
                Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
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
                let hedged = i.addrnd.is_some();
                let mut r = Fixed::new(i.addrnd.unwrap_or(&[]));
                let sig: [u8; m::SIG_LEN] = match (i.iface, i.prehash) {
                    (Interface::External, None) => sk
                        .try_sign_with_rng(&mut r, i.msg, i.ctx, hedged)
                        .map_err(refused)?,
                    (Interface::External, Some(h)) => {
                        let (d, oid) = digest_and_oid(h, i.msg)?;
                        sk.try_hash_sign_with_rng(&mut r, &d, i.ctx, oid, hedged)
                            .map_err(refused)?
                    }
                    (Interface::Internal, None) => {
                        #[allow(deprecated)]
                        let s = sk.sign_internal(&mut r, i.msg, hedged).map_err(refused)?;
                        s
                    }
                    (Interface::Mu, _) => {
                        return Err(Fail::Unsupported("mu is an ML-DSA notion".to_string()));
                    }
                    (Interface::Internal, Some(_)) => {
                        return Err(Fail::Unsupported(
                            "pre-hash applies to the external interface only".to_string(),
                        ));
                    }
                };
                if !r.drained_exactly() {
                    return Err(Fail::Error(
                        "opt_rand was not drawn exactly once".to_string(),
                    ));
                }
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
                    (Interface::Mu, _) => {
                        return Err(Fail::Unsupported("mu is an ML-DSA notion".to_string()));
                    }
                    (Interface::Internal, Some(_)) => {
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

params! {
    Sha2_128s => "SLH-DSA-SHA2-128s", 16, Sha2_128s, slh_dsa_sha2_128s;
    Sha2_128f => "SLH-DSA-SHA2-128f", 16, Sha2_128f, slh_dsa_sha2_128f;
    Sha2_192s => "SLH-DSA-SHA2-192s", 24, Sha2_192s, slh_dsa_sha2_192s;
    Sha2_192f => "SLH-DSA-SHA2-192f", 24, Sha2_192f, slh_dsa_sha2_192f;
    Sha2_256s => "SLH-DSA-SHA2-256s", 32, Sha2_256s, slh_dsa_sha2_256s;
    Sha2_256f => "SLH-DSA-SHA2-256f", 32, Sha2_256f, slh_dsa_sha2_256f;
    Shake128s => "SLH-DSA-SHAKE-128s", 16, Shake128s, slh_dsa_shake_128s;
    Shake128f => "SLH-DSA-SHAKE-128f", 16, Shake128f, slh_dsa_shake_128f;
    Shake192s => "SLH-DSA-SHAKE-192s", 24, Shake192s, slh_dsa_shake_192s;
    Shake192f => "SLH-DSA-SHAKE-192f", 24, Shake192f, slh_dsa_shake_192f;
    Shake256s => "SLH-DSA-SHAKE-256s", 32, Shake256s, slh_dsa_shake_256s;
    Shake256f => "SLH-DSA-SHAKE-256f", 32, Shake256f, slh_dsa_shake_256f;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_implementations_agree_on_a_fast_parameter_set() {
        for p in [Param::Sha2_128f, Param::Shake128f] {
            let n = p.n();
            let (a, b, c) = (vec![1u8; n], vec![2u8; n], vec![3u8; n]);
            let k1 = keygen("rustcrypto", p, [&a, &b, &c]).expect("rc keygen");
            let k2 = keygen("integritychain", p, [&a, &b, &c]).expect("ic keygen");
            assert_eq!(k1, k2, "{}", p.name());
            let addrnd = vec![9u8; n];
            for rnd in [None, Some(addrnd.as_slice())] {
                let s = SignInput {
                    iface: Interface::External,
                    prehash: None,
                    msg: b"m",
                    ctx: b"c",
                    addrnd: rnd,
                };
                let s1 = sign("rustcrypto", p, &k1.1, &s).expect("rc sign");
                let s2 = sign("integritychain", p, &k1.1, &s).expect("ic sign");
                assert_eq!(s1, s2, "{} hedged={}", p.name(), rnd.is_some());
                for imp in ["rustcrypto", "integritychain"] {
                    let v = VerifyInput {
                        iface: Interface::External,
                        prehash: None,
                        msg: b"m",
                        ctx: b"c",
                        sig: &s1,
                    };
                    assert!(verify(imp, p, &k1.0, &v).expect("verify").valid);
                }
            }
        }
        assert!(keygen("libcrux-portable", Param::Sha2_128f, [&[0u8; 16]; 3]).is_err());
    }
}
