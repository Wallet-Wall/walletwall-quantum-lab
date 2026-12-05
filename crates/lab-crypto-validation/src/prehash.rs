//! The pre-hash functions FIPS 204 and FIPS 205 allow for HashML-DSA and HashSLH-DSA, by the names
//! the NIST ACVP tests use, with their DER-encoded object identifiers.
//!
//! The digest is computed here (RustCrypto sha2 and sha3) and handed to implementations whose API
//! takes PH(M). An implementation that hashes the message itself (libcrux) receives M instead.

use sha3::digest::{ExtendableOutput, Update, XofReader};

pub const NAMES: [&str; 12] = [
    "SHA2-224",
    "SHA2-256",
    "SHA2-384",
    "SHA2-512",
    "SHA2-512/224",
    "SHA2-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SHAKE-128",
    "SHAKE-256",
];

/// DER encoding (tag, length, value) of the hash function's NIST object identifier.
pub fn oid(name: &str) -> Option<&'static [u8]> {
    use fips204::pre_hash as p;
    Some(match name {
        "SHA2-224" => &p::SHA2_224,
        "SHA2-256" => &p::SHA2_256,
        "SHA2-384" => &p::SHA2_384,
        "SHA2-512" => &p::SHA2_512,
        "SHA2-512/224" => &p::SHA2_512_224,
        "SHA2-512/256" => &p::SHA2_512_256,
        "SHA3-224" => &p::SHA3_224,
        "SHA3-256" => &p::SHA3_256,
        "SHA3-384" => &p::SHA3_384,
        "SHA3-512" => &p::SHA3_512,
        "SHAKE-128" => &p::SHAKE_128,
        "SHAKE-256" => &p::SHAKE_256,
        _ => return None,
    })
}

fn xof<H: Default + Update + ExtendableOutput>(msg: &[u8], len: usize) -> Vec<u8> {
    let mut h = H::default();
    h.update(msg);
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

/// PH(M). SHAKE-128 and SHAKE-256 give 256 and 512 bits (FIPS 204 section 5.4.1).
pub fn digest(name: &str, msg: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest as _;
    Some(match name {
        "SHA2-224" => sha2::Sha224::digest(msg).to_vec(),
        "SHA2-256" => sha2::Sha256::digest(msg).to_vec(),
        "SHA2-384" => sha2::Sha384::digest(msg).to_vec(),
        "SHA2-512" => sha2::Sha512::digest(msg).to_vec(),
        "SHA2-512/224" => sha2::Sha512_224::digest(msg).to_vec(),
        "SHA2-512/256" => sha2::Sha512_256::digest(msg).to_vec(),
        "SHA3-224" => <sha3::Sha3_224 as sha3::Digest>::digest(msg).to_vec(),
        "SHA3-256" => <sha3::Sha3_256 as sha3::Digest>::digest(msg).to_vec(),
        "SHA3-384" => <sha3::Sha3_384 as sha3::Digest>::digest(msg).to_vec(),
        "SHA3-512" => <sha3::Sha3_512 as sha3::Digest>::digest(msg).to_vec(),
        "SHAKE-128" => xof::<sha3::Shake128>(msg, 32),
        "SHAKE-256" => xof::<sha3::Shake256>(msg, 64),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers_and_oids() {
        // FIPS 180-4 and FIPS 202 values for "abc".
        let abc = b"abc";
        assert_eq!(
            crate::hexs::encode(&digest("SHA2-256", abc).expect("sha256")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            crate::hexs::encode(&digest("SHA3-256", abc).expect("sha3-256")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            crate::hexs::encode(&digest("SHAKE-128", b"").expect("shake128")),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        for n in NAMES {
            let o = oid(n).expect("oid");
            // 06 09 60 86 48 01 65 03 04 02 xx: id-hashAlgs under NIST CSOR.
            assert_eq!(&o[..10], &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2], "{n}");
            assert!(digest(n, b"").is_some(), "{n}");
        }
        // The two independent crates agree on the identifiers they both define.
        assert_eq!(oid("SHA2-256"), Some(&fips205::pre_hash::SHA2_256[..]));
        assert_eq!(oid("SHA2-512"), Some(&fips205::pre_hash::SHA2_512[..]));
        assert!(oid("MD5").is_none() && digest("MD5", b"").is_none());
    }
}
