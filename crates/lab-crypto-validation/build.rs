//! Embeds the resolved versions of every implementation under test and of its hash and arithmetic
//! dependencies (read from the workspace Cargo.lock), and the SHA-512 of that Cargo.lock, so each
//! result names the exact code it exercised.

use sha2::{Digest, Sha512};
use std::path::Path;

const NAMES: [&str; 15] = [
    "ml-dsa",
    "slh-dsa",
    "fips204",
    "fips205",
    "libcrux-ml-dsa",
    "libcrux-sha3",
    "libcrux-intrinsics",
    "module-lattice",
    "sha2",
    "sha3",
    "shake",
    "keccak",
    "hybrid-array",
    "rand_core",
    "zeroize",
];

fn versions(lock: &str, name: &str) -> String {
    let mut found = Vec::new();
    let mut lines = lock.lines();
    let wanted = format!("name = \"{name}\"");
    while let Some(line) = lines.next() {
        if line.trim() == wanted
            && let Some(v) = lines
                .next()
                .and_then(|l| l.trim().strip_prefix("version = \""))
                .and_then(|s| s.strip_suffix('"'))
        {
            found.push(v.to_string());
        }
    }
    if found.is_empty() {
        "none".to_string()
    } else {
        found.join(",")
    }
}

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let lock_path = Path::new(&dir).join("../../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock_path.display());
    println!("cargo:rerun-if-changed=build.rs");
    let bytes = std::fs::read(&lock_path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    for name in NAMES {
        let key = name.to_uppercase().replace('-', "_");
        println!("cargo:rustc-env=CV_DEP_{key}={}", versions(&text, name));
    }
    let digest = Sha512::digest(&bytes);
    let raw: &[u8] = digest.as_ref();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=CV_CARGO_LOCK_SHA512={hex}");
}
