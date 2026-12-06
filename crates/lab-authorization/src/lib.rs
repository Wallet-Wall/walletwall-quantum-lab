//! Authorization message format 1, lab research profile: the Rust reference serializer.
//!
//! The normative text is `research/AUTHORIZATION-MESSAGE-1.md`. This crate encodes and strictly
//! decodes the 371-byte binary message, reads and writes its canonical text form, and computes the
//! SHA-512 commitments and the ML-DSA signing inputs (M' and mu). It signs nothing, verifies no
//! signature and makes no authorization decision: format correctness is not authorization
//! assurance.
//!
//! Every refusal is an [`Error`] whose [`Error::code`] is shared with the Python
//! (`walletwall_quantum.authorization`) and TypeScript (`typescript/`) serializers. The three apply
//! the checks in the same order and are tested against `tests/vectors/authorization/`.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha512};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Length of every message, in bytes.
pub const LENGTH: usize = 371;
/// Offset of the operation body.
pub const BODY_OFFSET: usize = 170;
/// Longest accepted text form, in bytes.
pub const TEXT_MAX_LENGTH: usize = 2048;
/// The research profile's name: the domain tag's text.
pub const PROFILE: &str = "walletwall.quantum-lab/authz/1";
/// The 32-byte domain tag: the profile name, then zero bytes.
pub const DOMAIN_TAG: [u8; 32] = pad32(PROFILE.as_bytes());
pub const SCHEMA_VERSION: u16 = 1;
pub const AUTHORIZATION_VERSION: u16 = 1;
/// Tag of the policy commitment: SHA-512(POLICY_TAG || 0x00 || descriptor).
pub const POLICY_TAG: &[u8] = b"walletwall.quantum-lab/authz/1/policy";
/// Tag of the authorization identifier: SHA-512(MESSAGE_TAG || 0x00 || message).
pub const MESSAGE_TAG: &[u8] = b"walletwall.quantum-lab/authz/1/message";
/// keccak256 of the empty byte string: the code hash of an account without code (EIP-1052).
pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;
/// The largest usable nonce; 2^64 - 1 authorizes nothing.
pub const NONCE_MAX: u64 = u64::MAX - 1;

const fn pad32(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < s.len() {
        out[i] = s[i];
        i += 1;
    }
    out
}

/// A refusal. [`Error::code`] is the stable name shared by the three reference serializers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    DomainTag,
    SchemaVersion,
    AuthorizationVersion,
    MessageClass,
    Operation,
    Members,
    ChainId,
    Vault,
    PolicyCommitment,
    Nonce,
    ExpiresAt,
    AssetKind,
    AssetAddress,
    Recipient,
    Amount,
    DestinationVault,
    DestinationCodeHash,
    DestinationKeyId,
    DestinationPolicyCommitment,
    Padding,
    TextLength,
    TextSyntax,
    TextOrder,
    TextDecimal,
    TextHex,
    KeyLength,
    KeyIdentity,
}

impl Error {
    pub const fn code(self) -> &'static str {
        match self {
            Error::Length => "LENGTH",
            Error::DomainTag => "DOMAIN_TAG",
            Error::SchemaVersion => "SCHEMA_VERSION",
            Error::AuthorizationVersion => "AUTHORIZATION_VERSION",
            Error::MessageClass => "MESSAGE_CLASS",
            Error::Operation => "OPERATION",
            Error::Members => "MEMBERS",
            Error::ChainId => "CHAIN_ID",
            Error::Vault => "VAULT",
            Error::PolicyCommitment => "POLICY_COMMITMENT",
            Error::Nonce => "NONCE",
            Error::ExpiresAt => "EXPIRES_AT",
            Error::AssetKind => "ASSET_KIND",
            Error::AssetAddress => "ASSET_ADDRESS",
            Error::Recipient => "RECIPIENT",
            Error::Amount => "AMOUNT",
            Error::DestinationVault => "DESTINATION_VAULT",
            Error::DestinationCodeHash => "DESTINATION_CODE_HASH",
            Error::DestinationKeyId => "DESTINATION_KEY_ID",
            Error::DestinationPolicyCommitment => "DESTINATION_POLICY_COMMITMENT",
            Error::Padding => "PADDING",
            Error::TextLength => "TEXT_LENGTH",
            Error::TextSyntax => "TEXT_SYNTAX",
            Error::TextOrder => "TEXT_ORDER",
            Error::TextDecimal => "TEXT_DECIMAL",
            Error::TextHex => "TEXT_HEX",
            Error::KeyLength => "KEY_LENGTH",
            Error::KeyIdentity => "KEY_IDENTITY",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

/// The three message classes. Each has its own ML-DSA context string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageClass {
    Authorization,
    Migration,
    Recovery,
}

impl MessageClass {
    pub const ALL: [MessageClass; 3] = [
        MessageClass::Authorization,
        MessageClass::Migration,
        MessageClass::Recovery,
    ];

    pub const fn code(self) -> u8 {
        match self {
            MessageClass::Authorization => 1,
            MessageClass::Migration => 2,
            MessageClass::Recovery => 3,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            MessageClass::Authorization => "AUTHORIZATION",
            MessageClass::Migration => "MIGRATION",
            MessageClass::Recovery => "RECOVERY",
        }
    }

    /// The ML-DSA context string (FIPS 204 Algorithm 2) of this class.
    pub const fn context(self) -> &'static [u8] {
        match self {
            MessageClass::Authorization => b"walletwall.quantum-lab/authz/1/authorization",
            MessageClass::Migration => b"walletwall.quantum-lab/authz/1/migration",
            MessageClass::Recovery => b"walletwall.quantum-lab/authz/1/recovery",
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.code() == code)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// The operations. TRANSFER, MIGRATE and RECOVER each belong to one class; every class has CANCEL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Transfer,
    Cancel,
    Migrate,
    Recover,
}

impl Operation {
    pub const ALL: [Operation; 4] = [
        Operation::Transfer,
        Operation::Cancel,
        Operation::Migrate,
        Operation::Recover,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Operation::Transfer => "TRANSFER",
            Operation::Cancel => "CANCEL",
            Operation::Migrate => "MIGRATE",
            Operation::Recover => "RECOVER",
        }
    }

    /// The operation byte, which is read together with the class byte.
    pub const fn code(self) -> u8 {
        match self {
            Operation::Cancel => 2,
            Operation::Transfer | Operation::Migrate | Operation::Recover => 1,
        }
    }

    pub const fn allowed_in(self, class: MessageClass) -> bool {
        matches!(
            (self, class),
            (Operation::Cancel, _)
                | (Operation::Transfer, MessageClass::Authorization)
                | (Operation::Migrate, MessageClass::Migration)
                | (Operation::Recover, MessageClass::Recovery)
        )
    }

    pub fn from_code(class: MessageClass, code: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|o| o.allowed_in(class) && o.code() == code)
    }

    pub fn from_name(class: MessageClass, name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|o| o.allowed_in(class) && o.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    Native,
    Token,
}

impl AssetKind {
    pub const fn code(self) -> u8 {
        match self {
            AssetKind::Native => 1,
            AssetKind::Token => 2,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            AssetKind::Native => "NATIVE",
            AssetKind::Token => "TOKEN",
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        [AssetKind::Native, AssetKind::Token]
            .into_iter()
            .find(|k| k.code() == code)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [AssetKind::Native, AssetKind::Token]
            .into_iter()
            .find(|k| k.name() == name)
    }
}

/// An asset: its kind and, for a token, its contract address (all zero for the native asset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asset {
    pub kind: AssetKind,
    pub address: [u8; 20],
}

/// The destination vault of a migration or recovery, and the identities the signer commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    pub vault: [u8; 20],
    pub code_hash: [u8; 32],
    pub key_id: [u8; 64],
    pub policy_commitment: [u8; 64],
}

// A message is a fixed-size value; boxing the larger variants would only add allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    Transfer {
        asset: Asset,
        recipient: [u8; 20],
        /// big-endian uint256
        amount: [u8; 32],
    },
    Cancel,
    Migrate {
        asset: Asset,
        destination: Destination,
    },
    Recover {
        asset: Asset,
        destination: Destination,
    },
}

/// The field tuple of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub schema_version: u16,
    pub authorization_version: u16,
    pub class: MessageClass,
    /// big-endian uint256 (EIP-155 chain id)
    pub chain_id: [u8; 32],
    pub vault: [u8; 20],
    pub policy_commitment: [u8; 64],
    pub nonce: u64,
    /// inclusive, seconds since the Unix epoch
    pub expires_at: u64,
    pub body: Body,
}

impl Message {
    pub const fn operation(&self) -> Operation {
        match self.body {
            Body::Transfer { .. } => Operation::Transfer,
            Body::Cancel => Operation::Cancel,
            Body::Migrate { .. } => Operation::Migrate,
            Body::Recover { .. } => Operation::Recover,
        }
    }
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|x| *x == 0)
}

fn check(ok: bool, e: Error) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(e) }
}

fn check_asset(a: &Asset) -> Result<(), Error> {
    match a.kind {
        AssetKind::Native => check(zero(&a.address), Error::AssetAddress),
        AssetKind::Token => check(!zero(&a.address), Error::AssetAddress),
    }
}

fn check_destination(d: &Destination, vault: &[u8; 20]) -> Result<(), Error> {
    check(
        !zero(&d.vault) && d.vault != *vault,
        Error::DestinationVault,
    )?;
    check(
        !zero(&d.code_hash) && d.code_hash != EMPTY_CODE_HASH,
        Error::DestinationCodeHash,
    )?;
    check(!zero(&d.key_id), Error::DestinationKeyId)?;
    check(
        !zero(&d.policy_commitment),
        Error::DestinationPolicyCommitment,
    )
}

fn check_header(m: &Message) -> Result<(), Error> {
    check(m.schema_version == SCHEMA_VERSION, Error::SchemaVersion)?;
    check(
        m.authorization_version == AUTHORIZATION_VERSION,
        Error::AuthorizationVersion,
    )?;
    check(m.operation().allowed_in(m.class), Error::Operation)?;
    check(!zero(&m.chain_id), Error::ChainId)?;
    check(!zero(&m.vault), Error::Vault)?;
    check(!zero(&m.policy_commitment), Error::PolicyCommitment)?;
    check(m.nonce <= NONCE_MAX, Error::Nonce)?;
    check(m.expires_at >= 1, Error::ExpiresAt)
}

fn check_body(m: &Message) -> Result<(), Error> {
    match &m.body {
        Body::Transfer {
            asset,
            recipient,
            amount,
        } => {
            check_asset(asset)?;
            check(!zero(recipient) && *recipient != m.vault, Error::Recipient)?;
            check(!zero(amount), Error::Amount)
        }
        Body::Cancel => Ok(()),
        Body::Migrate { asset, destination } | Body::Recover { asset, destination } => {
            check_asset(asset)?;
            check_destination(destination, &m.vault)
        }
    }
}

/// Check a field tuple: the operation against the class, then every field rule in layout order.
pub fn validate(m: &Message) -> Result<(), Error> {
    check(m.operation().allowed_in(m.class), Error::Operation)?;
    check_header(m)?;
    check_body(m)
}

/// The 371-byte message of a valid field tuple.
pub fn encode(m: &Message) -> Result<[u8; LENGTH], Error> {
    validate(m)?;
    let mut out = [0u8; LENGTH];
    out[0..32].copy_from_slice(&DOMAIN_TAG);
    out[32..34].copy_from_slice(&m.schema_version.to_be_bytes());
    out[34..36].copy_from_slice(&m.authorization_version.to_be_bytes());
    out[36] = m.class.code();
    out[37] = m.operation().code();
    out[38..70].copy_from_slice(&m.chain_id);
    out[70..90].copy_from_slice(&m.vault);
    out[90..154].copy_from_slice(&m.policy_commitment);
    out[154..162].copy_from_slice(&m.nonce.to_be_bytes());
    out[162..170].copy_from_slice(&m.expires_at.to_be_bytes());
    match &m.body {
        Body::Transfer {
            asset,
            recipient,
            amount,
        } => {
            out[170] = asset.kind.code();
            out[171..191].copy_from_slice(&asset.address);
            out[191..211].copy_from_slice(recipient);
            out[211..243].copy_from_slice(amount);
        }
        Body::Cancel => {}
        Body::Migrate { asset, destination } | Body::Recover { asset, destination } => {
            out[170] = asset.kind.code();
            out[171..191].copy_from_slice(&asset.address);
            out[191..211].copy_from_slice(&destination.vault);
            out[211..243].copy_from_slice(&destination.code_hash);
            out[243..307].copy_from_slice(&destination.key_id);
            out[307..371].copy_from_slice(&destination.policy_commitment);
        }
    }
    Ok(out)
}

fn read<const N: usize>(b: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[offset..offset + N]);
    out
}

fn read_asset(b: &[u8]) -> Result<Asset, Error> {
    let kind = AssetKind::from_code(b[170]).ok_or(Error::AssetKind)?;
    let asset = Asset {
        kind,
        address: read(b, 171),
    };
    check_asset(&asset)?;
    Ok(asset)
}

/// Strictly decode a message: length, every constant, every field rule, then every padding byte.
pub fn decode(b: &[u8]) -> Result<Message, Error> {
    check(b.len() == LENGTH, Error::Length)?;
    check(b[0..32] == DOMAIN_TAG, Error::DomainTag)?;
    let schema_version = u16::from_be_bytes(read(b, 32));
    check(schema_version == SCHEMA_VERSION, Error::SchemaVersion)?;
    let authorization_version = u16::from_be_bytes(read(b, 34));
    check(
        authorization_version == AUTHORIZATION_VERSION,
        Error::AuthorizationVersion,
    )?;
    let class = MessageClass::from_code(b[36]).ok_or(Error::MessageClass)?;
    let op = Operation::from_code(class, b[37]).ok_or(Error::Operation)?;
    let mut m = Message {
        schema_version,
        authorization_version,
        class,
        chain_id: read(b, 38),
        vault: read(b, 70),
        policy_commitment: read(b, 90),
        nonce: u64::from_be_bytes(read(b, 154)),
        expires_at: u64::from_be_bytes(read(b, 162)),
        body: Body::Cancel,
    };
    check_header(&m)?;
    let (body, end) = match op {
        Operation::Cancel => (Body::Cancel, BODY_OFFSET),
        Operation::Transfer => {
            let asset = read_asset(b)?;
            let recipient: [u8; 20] = read(b, 191);
            check(!zero(&recipient) && recipient != m.vault, Error::Recipient)?;
            let amount: [u8; 32] = read(b, 211);
            check(!zero(&amount), Error::Amount)?;
            (
                Body::Transfer {
                    asset,
                    recipient,
                    amount,
                },
                243,
            )
        }
        Operation::Migrate | Operation::Recover => {
            let asset = read_asset(b)?;
            let destination = Destination {
                vault: read(b, 191),
                code_hash: read(b, 211),
                key_id: read(b, 243),
                policy_commitment: read(b, 307),
            };
            check_destination(&destination, &m.vault)?;
            let body = if op == Operation::Migrate {
                Body::Migrate { asset, destination }
            } else {
                Body::Recover { asset, destination }
            };
            (body, LENGTH)
        }
    };
    check(zero(&b[end..]), Error::Padding)?;
    m.body = body;
    Ok(m)
}

// ------------------------------------------------------------------------------- text form

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    s.push_str("0x");
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

/// Decimal text of a big-endian unsigned integer.
fn decimal(be: &[u8]) -> String {
    let mut n = be.to_vec();
    let mut digits = Vec::new();
    while !zero(&n) {
        let mut rem = 0u16;
        for byte in n.iter_mut() {
            let cur = (rem << 8) | u16::from(*byte);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    digits.into_iter().map(char::from).collect()
}

fn is_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn is_hex(s: &str, width: usize) -> bool {
    s.len() == 2 + 2 * width
        && s.starts_with("0x")
        && s.bytes()
            .skip(2)
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A decimal string (already checked by `is_decimal`) as a big-endian uint256; None if it does not fit.
fn parse_u256(s: &str) -> Option<[u8; 32]> {
    let mut acc = [0u8; 32];
    for c in s.bytes() {
        let mut carry = u16::from(c - b'0');
        for byte in acc.iter_mut().rev() {
            let v = u16::from(*byte) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(acc)
}

fn parse_uint<const N: usize>(s: &str) -> Option<[u8; N]> {
    let wide = parse_u256(s)?;
    if !zero(&wide[..32 - N]) {
        return None;
    }
    Some(read(&wide, 32 - N))
}

fn parse_hex<const N: usize>(s: &str) -> [u8; N] {
    let digit = |c: u8| {
        if c.is_ascii_digit() {
            c - b'0'
        } else {
            c - b'a' + 10
        }
    };
    let raw = s.as_bytes();
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (digit(raw[2 + 2 * i]) << 4) | digit(raw[3 + 2 * i]);
    }
    out
}

fn members_of(op: Operation) -> &'static [&'static str] {
    const COMMON: [&str; 9] = [
        "schemaVersion",
        "authorizationVersion",
        "messageClass",
        "operation",
        "chainId",
        "vault",
        "policyCommitment",
        "nonce",
        "expiresAt",
    ];
    const TRANSFER: [&str; 13] = [
        "schemaVersion",
        "authorizationVersion",
        "messageClass",
        "operation",
        "chainId",
        "vault",
        "policyCommitment",
        "nonce",
        "expiresAt",
        "assetKind",
        "assetAddress",
        "recipient",
        "amount",
    ];
    const DESTINATION: [&str; 15] = [
        "schemaVersion",
        "authorizationVersion",
        "messageClass",
        "operation",
        "chainId",
        "vault",
        "policyCommitment",
        "nonce",
        "expiresAt",
        "assetKind",
        "assetAddress",
        "destinationVault",
        "destinationCodeHash",
        "destinationKeyId",
        "destinationPolicyCommitment",
    ];
    match op {
        Operation::Cancel => &COMMON,
        Operation::Transfer => &TRANSFER,
        Operation::Migrate | Operation::Recover => &DESTINATION,
    }
}

/// The canonical text form: members sorted by name, every value a string, no whitespace.
pub fn to_text(m: &Message) -> Result<String, Error> {
    validate(m)?;
    let mut members: Vec<(&str, String)> = vec![
        ("schemaVersion", m.schema_version.to_string()),
        ("authorizationVersion", m.authorization_version.to_string()),
        ("messageClass", m.class.name().to_string()),
        ("operation", m.operation().name().to_string()),
        ("chainId", decimal(&m.chain_id)),
        ("vault", hex(&m.vault)),
        ("policyCommitment", hex(&m.policy_commitment)),
        ("nonce", m.nonce.to_string()),
        ("expiresAt", m.expires_at.to_string()),
    ];
    let asset = |members: &mut Vec<(&str, String)>, a: &Asset| {
        members.push(("assetKind", a.kind.name().to_string()));
        members.push(("assetAddress", hex(&a.address)));
    };
    match &m.body {
        Body::Transfer {
            asset: a,
            recipient,
            amount,
        } => {
            asset(&mut members, a);
            members.push(("recipient", hex(recipient)));
            members.push(("amount", decimal(amount)));
        }
        Body::Cancel => {}
        Body::Migrate {
            asset: a,
            destination: d,
        }
        | Body::Recover {
            asset: a,
            destination: d,
        } => {
            asset(&mut members, a);
            members.push(("destinationVault", hex(&d.vault)));
            members.push(("destinationCodeHash", hex(&d.code_hash)));
            members.push(("destinationKeyId", hex(&d.key_id)));
            members.push(("destinationPolicyCommitment", hex(&d.policy_commitment)));
        }
    }
    members.sort_by(|a, b| a.0.cmp(b.0));
    let inner: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":\"{v}\""))
        .collect();
    Ok(format!("{{{}}}", inner.join(",")))
}

fn quoted(raw: &[u8], i: usize, allowed: fn(u8) -> bool) -> Result<(&str, usize), Error> {
    check(raw.get(i) == Some(&b'"'), Error::TextSyntax)?;
    let mut j = i + 1;
    while j < raw.len() && allowed(raw[j]) {
        j += 1;
    }
    check(j > i + 1 && raw.get(j) == Some(&b'"'), Error::TextSyntax)?;
    let s = std::str::from_utf8(&raw[i + 1..j]).map_err(|_| Error::TextSyntax)?;
    Ok((s, j + 1))
}

fn key_byte(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn value_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The text-form grammar: '{' member *(',' member) '}', member = key ':' value, both quoted.
fn parse_members(raw: &[u8]) -> Result<Vec<(&str, &str)>, Error> {
    check(raw.first() == Some(&b'{'), Error::TextSyntax)?;
    let mut pairs = Vec::new();
    let mut i = 1;
    loop {
        let (key, j) = quoted(raw, i, key_byte)?;
        check(raw.get(j) == Some(&b':'), Error::TextSyntax)?;
        let (value, k) = quoted(raw, j + 1, value_byte)?;
        pairs.push((key, value));
        match raw.get(k) {
            Some(b',') => i = k + 1,
            Some(b'}') => {
                i = k + 1;
                break;
            }
            _ => return Err(Error::TextSyntax),
        }
    }
    check(i == raw.len(), Error::TextSyntax)?;
    Ok(pairs)
}

const DECIMAL_MEMBERS: [&str; 6] = [
    "schemaVersion",
    "authorizationVersion",
    "chainId",
    "nonce",
    "expiresAt",
    "amount",
];

fn hex_width(name: &str) -> Option<usize> {
    match name {
        "vault" | "assetAddress" | "recipient" | "destinationVault" => Some(20),
        "destinationCodeHash" => Some(32),
        "policyCommitment" | "destinationKeyId" | "destinationPolicyCommitment" => Some(64),
        _ => None,
    }
}

/// Read the canonical text form. Order: length, grammar, member order, class, operation, member
/// set, the syntax of every value, then the field rules in layout order.
pub fn from_text(raw: &[u8]) -> Result<Message, Error> {
    check(raw.len() <= TEXT_MAX_LENGTH, Error::TextLength)?;
    let pairs = parse_members(raw)?;
    check(pairs.windows(2).all(|w| w[0].0 < w[1].0), Error::TextOrder)?;
    let get = |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let class = MessageClass::from_name(get("messageClass").ok_or(Error::Members)?)
        .ok_or(Error::MessageClass)?;
    let op = Operation::from_name(class, get("operation").ok_or(Error::Members)?)
        .ok_or(Error::Operation)?;
    let names = members_of(op);
    check(
        pairs.len() == names.len() && pairs.iter().all(|(k, _)| names.contains(k)),
        Error::Members,
    )?;
    // Every member is present from here on.
    let v = |name: &str| get(name).unwrap_or_default();
    for name in names {
        if DECIMAL_MEMBERS.contains(name) {
            check(is_decimal(v(name)), Error::TextDecimal)?;
        } else if let Some(w) = hex_width(name) {
            check(is_hex(v(name), w), Error::TextHex)?;
        }
    }
    // Each field's range and rule are checked together, field by field, in layout order.
    let schema_version = parse_uint::<2>(v("schemaVersion"))
        .map(u16::from_be_bytes)
        .ok_or(Error::SchemaVersion)?;
    check(schema_version == SCHEMA_VERSION, Error::SchemaVersion)?;
    let authorization_version = parse_uint::<2>(v("authorizationVersion"))
        .map(u16::from_be_bytes)
        .ok_or(Error::AuthorizationVersion)?;
    check(
        authorization_version == AUTHORIZATION_VERSION,
        Error::AuthorizationVersion,
    )?;
    let chain_id = parse_u256(v("chainId")).ok_or(Error::ChainId)?;
    check(!zero(&chain_id), Error::ChainId)?;
    let vault: [u8; 20] = parse_hex(v("vault"));
    check(!zero(&vault), Error::Vault)?;
    let policy_commitment: [u8; 64] = parse_hex(v("policyCommitment"));
    check(!zero(&policy_commitment), Error::PolicyCommitment)?;
    let nonce = parse_uint::<8>(v("nonce"))
        .map(u64::from_be_bytes)
        .ok_or(Error::Nonce)?;
    check(nonce <= NONCE_MAX, Error::Nonce)?;
    let expires_at = parse_uint::<8>(v("expiresAt"))
        .map(u64::from_be_bytes)
        .ok_or(Error::ExpiresAt)?;
    check(expires_at >= 1, Error::ExpiresAt)?;
    let asset = || -> Result<Asset, Error> {
        let a = Asset {
            kind: AssetKind::from_name(v("assetKind")).ok_or(Error::AssetKind)?,
            address: parse_hex(v("assetAddress")),
        };
        check_asset(&a)?;
        Ok(a)
    };
    let body = match op {
        Operation::Cancel => Body::Cancel,
        Operation::Transfer => {
            let asset = asset()?;
            let recipient: [u8; 20] = parse_hex(v("recipient"));
            check(!zero(&recipient) && recipient != vault, Error::Recipient)?;
            let amount = parse_u256(v("amount")).ok_or(Error::Amount)?;
            check(!zero(&amount), Error::Amount)?;
            Body::Transfer {
                asset,
                recipient,
                amount,
            }
        }
        Operation::Migrate | Operation::Recover => {
            let asset = asset()?;
            let destination = Destination {
                vault: parse_hex(v("destinationVault")),
                code_hash: parse_hex(v("destinationCodeHash")),
                key_id: parse_hex(v("destinationKeyId")),
                policy_commitment: parse_hex(v("destinationPolicyCommitment")),
            };
            check_destination(&destination, &vault)?;
            if op == Operation::Migrate {
                Body::Migrate { asset, destination }
            } else {
                Body::Recover { asset, destination }
            }
        }
    };
    let m = Message {
        schema_version,
        authorization_version,
        class,
        chain_id,
        vault,
        policy_commitment,
        nonce,
        expires_at,
        body,
    };
    validate(&m)?;
    Ok(m)
}

// --------------------------------------------------------------- commitments, signing inputs

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Shake256::default();
    for p in parts {
        Update::update(&mut h, p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    out
}

/// SHA-512(POLICY_TAG || 0x00 || descriptor): the commitment to a policy descriptor's exact bytes.
pub fn policy_commitment(descriptor: &[u8]) -> [u8; 64] {
    sha512(&[POLICY_TAG, &[0], descriptor])
}

/// SHA-512(MESSAGE_TAG || 0x00 || message): the identifier of a valid message, for evidence and logs.
pub fn authorization_id(message: &[u8]) -> Result<[u8; 64], Error> {
    decode(message)?;
    Ok(sha512(&[MESSAGE_TAG, &[0], message]))
}

/// FIPS 204 Algorithm 2 line 10: M' = 0x00 || len(ctx) || ctx || message, with the context of the
/// message's class (the caller never supplies the context).
pub fn message_prime(message: &[u8]) -> Result<Vec<u8>, Error> {
    let ctx = decode(message)?.class.context();
    let len = u8::try_from(ctx.len()).map_err(|_| Error::MessageClass)?;
    let mut out = Vec::with_capacity(2 + ctx.len() + message.len());
    out.extend_from_slice(&[0, len]);
    out.extend_from_slice(ctx);
    out.extend_from_slice(message);
    Ok(out)
}

/// tr = SHAKE256(pk, 64 bytes) of an ML-DSA-65 public key (FIPS 204 Algorithm 6 line 9).
pub fn key_identity(public_key: &[u8]) -> Result<[u8; 64], Error> {
    check(
        public_key.len() == ML_DSA_65_PUBLIC_KEY_LENGTH,
        Error::KeyLength,
    )?;
    Ok(shake256_64(&[public_key]))
}

/// FIPS 204 Algorithm 7 line 6: mu = SHAKE256(tr || M', 64 bytes) for the signer's key identity tr.
pub fn mu(tr: &[u8], message: &[u8]) -> Result<[u8; 64], Error> {
    check(tr.len() == 64, Error::KeyIdentity)?;
    let mp = message_prime(message)?;
    Ok(shake256_64(&[tr, &mp]))
}

/// Every byte range of a message of this operation: the domain tag, the fields, then the padding.
pub fn layout(op: Operation) -> Vec<(&'static str, usize, usize)> {
    let mut v = vec![
        ("domain_tag", 0, 32),
        ("schema_version", 32, 2),
        ("authorization_version", 34, 2),
        ("message_class", 36, 1),
        ("operation", 37, 1),
        ("chain_id", 38, 32),
        ("vault", 70, 20),
        ("policy_commitment", 90, 64),
        ("nonce", 154, 8),
        ("expires_at", 162, 8),
    ];
    match op {
        Operation::Cancel => v.push(("padding", 170, 201)),
        Operation::Transfer => v.extend([
            ("asset_kind", 170, 1),
            ("asset_address", 171, 20),
            ("recipient", 191, 20),
            ("amount", 211, 32),
            ("padding", 243, 128),
        ]),
        Operation::Migrate | Operation::Recover => v.extend([
            ("asset_kind", 170, 1),
            ("asset_address", 171, 20),
            ("destination_vault", 191, 20),
            ("destination_code_hash", 211, 32),
            ("destination_key_id", 243, 64),
            ("destination_policy_commitment", 307, 64),
        ]),
    }
    v
}

/// Lower-case hexadecimal without a prefix (for tests and tools).
pub fn hex_plain(bytes: &[u8]) -> String {
    hex(bytes)[2..].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        assert_eq!(&DOMAIN_TAG[..30], PROFILE.as_bytes());
        assert_eq!(&DOMAIN_TAG[30..], &[0, 0]);
        assert_eq!(
            hex_plain(&EMPTY_CODE_HASH),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        for c in MessageClass::ALL {
            assert!(c.context().len() <= 255);
            assert_eq!(MessageClass::from_code(c.code()), Some(c));
            assert_eq!(MessageClass::from_name(c.name()), Some(c));
        }
        assert_eq!(MessageClass::from_code(0), None);
        assert_eq!(Operation::from_code(MessageClass::Migration, 3), None);
        assert_eq!(
            Operation::from_name(MessageClass::Authorization, "MIGRATE"),
            None
        );
    }

    #[test]
    fn decimal_conversions() {
        let max = [0xffu8; 32];
        let max_text = decimal(&max);
        assert_eq!(max_text.len(), 78);
        assert_eq!(parse_u256(&max_text), Some(max));
        assert_eq!(
            parse_u256(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            ),
            None
        );
        assert_eq!(decimal(&[0u8; 32]), "0");
        assert_eq!(parse_uint::<8>("18446744073709551615"), Some([0xff; 8]));
        assert_eq!(parse_uint::<8>("18446744073709551616"), None);
        assert_eq!(parse_uint::<2>("65536"), None);
        assert!(is_decimal("0") && is_decimal("10") && !is_decimal("01") && !is_decimal(""));
        assert!(is_hex("0x0a", 1) && !is_hex("0x0A", 1) && !is_hex("0X0a", 1) && !is_hex("0x0", 1));
    }

    #[test]
    fn signing_inputs_refuse_bad_lengths() {
        assert_eq!(key_identity(&[0u8; 1951]), Err(Error::KeyLength));
        assert_eq!(mu(&[0u8; 63], &[0u8; LENGTH]), Err(Error::KeyIdentity));
        assert_eq!(message_prime(&[0u8; LENGTH]), Err(Error::DomainTag));
    }
}
