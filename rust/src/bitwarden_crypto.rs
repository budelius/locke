//! Bitwarden symmetric encryption: legacy type 2 and V2 (type 7) keys.
//!
//! V1 accounts use a 64-byte AES-256-CBC + HMAC-SHA256 user key and
//! `2.iv|ct|mac` strings. V2 accounts use an XAES-256-GCM (current clients) or
//! XChaCha20-Poly1305 (earlier V2) COSE key and `7.<base64 COSE_Encrypt0>`
//! strings. In both, the token response `Key` is a type 2 string under the
//! stretched master key; it unwraps to 64 bytes (V1) or a COSE_Key padded to
//! more than 64 bytes (V2).
//!
//! Current clients may store a whole item as a sealed blob in `cipher.data`:
//! a DataEnvelope (AES-256-GCM COSE_Encrypt0 of padded CBOR) whose
//! content-encryption key is wrapped by the item key; see [`open_cipher_blob`].
//!
//! Mirrors `python/locke/bitwarden_crypto.py` and bitwarden/sdk-internal
//! (`bitwarden-crypto`, `bitwarden-vault`). COSE needs a small CBOR subset,
//! and XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>) is built from AES and
//! AES-GCM; both are implemented here.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyIvInit};
use aes_gcm::{Aes256Gcm, Nonce as GcmNonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const ENC_TYPE_AES_CBC_HMAC: u32 = 2;
pub const ENC_TYPE_COSE_ENCRYPT0: u32 = 7;
pub const COSE_ALG_A256GCM: i64 = 3;
pub const COSE_ALG_XCHACHA20_POLY1305: i64 = -70000;
pub const COSE_ALG_XAES_256_GCM: i64 = -70010;
pub const CONTENT_TYPE_PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
pub const CONTENT_TYPE_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
pub const CONTENT_TYPE_PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
pub const DATA_ENVELOPE_VAULT_ITEM: i64 = 1;
pub const COAP_COSE_KEY: i64 = 101;
pub const COAP_OCTET_STREAM: i64 = 42;

const HDR_ALG: i64 = 1;
const HDR_CONTENT_TYPE: i64 = 3;
const HDR_KID: i64 = 4;
const HDR_IV: i64 = 5;
const KEY_KTY: i64 = 1;
const KEY_KID: i64 = 2;
const KEY_ALG: i64 = 3;
const KEY_OPS: i64 = 4;
const KEY_K: i64 = -1;
const TEXT_PAD_BLOCK: usize = 32;
const LEGACY_KEY_LEN: usize = 64;
const COSE_ENCRYPT0_TAG: u64 = 16;
const DATA_ENVELOPE_PAD: usize = 64;
const HDR_SAFE_CONTENT_NAMESPACE: i64 = -80001;
const HDR_SAFE_OBJECT_NAMESPACE: i64 = -80002;
const SAFE_OBJECT_DATA_ENVELOPE: i64 = 2;
const CIPHER_BLOB_FORMAT_VERSION: u64 = 1;

/// Errors from Bitwarden crypto. `Unsupported` marks formats locke does not
/// implement (as opposed to malformed or unauthentic data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BwError {
    Unsupported(String),
    Invalid(String),
}

impl std::fmt::Display for BwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BwError::Unsupported(m) => write!(f, "unsupported: {m}"),
            BwError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for BwError {}

fn invalid<T>(msg: impl Into<String>) -> Result<T, BwError> {
    Err(BwError::Invalid(msg.into()))
}

/// A Bitwarden user or item key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymmetricKey {
    /// V1: AES-256-CBC key + HMAC-SHA256 key (`2.` strings).
    Legacy { enc_key: Vec<u8>, mac_key: Vec<u8> },
    /// V2: XChaCha20-Poly1305 COSE key (`7.` strings).
    XChaCha20Poly1305 { key: Vec<u8>, key_id: Vec<u8> },
    /// V2: XAES-256-GCM COSE key (`7.` strings), what current clients create.
    XAes256Gcm { key: Vec<u8>, key_id: Vec<u8> },
    /// AES-256-GCM COSE key: the content-encryption key of a DataEnvelope.
    Aes256Gcm { key: Vec<u8>, key_id: Vec<u8> },
}

impl SymmetricKey {
    /// `(COSE algorithm, key, key id, nonce length)` for a COSE key; `None` for a legacy key.
    fn cose(&self) -> Option<(i64, &[u8], &[u8], usize)> {
        match self {
            SymmetricKey::Legacy { .. } => None,
            SymmetricKey::XChaCha20Poly1305 { key, key_id } => Some((COSE_ALG_XCHACHA20_POLY1305, key, key_id, 24)),
            SymmetricKey::XAes256Gcm { key, key_id } => Some((COSE_ALG_XAES_256_GCM, key, key_id, 24)),
            SymmetricKey::Aes256Gcm { key, key_id } => Some((COSE_ALG_A256GCM, key, key_id, 12)),
        }
    }

    fn from_cose(alg: i64, key: Vec<u8>, key_id: Vec<u8>) -> Option<SymmetricKey> {
        match alg {
            COSE_ALG_XCHACHA20_POLY1305 => Some(SymmetricKey::XChaCha20Poly1305 { key, key_id }),
            COSE_ALG_XAES_256_GCM => Some(SymmetricKey::XAes256Gcm { key, key_id }),
            COSE_ALG_A256GCM => Some(SymmetricKey::Aes256Gcm { key, key_id }),
            _ => None,
        }
    }
}

fn is_supported_alg(alg: i64) -> bool {
    matches!(alg, COSE_ALG_XCHACHA20_POLY1305 | COSE_ALG_XAES_256_GCM | COSE_ALG_A256GCM)
}

// --- minimal CBOR (RFC 8949) --------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    /// Map entries in encoding order.
    Map(Vec<(Cbor, Cbor)>),
    Tag(u64, Box<Cbor>),
    Simple(u8),
    /// A float, stored as `f64::to_bits` so `Cbor` stays `Eq`.
    Float(u64),
}

impl Cbor {
    fn map_get(&self, key: i64) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == Cbor::Int(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        out.push(m | value as u8);
    } else if value < 0x100 {
        out.extend([m | 24, value as u8]);
    } else if value < 0x10000 {
        out.push(m | 25);
        out.extend((value as u16).to_be_bytes());
    } else if value < 0x1_0000_0000 {
        out.push(m | 26);
        out.extend((value as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(value.to_be_bytes());
    }
}

pub fn cbor_encode(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, value);
    out
}

fn encode_into(out: &mut Vec<u8>, value: &Cbor) {
    match value {
        Cbor::Int(i) if *i >= 0 => cbor_head(out, 0, *i as u64),
        Cbor::Int(i) => cbor_head(out, 1, (-1 - *i) as u64),
        Cbor::Bytes(b) => {
            cbor_head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Cbor::Text(t) => {
            cbor_head(out, 3, t.len() as u64);
            out.extend(t.as_bytes());
        }
        Cbor::Array(items) => {
            cbor_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(out, item);
            }
        }
        Cbor::Map(entries) => {
            cbor_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(out, k);
                encode_into(out, v);
            }
        }
        Cbor::Tag(tag, inner) => {
            cbor_head(out, 6, *tag);
            encode_into(out, inner);
        }
        Cbor::Simple(s) => out.push(0xe0 | s),
        Cbor::Float(bits) => {
            out.push(0xfb);
            out.extend(bits.to_be_bytes());
        }
    }
}

pub fn cbor_decode(data: &[u8]) -> Result<Cbor, BwError> {
    let (value, end) = cbor_item(data, 0)?;
    if end != data.len() {
        return invalid("trailing bytes after CBOR item");
    }
    Ok(value)
}

fn take(data: &[u8], pos: usize, len: usize) -> Result<&[u8], BwError> {
    data.get(pos..pos.checked_add(len).ok_or(BwError::Invalid("truncated CBOR".into()))?)
        .ok_or(BwError::Invalid("truncated CBOR".into()))
}

fn cbor_item(data: &[u8], pos: usize) -> Result<(Cbor, usize), BwError> {
    let initial = *data.get(pos).ok_or(BwError::Invalid("truncated CBOR".into()))?;
    let (major, info) = (initial >> 5, initial & 0x1f);
    let mut pos = pos + 1;
    let arg: u64 = match info {
        0..=23 => info as u64,
        24..=27 => {
            let size = 1usize << (info - 24);
            let raw = take(data, pos, size)?;
            pos += size;
            raw.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
        }
        _ => return invalid("unsupported CBOR encoding (indefinite length or float)"),
    };
    let int = |v: u64| i64::try_from(v).map_err(|_| BwError::Invalid("CBOR integer too large".into()));
    Ok(match major {
        0 => (Cbor::Int(int(arg)?), pos),
        1 => (Cbor::Int(-1 - int(arg)?), pos),
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| BwError::Invalid("CBOR length".into()))?;
            let raw = take(data, pos, len)?.to_vec();
            let value = if major == 2 {
                Cbor::Bytes(raw)
            } else {
                Cbor::Text(String::from_utf8(raw).map_err(|_| BwError::Invalid("CBOR text is not UTF-8".into()))?)
            };
            (value, pos + len)
        }
        4 => {
            let mut items = Vec::new();
            for _ in 0..arg {
                let (item, next) = cbor_item(data, pos)?;
                items.push(item);
                pos = next;
            }
            (Cbor::Array(items), pos)
        }
        5 => {
            let mut entries = Vec::new();
            for _ in 0..arg {
                let (k, after_key) = cbor_item(data, pos)?;
                let (v, after_value) = cbor_item(data, after_key)?;
                entries.push((k, v));
                pos = after_value;
            }
            (Cbor::Map(entries), pos)
        }
        6 => {
            let (inner, next) = cbor_item(data, pos)?;
            (Cbor::Tag(arg, Box::new(inner)), next)
        }
        7 if info < 24 && (20..=23).contains(&arg) => (Cbor::Simple(arg as u8), pos),
        7 if info == 25 => (Cbor::Float(half_to_f64(arg as u16).to_bits()), pos),
        7 if info == 26 => (Cbor::Float((f32::from_bits(arg as u32) as f64).to_bits()), pos),
        7 if info == 27 => (Cbor::Float(arg), pos),
        _ => return invalid("unsupported CBOR simple value"),
    })
}

fn half_to_f64(h: u16) -> f64 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = ((h >> 10) & 0x1f) as i32;
    let frac = (h & 0x3ff) as f64;
    match exp {
        0 => sign * frac * 2f64.powi(-24),
        31 if frac == 0.0 => sign * f64::INFINITY,
        31 => f64::NAN,
        _ => sign * (1.0 + frac / 1024.0) * 2f64.powi(exp - 15),
    }
}

/// Convert decoded CBOR to JSON (maps need text or integer keys).
pub fn cbor_to_json(value: &Cbor) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Cbor::Int(i) => Value::from(*i),
        Cbor::Bytes(b) => Value::from(BASE64.encode(b)),
        Cbor::Text(t) => Value::from(t.clone()),
        Cbor::Array(items) => Value::Array(items.iter().map(cbor_to_json).collect()),
        Cbor::Map(entries) => Value::Object(
            entries
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        Cbor::Text(t) => t.clone(),
                        Cbor::Int(i) => i.to_string(),
                        other => format!("{other:?}"),
                    };
                    (key, cbor_to_json(v))
                })
                .collect(),
        ),
        Cbor::Tag(_, inner) => cbor_to_json(inner),
        Cbor::Simple(20) => Value::Bool(false),
        Cbor::Simple(21) => Value::Bool(true),
        Cbor::Simple(_) => Value::Null,
        Cbor::Float(bits) => serde_json::Number::from_f64(f64::from_bits(*bits))
            .map(Value::Number)
            .unwrap_or(Value::Null),
    }
}

/// Inverse of [`cbor_to_json`] for JSON values (used for tests).
pub fn json_to_cbor(value: &serde_json::Value) -> Cbor {
    use serde_json::Value;
    match value {
        Value::Null => Cbor::Simple(22),
        Value::Bool(b) => Cbor::Simple(if *b { 21 } else { 20 }),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Cbor::Int(i),
            None => Cbor::Float(n.as_f64().unwrap_or(0.0).to_bits()),
        },
        Value::String(s) => Cbor::Text(s.clone()),
        Value::Array(items) => Cbor::Array(items.iter().map(json_to_cbor).collect()),
        Value::Object(map) => Cbor::Map(
            map.iter()
                .map(|(k, v)| (Cbor::Text(k.clone()), json_to_cbor(v)))
                .collect(),
        ),
    }
}

// --- padding, keys ---------------------------------------------------------------

fn pad(mut data: Vec<u8>, min_length: usize) -> Result<Vec<u8>, BwError> {
    let n = min_length.saturating_sub(data.len()).max(1);
    if n > 255 {
        return invalid("padding longer than 255 bytes");
    }
    data.resize(data.len() + n, n as u8);
    Ok(data)
}

fn unpad(data: &[u8]) -> Result<&[u8], BwError> {
    let n = *data.last().ok_or(BwError::Invalid("invalid padding".into()))? as usize;
    if n == 0 || n > data.len() {
        return invalid("invalid padding");
    }
    Ok(&data[..data.len() - n])
}

/// Decode a serialized COSE_Key into a symmetric key.
pub fn parse_cose_key(data: &[u8]) -> Result<SymmetricKey, BwError> {
    let key = cbor_decode(data)?;
    if !matches!(key, Cbor::Map(_)) {
        return invalid("COSE key is not a CBOR map");
    }
    let k = key
        .map_get(KEY_K)
        .and_then(Cbor::as_bytes)
        .ok_or(BwError::Invalid("COSE key has no key material".into()))?;
    let alg = match key.map_get(KEY_ALG) {
        Some(Cbor::Int(alg)) if is_supported_alg(*alg) => *alg,
        other => return Err(BwError::Unsupported(format!("COSE key algorithm {other:?}"))),
    };
    let kid = key.map_get(KEY_KID).and_then(Cbor::as_bytes);
    match kid {
        Some(kid) if k.len() == 32 && kid.len() == 16 => {
            Ok(SymmetricKey::from_cose(alg, k.to_vec(), kid.to_vec()).expect("supported algorithm"))
        }
        _ => invalid(format!("invalid COSE key for algorithm {alg}")),
    }
}

/// Decode a key in Bitwarden's "legacy key bytes" form (64 bytes or padded COSE).
pub fn parse_key_bytes(raw: &[u8]) -> Result<SymmetricKey, BwError> {
    match raw.len() {
        LEGACY_KEY_LEN => Ok(SymmetricKey::Legacy {
            enc_key: raw[..32].to_vec(),
            mac_key: raw[32..].to_vec(),
        }),
        32 => Err(BwError::Unsupported("AES-256-CBC keys without HMAC".into())),
        n if n > LEGACY_KEY_LEN => parse_cose_key(unpad(raw)?),
        n => invalid(format!("invalid symmetric key length {n}")),
    }
}

/// Inverse of [`parse_key_bytes`].
pub fn encode_key_bytes(key: &SymmetricKey) -> Vec<u8> {
    match key {
        SymmetricKey::Legacy { enc_key, mac_key } => [enc_key.as_slice(), mac_key].concat(),
        cose_key => {
            let (alg, key, key_id, _) = cose_key.cose().expect("COSE key");
            let cose = cbor_encode(&Cbor::Map(vec![
                (Cbor::Int(KEY_KTY), Cbor::Int(4)),
                (Cbor::Int(KEY_KID), Cbor::Bytes(key_id.to_vec())),
                (Cbor::Int(KEY_ALG), Cbor::Int(alg)),
                (
                    Cbor::Int(KEY_OPS),
                    Cbor::Array(vec![Cbor::Int(3), Cbor::Int(4), Cbor::Int(5), Cbor::Int(6)]),
                ),
                (Cbor::Int(KEY_K), Cbor::Bytes(key.to_vec())),
            ]));
            pad(cose, LEGACY_KEY_LEN + 1).expect("COSE key padding is below 255 bytes")
        }
    }
}

// --- XAES-256-GCM and AES-256-GCM --------------------------------------------------

fn xaes_derive(key: &[u8], nonce: &[u8]) -> Result<Vec<u8>, BwError> {
    if key.len() != 32 || nonce.len() != 24 {
        return invalid("XAES-256-GCM needs a 32-byte key and 24-byte nonce");
    }
    // Single AES block operations for the CMAC subkey and the SP 800-108r1 KDF.
    let aes = <aes::Aes256 as aes::cipher::KeyInit>::new_from_slice(key).map_err(|_| BwError::Invalid("bad key".into()))?;
    let encrypt = |input: [u8; 16]| {
        let mut block = aes::Block::from(input);
        aes.encrypt_block(&mut block);
        <[u8; 16]>::from(block)
    };
    let l = u128::from_be_bytes(encrypt([0u8; 16]));
    let mut k1 = l << 1;
    if l >> 127 == 1 {
        k1 ^= 0x87;
    }
    let mut derived = Vec::with_capacity(32);
    for counter in [1u8, 2u8] {
        let mut m = [0u8; 16];
        m[..4].copy_from_slice(&[0, counter, 0x58, 0]);
        m[4..].copy_from_slice(&nonce[..12]);
        let m = (u128::from_be_bytes(m) ^ k1).to_be_bytes();
        derived.extend(encrypt(m));
    }
    Ok(derived)
}

fn aes_gcm(key: &[u8], nonce: &[u8], data: &[u8], aad: &[u8], encrypt: bool) -> Result<Vec<u8>, BwError> {
    if key.len() != 32 || nonce.len() != 12 {
        return invalid("AES-256-GCM needs a 32-byte key and 12-byte nonce");
    }
    let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key).map_err(|_| BwError::Invalid("bad key".into()))?;
    let payload = Payload { msg: data, aad };
    if encrypt {
        aes_gcm::aead::Aead::encrypt(&cipher, GcmNonce::from_slice(nonce), payload)
            .map_err(|_| BwError::Invalid("encryption failed".into()))
    } else {
        aes_gcm::aead::Aead::decrypt(&cipher, GcmNonce::from_slice(nonce), payload)
            .map_err(|_| BwError::Invalid("AES-GCM authentication failed".into()))
    }
}

pub fn xaes256gcm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, BwError> {
    aes_gcm(&xaes_derive(key, nonce)?, &nonce[12..], plaintext, aad, true)
}

pub fn xaes256gcm_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, BwError> {
    aes_gcm(&xaes_derive(key, nonce)?, &nonce[12..], ciphertext, aad, false)
}

fn aead(key: &SymmetricKey, nonce: &[u8], data: &[u8], aad: &[u8], encrypt: bool) -> Result<Vec<u8>, BwError> {
    match (key, encrypt) {
        (SymmetricKey::XChaCha20Poly1305 { key, .. }, true) => xchacha20poly1305_encrypt(key, nonce, data, aad),
        (SymmetricKey::XChaCha20Poly1305 { key, .. }, false) => xchacha20poly1305_decrypt(key, nonce, data, aad),
        (SymmetricKey::XAes256Gcm { key, .. }, true) => xaes256gcm_encrypt(key, nonce, data, aad),
        (SymmetricKey::XAes256Gcm { key, .. }, false) => xaes256gcm_decrypt(key, nonce, data, aad),
        (SymmetricKey::Aes256Gcm { key, .. }, _) => aes_gcm(key, nonce, data, aad, encrypt),
        (SymmetricKey::Legacy { .. }, _) => Err(BwError::Unsupported("COSE data with a legacy key".into())),
    }
}

// --- XChaCha20-Poly1305 ----------------------------------------------------------

pub fn xchacha20poly1305_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, BwError> {
    if key.len() != 32 || nonce.len() != 24 {
        return invalid("XChaCha20-Poly1305 needs a 32-byte key and 24-byte nonce");
    }
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| BwError::Invalid("bad key".into()))?
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| BwError::Invalid("encryption failed".into()))
}

pub fn xchacha20poly1305_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, BwError> {
    if key.len() != 32 || nonce.len() != 24 {
        return invalid("XChaCha20-Poly1305 needs a 32-byte key and 24-byte nonce");
    }
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| BwError::Invalid("bad key".into()))?
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| BwError::Invalid("XChaCha20-Poly1305 authentication failed".into()))
}

// --- COSE_Encrypt0 --------------------------------------------------------------

fn enc_structure(protected: &[u8]) -> Vec<u8> {
    cbor_encode(&Cbor::Array(vec![
        Cbor::Text("Encrypt0".into()),
        Cbor::Bytes(protected.to_vec()),
        Cbor::Bytes(Vec::new()),
    ]))
}

/// Authenticate and decrypt a COSE_Encrypt0 message without unpadding; returns
/// the plaintext and the protected header. The protected algorithm must be
/// exactly the key's, and the key id must match.
fn open_cose_encrypt0(data: &[u8], key: &SymmetricKey) -> Result<(Vec<u8>, Cbor), BwError> {
    let Some((key_alg, _, key_id, nonce_len)) = key.cose() else {
        return Err(BwError::Unsupported("type 7 data with a legacy key".into()));
    };
    let mut message = cbor_decode(data)?;
    if let Cbor::Tag(tag, inner) = message {
        if tag != COSE_ENCRYPT0_TAG {
            return invalid(format!("unexpected CBOR tag {tag}"));
        }
        message = *inner;
    }
    let (protected_bytes, unprotected, ciphertext) = match message {
        Cbor::Array(items) if items.len() == 3 => match <[Cbor; 3]>::try_from(items) {
            Ok([Cbor::Bytes(p), u @ Cbor::Map(_), Cbor::Bytes(c)]) => (p, u, c),
            _ => return invalid("malformed COSE_Encrypt0"),
        },
        _ => return invalid("COSE_Encrypt0 must be a 3-element array"),
    };
    let protected = if protected_bytes.is_empty() {
        Cbor::Map(Vec::new())
    } else {
        cbor_decode(&protected_bytes)?
    };
    match protected.map_get(HDR_ALG) {
        None => return invalid("COSE_Encrypt0 has no algorithm"),
        Some(Cbor::Int(alg)) if *alg == key_alg => {}
        Some(Cbor::Int(alg)) if is_supported_alg(*alg) => {
            return invalid(format!("COSE algorithm {alg} does not match the key ({key_alg})"))
        }
        Some(other) => return Err(BwError::Unsupported(format!("COSE algorithm {other:?}"))),
    }
    if protected.map_get(HDR_KID).and_then(Cbor::as_bytes) != Some(key_id) {
        return invalid("COSE key id does not match the key");
    }
    let nonce = unprotected
        .map_get(HDR_IV)
        .and_then(Cbor::as_bytes)
        .filter(|n| n.len() == nonce_len)
        .ok_or(BwError::Invalid(format!("COSE_Encrypt0 has no {nonce_len}-byte nonce")))?;
    let plaintext = aead(key, nonce, &ciphertext, &enc_structure(&protected_bytes), false)?;
    Ok((plaintext, protected))
}

/// Decrypt a COSE_Encrypt0 message; returns plaintext and content type.
pub fn decrypt_cose_encrypt0(data: &[u8], key: &SymmetricKey) -> Result<(Vec<u8>, Cbor), BwError> {
    let (mut plaintext, protected) = open_cose_encrypt0(data, key)?;
    let content_type = protected
        .map_get(HDR_CONTENT_TYPE)
        .cloned()
        .ok_or(BwError::Invalid("COSE_Encrypt0 has no content type".into()))?;
    if content_type == Cbor::Text(CONTENT_TYPE_PADDED_UTF8.into()) {
        plaintext = unpad(&plaintext)?.to_vec();
    }
    Ok((plaintext, content_type))
}

/// Build a COSE_Encrypt0 message; `plaintext` must already be padded.
pub fn encrypt_cose_encrypt0(
    plaintext: &[u8],
    key: &SymmetricKey,
    content_type: Cbor,
    extra_protected: Vec<(Cbor, Cbor)>,
) -> Result<Vec<u8>, BwError> {
    let Some((alg, _, key_id, nonce_len)) = key.cose() else {
        return Err(BwError::Unsupported("COSE encryption with a legacy key".into()));
    };
    let mut header = vec![
        (Cbor::Int(HDR_ALG), Cbor::Int(alg)),
        (Cbor::Int(HDR_CONTENT_TYPE), content_type),
        (Cbor::Int(HDR_KID), Cbor::Bytes(key_id.to_vec())),
    ];
    header.extend(extra_protected);
    let protected = cbor_encode(&Cbor::Map(header));
    let mut nonce = vec![0u8; nonce_len];
    getrandom::getrandom(&mut nonce).map_err(|e| BwError::Invalid(format!("RNG failed: {e}")))?;
    let ciphertext = aead(key, &nonce, plaintext, &enc_structure(&protected), true)?;
    Ok(cbor_encode(&Cbor::Array(vec![
        Cbor::Bytes(protected),
        Cbor::Map(vec![(Cbor::Int(HDR_IV), Cbor::Bytes(nonce.to_vec()))]),
        Cbor::Bytes(ciphertext),
    ])))
}

// --- encrypted strings ------------------------------------------------------------

pub fn enc_type(enc_string: &str) -> Result<u32, BwError> {
    let (head, _) = enc_string
        .split_once('.')
        .ok_or(BwError::Invalid("invalid encrypted string format: no type prefix".into()))?;
    head.parse()
        .map_err(|_| BwError::Invalid(format!("invalid encryption type '{head}'")))
}

fn body(enc_string: &str) -> &str {
    enc_string.split_once('.').map(|(_, b)| b).unwrap_or("")
}

fn b64(s: &str) -> Result<Vec<u8>, BwError> {
    BASE64
        .decode(s)
        .map_err(|e| BwError::Invalid(format!("invalid base64: {e}")))
}

pub fn encrypt_type2(data: &[u8], enc_key: &[u8], mac_key: &[u8]) -> Result<String, BwError> {
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).map_err(|e| BwError::Invalid(format!("RNG failed: {e}")))?;
    let ct = <Aes256CbcEnc as KeyIvInit>::new_from_slices(enc_key, &iv)
        .map_err(|e| BwError::Invalid(format!("bad AES key: {e}")))?
        .encrypt_padded_vec_mut::<Pkcs7>(data);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("HMAC accepts any key length");
    mac.update(&iv);
    mac.update(&ct);
    Ok(format!(
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(&ct),
        BASE64.encode(mac.finalize().into_bytes())
    ))
}

fn decrypt_type2(encoded: &str, enc_key: &[u8], mac_key: &[u8]) -> Result<Vec<u8>, BwError> {
    let segments: Vec<&str> = encoded.split('|').collect();
    if segments.len() != 3 {
        return invalid(format!("expected 3 segments (iv|ct|mac), got {}", segments.len()));
    }
    let (iv, ct, tag) = (b64(segments[0])?, b64(segments[1])?, b64(segments[2])?);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("HMAC accepts any key length");
    mac.update(&iv);
    mac.update(&ct);
    mac.verify_slice(&tag)
        .map_err(|_| BwError::Invalid("HMAC verification failed".into()))?;
    <Aes256CbcDec as KeyIvInit>::new_from_slices(enc_key, &iv)
        .map_err(|e| BwError::Invalid(format!("bad AES key/iv: {e}")))?
        .decrypt_padded_vec_mut::<Pkcs7>(&ct)
        .map_err(|_| BwError::Invalid("AES-CBC padding error".into()))
}

/// Decrypt a `2.` or `7.` Bitwarden encrypted string with `key`.
pub fn decrypt(enc_string: &str, key: &SymmetricKey) -> Result<Vec<u8>, BwError> {
    if enc_string.is_empty() {
        return Ok(Vec::new());
    }
    match (enc_type(enc_string)?, key) {
        (ENC_TYPE_AES_CBC_HMAC, SymmetricKey::Legacy { enc_key, mac_key }) => {
            decrypt_type2(body(enc_string), enc_key, mac_key)
        }
        (ENC_TYPE_AES_CBC_HMAC, _) => invalid("type 2 data needs a legacy AES-CBC-HMAC key"),
        (ENC_TYPE_COSE_ENCRYPT0, SymmetricKey::Legacy { .. }) => {
            Err(BwError::Unsupported("type 7 data with a legacy key".into()))
        }
        (ENC_TYPE_COSE_ENCRYPT0, cose_key) => Ok(decrypt_cose_encrypt0(&b64(body(enc_string))?, cose_key)?.0),
        (other, _) => Err(BwError::Unsupported(format!("encryption type {other}"))),
    }
}

/// Unwrap a key (user key, cipher item key) protected by `wrapping_key`.
pub fn decrypt_key(enc_string: &str, wrapping_key: &SymmetricKey) -> Result<SymmetricKey, BwError> {
    if enc_type(enc_string)? == ENC_TYPE_COSE_ENCRYPT0 {
        let (raw, content_type) = decrypt_cose_encrypt0(&b64(body(enc_string))?, wrapping_key)?;
        return if content_type == Cbor::Int(COAP_COSE_KEY) {
            parse_cose_key(&raw)
        } else {
            parse_key_bytes(&raw)
        };
    }
    parse_key_bytes(&decrypt(enc_string, wrapping_key)?)
}

/// Encrypt UTF-8 text the way a current Bitwarden client does for `key`.
pub fn encrypt_text(plaintext: &str, key: &SymmetricKey) -> Result<String, BwError> {
    match key {
        SymmetricKey::Legacy { enc_key, mac_key } => encrypt_type2(plaintext.as_bytes(), enc_key, mac_key),
        cose_key => {
            let data = plaintext.as_bytes().to_vec();
            let min = TEXT_PAD_BLOCK * (1 + data.len() / TEXT_PAD_BLOCK);
            let cose = encrypt_cose_encrypt0(
                &pad(data, min)?,
                cose_key,
                Cbor::Text(CONTENT_TYPE_PADDED_UTF8.into()),
                Vec::new(),
            )?;
            Ok(format!("7.{}", BASE64.encode(cose)))
        }
    }
}

/// Wrap `key` the way clients do: type 2 under a legacy key, else type 7.
pub fn encrypt_key(key: &SymmetricKey, wrapping_key: &SymmetricKey) -> Result<String, BwError> {
    if let SymmetricKey::Legacy { enc_key, mac_key } = wrapping_key {
        return encrypt_type2(&encode_key_bytes(key), enc_key, mac_key);
    }
    let (content_type, raw) = match key {
        SymmetricKey::Legacy { .. } => (Cbor::Text(CONTENT_TYPE_LEGACY_KEY.into()), encode_key_bytes(key)),
        _ => (Cbor::Int(COAP_COSE_KEY), unpad(&encode_key_bytes(key))?.to_vec()),
    };
    let cose = encrypt_cose_encrypt0(&raw, wrapping_key, content_type, Vec::new())?;
    Ok(format!("7.{}", BASE64.encode(cose)))
}

// --- sealed cipher blobs (bitwarden-vault cipher/blob, safe/data_envelope.rs) ----

/// Whether a cipher's `data` is a sealed blob (a JSON object with `format_version`).
pub fn is_cipher_blob(data: Option<&str>) -> bool {
    match data {
        Some(d) if d.contains("format_version") => serde_json::from_str::<serde_json::Value>(d)
            .map(|v| v.get("format_version").is_some())
            .unwrap_or(false),
        _ => false,
    }
}

/// Decrypt a DataEnvelope and return its decoded CBOR content.
pub fn open_data_envelope(envelope: &[u8], cek: &SymmetricKey, namespace: i64) -> Result<Cbor, BwError> {
    if matches!(cek, SymmetricKey::Legacy { .. }) {
        return Err(BwError::Unsupported("a DataEnvelope needs a COSE content-encryption key".into()));
    }
    let (plaintext, protected) = open_cose_encrypt0(envelope, cek)?;
    if protected.map_get(HDR_SAFE_OBJECT_NAMESPACE) != Some(&Cbor::Int(SAFE_OBJECT_DATA_ENVELOPE)) {
        return invalid("COSE message is not a DataEnvelope");
    }
    if protected.map_get(HDR_SAFE_CONTENT_NAMESPACE) != Some(&Cbor::Int(namespace)) {
        return invalid("DataEnvelope belongs to a different namespace");
    }
    if protected.map_get(HDR_CONTENT_TYPE) != Some(&Cbor::Text(CONTENT_TYPE_PADDED_CBOR.into())) {
        return Err(BwError::Unsupported("DataEnvelope content type".into()));
    }
    cbor_decode(unpad(&plaintext)?)
}

/// Inverse of [`open_data_envelope`] (used for tests).
pub fn seal_data_envelope(content: &Cbor, cek: &SymmetricKey, namespace: i64) -> Result<Vec<u8>, BwError> {
    encrypt_cose_encrypt0(
        &pad(cbor_encode(content), DATA_ENVELOPE_PAD)?,
        cek,
        Cbor::Text(CONTENT_TYPE_PADDED_CBOR.into()),
        vec![
            (Cbor::Int(HDR_SAFE_OBJECT_NAMESPACE), Cbor::Int(SAFE_OBJECT_DATA_ENVELOPE)),
            (Cbor::Int(HDR_SAFE_CONTENT_NAMESPACE), Cbor::Int(namespace)),
        ],
    )
}

/// Decrypt a sealed cipher blob (`cipher.data`) with the item key and return
/// its `CipherBlobV1` content as JSON (camelCase: `name`, `notes`,
/// `typeData` tagged by `type`, `fields`, `passwordHistory`).
pub fn open_cipher_blob(data: &str, item_key: &SymmetricKey) -> Result<serde_json::Value, BwError> {
    let sealed: serde_json::Value =
        serde_json::from_str(data).map_err(|e| BwError::Invalid(format!("cipher blob is not JSON: {e}")))?;
    if sealed["format_version"].as_u64() != Some(CIPHER_BLOB_FORMAT_VERSION) {
        return Err(BwError::Unsupported(format!(
            "cipher blob format version {}",
            sealed["format_version"]
        )));
    }
    let wrapped = sealed["wrapped_cek"]
        .as_str()
        .ok_or(BwError::Invalid("cipher blob has no wrapped_cek".into()))?;
    let envelope = sealed["envelope"]
        .as_str()
        .ok_or(BwError::Invalid("cipher blob has no envelope".into()))?;
    let cek = decrypt_key(wrapped, item_key)?;
    let blob = cbor_to_json(&open_data_envelope(&b64(envelope)?, &cek, DATA_ENVELOPE_VAULT_ITEM)?);
    if blob["version"].as_str() != Some("1") {
        return Err(BwError::Unsupported("cipher blob version".into()));
    }
    match blob.get("content") {
        Some(content @ serde_json::Value::Object(_)) => Ok(content.clone()),
        _ => invalid("cipher blob has no content"),
    }
}

/// Inverse of [`open_cipher_blob`] (used for tests).
pub fn seal_cipher_blob(content: &serde_json::Value, item_key: &SymmetricKey, cek: &SymmetricKey) -> Result<String, BwError> {
    let blob = serde_json::json!({"version": "1", "content": content});
    let envelope = seal_data_envelope(&json_to_cbor(&blob), cek, DATA_ENVELOPE_VAULT_ITEM)?;
    Ok(serde_json::json!({
        "format_version": CIPHER_BLOB_FORMAT_VERSION,
        "wrapped_cek": encrypt_key(cek, item_key)?,
        "envelope": BASE64.encode(envelope),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn vectors() -> serde_json::Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("test-vectors")
            .join("bitwarden-v2.json");
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn h(v: &serde_json::Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn user_key(v: &serde_json::Value) -> SymmetricKey {
        SymmetricKey::XChaCha20Poly1305 {
            key: h(&v["account"]["user_key"]),
            key_id: h(&v["account"]["user_key_id"]),
        }
    }

    #[test]
    fn xchacha20poly1305_draft_vector() {
        let v = &vectors()["xchacha20poly1305"];
        let ct = xchacha20poly1305_encrypt(&h(&v["key"]), &h(&v["nonce"]), &h(&v["plaintext"]), &h(&v["aad"])).unwrap();
        assert_eq!(hex::encode(&ct), v["ciphertext_and_tag"].as_str().unwrap());
    }

    #[test]
    fn sdk_cose_encrypt0_vector() {
        let v = &vectors()["sdk_cose_encrypt0"];
        let key = SymmetricKey::XChaCha20Poly1305 { key: h(&v["key"]), key_id: h(&v["key_id"]) };
        let (pt, ct) = decrypt_cose_encrypt0(&h(&v["message"]), &key).unwrap();
        assert_eq!(pt, v["plaintext"].as_str().unwrap().as_bytes());
        assert_eq!(ct, Cbor::Int(COAP_OCTET_STREAM));
        let wrong_id = SymmetricKey::XChaCha20Poly1305 { key: h(&v["key"]), key_id: vec![1u8; 16] };
        assert!(decrypt_cose_encrypt0(&h(&v["message"]), &wrong_id).is_err());
        let mut tampered = h(&v["message"]);
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt_cose_encrypt0(&tampered, &key).is_err());
    }

    #[test]
    fn sdk_padded_key_parses_and_reencodes_byte_exact() {
        let v = &vectors()["sdk_padded_xchacha_key"];
        let raw = BASE64.decode(v["b64"].as_str().unwrap()).unwrap();
        let key = parse_key_bytes(&raw).unwrap();
        assert_eq!(
            key,
            SymmetricKey::XChaCha20Poly1305 { key: h(&v["key"]), key_id: h(&v["key_id"]) }
        );
        assert_eq!(encode_key_bytes(&key), raw);
    }

    #[test]
    fn account_fields_and_item_keys() {
        let v = vectors();
        let uk = user_key(&v);
        for field in v["account"]["fields"].as_array().unwrap() {
            let pt = decrypt(field["enc"].as_str().unwrap(), &uk).unwrap();
            assert_eq!(pt, field["plaintext"].as_str().unwrap().as_bytes());
        }
        let cose = &v["account"]["item_key_cose"];
        let item = decrypt_key(cose["enc"].as_str().unwrap(), &uk).unwrap();
        assert_eq!(item, SymmetricKey::XChaCha20Poly1305 { key: h(&cose["key"]), key_id: h(&cose["key_id"]) });
        assert_eq!(decrypt(cose["field"].as_str().unwrap(), &item).unwrap(), cose["plaintext"].as_str().unwrap().as_bytes());

        let legacy = &v["account"]["item_key_legacy"];
        let item = decrypt_key(legacy["enc"].as_str().unwrap(), &uk).unwrap();
        assert_eq!(item, SymmetricKey::Legacy { enc_key: h(&legacy["enc_key"]), mac_key: h(&legacy["mac_key"]) });
        assert_eq!(decrypt(legacy["field"].as_str().unwrap(), &item).unwrap(), legacy["plaintext"].as_str().unwrap().as_bytes());
    }

    #[test]
    fn encrypt_roundtrip_and_padding() {
        let uk = user_key(&vectors());
        for text in ["", "a", &"x".repeat(31), &"x".repeat(32), &"pässwörd ✓".repeat(20)] {
            let enc = encrypt_text(text, &uk).unwrap();
            assert!(enc.starts_with("7."));
            assert_eq!(decrypt(&enc, &uk).unwrap(), text.as_bytes());
            let Cbor::Array(items) = cbor_decode(&BASE64.decode(&enc[2..]).unwrap()).unwrap() else { panic!() };
            let Cbor::Bytes(ct) = &items[2] else { panic!() };
            assert_eq!(ct.len(), 32 * (1 + text.len() / 32) + 16);
        }
    }

    fn xaes_user_key(v: &serde_json::Value) -> SymmetricKey {
        SymmetricKey::XAes256Gcm {
            key: h(&v["account_xaes"]["user_key"]),
            key_id: h(&v["account_xaes"]["user_key_id"]),
        }
    }

    fn xaes_item_key(v: &serde_json::Value) -> SymmetricKey {
        decrypt_key(v["account_xaes"]["item_key_enc"].as_str().unwrap(), &xaes_user_key(v)).unwrap()
    }

    #[test]
    fn xaes256gcm_c2sp_vectors() {
        for v in vectors()["xaes256gcm_c2sp"].as_array().unwrap() {
            let (key, nonce, aad) = (h(&v["key"]), h(&v["nonce"]), h(&v["aad"]));
            let ct = xaes256gcm_encrypt(&key, &nonce, &h(&v["plaintext"]), &aad).unwrap();
            assert_eq!(hex::encode(&ct), v["ciphertext_and_tag"].as_str().unwrap());
            assert_eq!(xaes256gcm_decrypt(&key, &nonce, &ct, &aad).unwrap(), h(&v["plaintext"]));
            assert!(xaes256gcm_decrypt(&key, &nonce, &ct, b"other").is_err());
        }
    }

    #[test]
    fn sdk_sealed_cipher_blob_vector() {
        let v = &vectors()["sdk_sealed_cipher_blob"];
        let wrapping = parse_key_bytes(&BASE64.decode(v["wrapping_key_b64"].as_str().unwrap()).unwrap()).unwrap();
        let data = v["data"].as_str().unwrap();
        assert!(is_cipher_blob(Some(data)));
        let content = open_cipher_blob(data, &wrapping).unwrap();
        assert_eq!(content["name"], v["name"]);
        assert_eq!(content["notes"], v["notes"]);
        assert_eq!(content["typeData"]["type"], v["type"]);
    }

    #[test]
    fn xaes_account_fields_folder_item_key_and_blobs() {
        let v = vectors();
        let a = &v["account_xaes"];
        let uk = xaes_user_key(&v);
        assert_eq!(decrypt(a["field"]["enc"].as_str().unwrap(), &uk).unwrap(), a["field"]["plaintext"].as_str().unwrap().as_bytes());
        assert_eq!(decrypt(a["folder"]["enc"].as_str().unwrap(), &uk).unwrap(), a["folder"]["plaintext"].as_str().unwrap().as_bytes());
        let item = xaes_item_key(&v);
        assert_eq!(item, SymmetricKey::Legacy { enc_key: h(&a["item_enc_key"]), mac_key: h(&a["item_mac_key"]) });
        for name in ["blob_login", "blob_note"] {
            let b = &a[name];
            let content = open_cipher_blob(b["data"].as_str().unwrap(), &item).unwrap();
            let td = &content["typeData"];
            assert_eq!(content["name"], b["name"]);
            assert_eq!(content["notes"], b["notes"]);
            assert_eq!(td.get("username").cloned().unwrap_or_default(), b["username"]);
            assert_eq!(td.get("password").cloned().unwrap_or_default(), b["password"]);
            assert_eq!(td["uris"].get(0).map(|u| u["uri"].clone()).unwrap_or_default(), b["uri"]);
        }
    }

    #[test]
    fn sealed_blob_rejects_wrong_key_tampering_version_and_namespace() {
        let v = vectors();
        let data = v["account_xaes"]["blob_login"]["data"].as_str().unwrap();
        let item = xaes_item_key(&v);
        let wrong = SymmetricKey::Legacy { enc_key: vec![1; 32], mac_key: vec![2; 32] };
        assert!(open_cipher_blob(data, &wrong).is_err());
        let mut sealed: serde_json::Value = serde_json::from_str(data).unwrap();
        let mut raw = BASE64.decode(sealed["envelope"].as_str().unwrap()).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        sealed["envelope"] = BASE64.encode(raw).into();
        assert!(open_cipher_blob(&sealed.to_string(), &item).is_err());
        let mut sealed: serde_json::Value = serde_json::from_str(data).unwrap();
        sealed["format_version"] = 2.into();
        assert!(matches!(open_cipher_blob(&sealed.to_string(), &item), Err(BwError::Unsupported(_))));
        let cek = SymmetricKey::Aes256Gcm { key: vec![7; 32], key_id: vec![8; 16] };
        let foreign = seal_data_envelope(&Cbor::Map(vec![]), &cek, 99).unwrap();
        assert!(open_data_envelope(&foreign, &cek, DATA_ENVELOPE_VAULT_ITEM).is_err());
    }

    #[test]
    fn cose_algorithm_must_match_key_and_xaes_roundtrips() {
        let xchacha = SymmetricKey::XChaCha20Poly1305 { key: vec![1; 32], key_id: vec![2; 16] };
        let xaes = SymmetricKey::XAes256Gcm { key: vec![1; 32], key_id: vec![2; 16] };
        let enc = encrypt_text("x", &xchacha).unwrap();
        assert!(decrypt(&enc, &xaes).is_err());
        for text in ["", "a", &"x".repeat(32), &"pässwörd ✓".repeat(20)] {
            let enc = encrypt_text(text, &xaes).unwrap();
            assert_eq!(decrypt(&enc, &xaes).unwrap(), text.as_bytes());
        }
    }

    #[test]
    fn cbor_simple_values_and_floats_decode() {
        assert_eq!(
            cbor_decode(&hex::decode("83f4f5f6").unwrap()).unwrap(),
            Cbor::Array(vec![Cbor::Simple(20), Cbor::Simple(21), Cbor::Simple(22)])
        );
        assert_eq!(cbor_to_json(&cbor_decode(&hex::decode("f93c00").unwrap()).unwrap()), serde_json::json!(1.0));
        let value = serde_json::json!({"a": null, "b": true, "c": [1, "x"]});
        assert_eq!(cbor_to_json(&cbor_decode(&cbor_encode(&json_to_cbor(&value))).unwrap()), value);
    }

    #[test]
    fn type7_with_legacy_key_is_unsupported() {
        let v = vectors();
        let field = v["account"]["fields"][0]["enc"].as_str().unwrap();
        let legacy = SymmetricKey::Legacy { enc_key: vec![0; 32], mac_key: vec![0; 32] };
        assert!(matches!(decrypt(field, &legacy), Err(BwError::Unsupported(_))));
    }
}
