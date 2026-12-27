//! Bitwarden symmetric encryption: legacy type 2 and V2 (type 7) keys.
//!
//! V1 accounts use a 64-byte AES-256-CBC + HMAC-SHA256 user key and
//! `2.iv|ct|mac` strings. V2 accounts use an XChaCha20-Poly1305 COSE key and
//! `7.<base64 COSE_Encrypt0>` strings. In both, the token response `Key` is a
//! type 2 string under the stretched master key; it unwraps to 64 bytes (V1)
//! or a COSE_Key padded to more than 64 bytes (V2).
//!
//! Mirrors `python/locke/bitwarden_crypto.py` and bitwarden/sdk-internal
//! (`bitwarden-crypto`). COSE needs a small CBOR subset, implemented here.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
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
pub const COSE_ALG_XCHACHA20_POLY1305: i64 = -70000;
pub const CONTENT_TYPE_PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
pub const CONTENT_TYPE_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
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
        7 if (20..=22).contains(&arg) => (Cbor::Simple(arg as u8), pos),
        _ => return invalid("unsupported CBOR simple value"),
    })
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
    match key.map_get(KEY_ALG) {
        Some(Cbor::Int(COSE_ALG_XCHACHA20_POLY1305)) => {}
        other => return Err(BwError::Unsupported(format!("COSE key algorithm {other:?}"))),
    }
    let kid = key.map_get(KEY_KID).and_then(Cbor::as_bytes);
    match kid {
        Some(kid) if k.len() == 32 && kid.len() == 16 => Ok(SymmetricKey::XChaCha20Poly1305 {
            key: k.to_vec(),
            key_id: kid.to_vec(),
        }),
        _ => invalid("invalid XChaCha20-Poly1305 COSE key"),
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
        SymmetricKey::XChaCha20Poly1305 { key, key_id } => {
            let cose = cbor_encode(&Cbor::Map(vec![
                (Cbor::Int(KEY_KTY), Cbor::Int(4)),
                (Cbor::Int(KEY_KID), Cbor::Bytes(key_id.clone())),
                (Cbor::Int(KEY_ALG), Cbor::Int(COSE_ALG_XCHACHA20_POLY1305)),
                (
                    Cbor::Int(KEY_OPS),
                    Cbor::Array(vec![Cbor::Int(3), Cbor::Int(4), Cbor::Int(5), Cbor::Int(6)]),
                ),
                (Cbor::Int(KEY_K), Cbor::Bytes(key.clone())),
            ]));
            pad(cose, LEGACY_KEY_LEN + 1).expect("COSE key padding is below 255 bytes")
        }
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

/// Decrypt a COSE_Encrypt0 message; returns plaintext and content type.
pub fn decrypt_cose_encrypt0(data: &[u8], key: &[u8], key_id: &[u8]) -> Result<(Vec<u8>, Cbor), BwError> {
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
        Some(Cbor::Int(COSE_ALG_XCHACHA20_POLY1305)) => {}
        Some(other) => return Err(BwError::Unsupported(format!("COSE algorithm {other:?}"))),
    }
    if protected.map_get(HDR_KID).and_then(Cbor::as_bytes) != Some(key_id) {
        return invalid("COSE key id does not match the key");
    }
    let content_type = protected
        .map_get(HDR_CONTENT_TYPE)
        .cloned()
        .ok_or(BwError::Invalid("COSE_Encrypt0 has no content type".into()))?;
    let nonce = unprotected
        .map_get(HDR_IV)
        .and_then(Cbor::as_bytes)
        .filter(|n| n.len() == 24)
        .ok_or(BwError::Invalid("COSE_Encrypt0 has no 24-byte nonce".into()))?;
    let mut plaintext = xchacha20poly1305_decrypt(key, nonce, &ciphertext, &enc_structure(&protected_bytes))?;
    if content_type == Cbor::Text(CONTENT_TYPE_PADDED_UTF8.into()) {
        plaintext = unpad(&plaintext)?.to_vec();
    }
    Ok((plaintext, content_type))
}

/// Build a COSE_Encrypt0 message; `plaintext` must already be padded.
pub fn encrypt_cose_encrypt0(plaintext: &[u8], key: &[u8], key_id: &[u8], content_type: Cbor) -> Result<Vec<u8>, BwError> {
    let protected = cbor_encode(&Cbor::Map(vec![
        (Cbor::Int(HDR_ALG), Cbor::Int(COSE_ALG_XCHACHA20_POLY1305)),
        (Cbor::Int(HDR_CONTENT_TYPE), content_type),
        (Cbor::Int(HDR_KID), Cbor::Bytes(key_id.to_vec())),
    ]));
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|e| BwError::Invalid(format!("RNG failed: {e}")))?;
    let ciphertext = xchacha20poly1305_encrypt(key, &nonce, plaintext, &enc_structure(&protected))?;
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
        (ENC_TYPE_COSE_ENCRYPT0, SymmetricKey::XChaCha20Poly1305 { key, key_id }) => {
            Ok(decrypt_cose_encrypt0(&b64(body(enc_string))?, key, key_id)?.0)
        }
        (ENC_TYPE_COSE_ENCRYPT0, _) => Err(BwError::Unsupported("type 7 data with a legacy key".into())),
        (other, _) => Err(BwError::Unsupported(format!("encryption type {other}"))),
    }
}

/// Unwrap a key (user key, cipher item key) protected by `wrapping_key`.
pub fn decrypt_key(enc_string: &str, wrapping_key: &SymmetricKey) -> Result<SymmetricKey, BwError> {
    if enc_type(enc_string)? == ENC_TYPE_COSE_ENCRYPT0 {
        let SymmetricKey::XChaCha20Poly1305 { key, key_id } = wrapping_key else {
            return Err(BwError::Unsupported("type 7 data with a legacy key".into()));
        };
        let (raw, content_type) = decrypt_cose_encrypt0(&b64(body(enc_string))?, key, key_id)?;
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
        SymmetricKey::XChaCha20Poly1305 { key, key_id } => {
            let data = plaintext.as_bytes().to_vec();
            let min = TEXT_PAD_BLOCK * (1 + data.len() / TEXT_PAD_BLOCK);
            let cose = encrypt_cose_encrypt0(
                &pad(data, min)?,
                key,
                key_id,
                Cbor::Text(CONTENT_TYPE_PADDED_UTF8.into()),
            )?;
            Ok(format!("7.{}", BASE64.encode(cose)))
        }
    }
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
        let (pt, ct) = decrypt_cose_encrypt0(&h(&v["message"]), &h(&v["key"]), &h(&v["key_id"])).unwrap();
        assert_eq!(pt, v["plaintext"].as_str().unwrap().as_bytes());
        assert_eq!(ct, Cbor::Int(COAP_OCTET_STREAM));
        assert!(decrypt_cose_encrypt0(&h(&v["message"]), &h(&v["key"]), &[1u8; 16]).is_err());
        let mut tampered = h(&v["message"]);
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt_cose_encrypt0(&tampered, &h(&v["key"]), &h(&v["key_id"])).is_err());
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

    #[test]
    fn type7_with_legacy_key_is_unsupported() {
        let v = vectors();
        let field = v["account"]["fields"][0]["enc"].as_str().unwrap();
        let legacy = SymmetricKey::Legacy { enc_key: vec![0; 32], mac_key: vec![0; 32] };
        assert!(matches!(decrypt(field, &legacy), Err(BwError::Unsupported(_))));
    }
}
