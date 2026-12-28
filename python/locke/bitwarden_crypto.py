"""Bitwarden symmetric encryption: legacy type 2 and V2 (type 7) keys.

Bitwarden accounts come in two encryption generations:

* **V1 (legacy)**: the user key is 64 bytes (AES-256-CBC key + HMAC-SHA256
  key). Vault fields are ``2.iv|ct|mac`` strings.
* **V2**: the user key is a COSE symmetric key with a 16-byte key id, for
  XAES-256-GCM (what current clients create) or XChaCha20-Poly1305 (earlier
  V2 accounts). Vault fields are ``7.<base64 COSE_Encrypt0>`` strings.

Current clients may also store a whole vault item as one sealed blob
(``cipher.data``): a DataEnvelope (COSE_Encrypt0, AES-256-GCM) holding CBOR,
whose single-use content-encryption key is wrapped by the item key. See
:func:`open_cipher_blob`.

In both generations the user key reaches the client wrapped by the stretched
master key as a type 2 string (the ``Key`` field of the token response). The
unwrapped bytes are 64 bytes for V1, and a COSE_Key padded to more than 64
bytes for V2.

The formats follow ``bitwarden/sdk-internal`` (crate ``bitwarden-crypto``):
``enc_string/symmetric.rs``, ``cose/symmetric.rs``, ``cose/mod.rs`` and
``keys/symmetric_crypto_key.rs``. ``cryptography`` has no XChaCha20-Poly1305,
so it is built here from HChaCha20 plus the library's ChaCha20-Poly1305, as
specified in draft-irtf-cfrg-xchacha-03, and XAES-256-GCM from AES plus the
library's AES-GCM, as specified at https://c2sp.org/XAES-256-GCM. COSE needs
only a small CBOR subset,
so a minimal codec lives here too instead of a new dependency.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as hmac_mod
import json
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.padding import PKCS7

# --- constants (bitwarden-crypto cose/mod.rs) ---------------------------------

ENC_TYPE_AES_CBC_HMAC = 2
ENC_TYPE_COSE_ENCRYPT0 = 7

COSE_ALG_A256GCM = 3
COSE_ALG_XCHACHA20_POLY1305 = -70000
COSE_ALG_XAES_256_GCM = -70010

# COSE header labels (RFC 9052)
_HDR_ALG = 1
_HDR_CONTENT_TYPE = 3
_HDR_KID = 4
_HDR_IV = 5

# COSE_Key labels (RFC 9052 / RFC 9053)
_KEY_KTY = 1
_KEY_KID = 2
_KEY_ALG = 3
_KEY_OPS = 4
_KEY_K = -1
_KTY_SYMMETRIC = 4

CONTENT_TYPE_PADDED_UTF8 = "application/x.bitwarden.utf8-padded"
CONTENT_TYPE_LEGACY_KEY = "application/x.bitwarden.legacy-key"
CONTENT_TYPE_PADDED_CBOR = "application/x.bitwarden.cbor-padded"
# CoAP content-format numbers used by Bitwarden
COAP_COSE_KEY = 101
COAP_OCTET_STREAM = 42

_TEXT_PAD_BLOCK = 32
_DATA_ENVELOPE_PAD = 64
# Private-use COSE header labels and values for DataEnvelope (cose/mod.rs)
_HDR_SAFE_CONTENT_NAMESPACE = -80001
_HDR_SAFE_OBJECT_NAMESPACE = -80002
_SAFE_OBJECT_DATA_ENVELOPE = 2
DATA_ENVELOPE_VAULT_ITEM = 1
_CIPHER_BLOB_FORMAT_VERSION = 1
_LEGACY_KEY_LEN = 64
_KEY_ID_LEN = 16


class UnsupportedEncryptionError(ValueError):
    """The ciphertext or key uses a Bitwarden format locke does not implement."""


# --- keys ---------------------------------------------------------------------


@dataclass(frozen=True)
class LegacyKey:
    """V1 user/item key: AES-256-CBC + HMAC-SHA256 (``2.`` strings)."""

    enc_key: bytes
    mac_key: bytes


@dataclass(frozen=True)
class XChaCha20Poly1305Key:
    """V2 user/item key: XChaCha20-Poly1305 COSE key (``7.`` strings)."""

    key: bytes
    key_id: bytes
    alg = COSE_ALG_XCHACHA20_POLY1305
    nonce_len = 24


@dataclass(frozen=True)
class XAes256GcmKey:
    """V2 user/item key: XAES-256-GCM COSE key (``7.`` strings)."""

    key: bytes
    key_id: bytes
    alg = COSE_ALG_XAES_256_GCM
    nonce_len = 24


@dataclass(frozen=True)
class Aes256GcmKey:
    """AES-256-GCM COSE key: the content-encryption key of a DataEnvelope."""

    key: bytes
    key_id: bytes
    alg = COSE_ALG_A256GCM
    nonce_len = 12


CoseSymmetricKey = XChaCha20Poly1305Key | XAes256GcmKey | Aes256GcmKey
SymmetricKey = LegacyKey | CoseSymmetricKey
_COSE_KEY_TYPES: dict[int, type] = {
    COSE_ALG_XCHACHA20_POLY1305: XChaCha20Poly1305Key,
    COSE_ALG_XAES_256_GCM: XAes256GcmKey,
    COSE_ALG_A256GCM: Aes256GcmKey,
}


def parse_key_bytes(raw: bytes) -> SymmetricKey:
    """Decode a key in Bitwarden's "legacy key bytes" form.

    64 bytes is a V1 key. Anything longer is a COSE_Key padded so that it is
    longer than 64 bytes (``SymmetricCryptoKey::to_encoded``).
    """
    if len(raw) == _LEGACY_KEY_LEN:
        return LegacyKey(raw[:32], raw[32:])
    if len(raw) == 32:
        raise UnsupportedEncryptionError("AES-256-CBC keys without HMAC are not supported")
    if len(raw) > _LEGACY_KEY_LEN:
        return parse_cose_key(_unpad(raw))
    raise ValueError(f"invalid symmetric key length {len(raw)}")


def parse_cose_key(data: bytes) -> SymmetricKey:
    """Decode a serialized COSE_Key into a symmetric key."""
    cose_key = cbor_decode(data)
    if not isinstance(cose_key, dict):
        raise ValueError("COSE key is not a CBOR map")  # noqa: TRY004 -- malformed server data, not a caller type error
    alg = cose_key.get(_KEY_ALG)
    key_bytes = cose_key.get(_KEY_K)
    if not isinstance(key_bytes, bytes):
        raise ValueError("COSE key has no key material")  # noqa: TRY004 -- malformed server data, not a caller type error
    key_type = _COSE_KEY_TYPES.get(alg)
    if key_type is None:
        raise UnsupportedEncryptionError(f"unsupported COSE key algorithm {alg}")
    key_id = cose_key.get(_KEY_KID)
    if len(key_bytes) != 32 or not isinstance(key_id, bytes) or len(key_id) != _KEY_ID_LEN:
        raise ValueError(f"invalid COSE key for algorithm {alg}")
    return key_type(key_bytes, key_id)


def encode_key_bytes(key: SymmetricKey) -> bytes:
    """Inverse of :func:`parse_key_bytes` (used for wrapping and tests)."""
    if isinstance(key, LegacyKey):
        return key.enc_key + key.mac_key
    cose_key = cbor_encode(
        {
            _KEY_KTY: _KTY_SYMMETRIC,
            _KEY_KID: key.key_id,
            _KEY_ALG: key.alg,
            _KEY_OPS: [3, 4, 5, 6],  # encrypt, decrypt, wrapKey, unwrapKey
            _KEY_K: key.key,
        }
    )
    return _pad(cose_key, _LEGACY_KEY_LEN + 1)


# --- encrypted strings ----------------------------------------------------------


def enc_type(enc_string: str) -> int:
    head, sep, _ = enc_string.partition(".")
    if not sep:
        raise ValueError("invalid encrypted string format: no type prefix")
    return int(head)


def decrypt(enc_string: str, key: SymmetricKey) -> bytes:
    """Decrypt a ``2.`` or ``7.`` Bitwarden encrypted string with *key*."""
    if not enc_string:
        return b""
    kind = enc_type(enc_string)
    body = enc_string.partition(".")[2]
    if kind == ENC_TYPE_AES_CBC_HMAC:
        if not isinstance(key, LegacyKey):
            raise ValueError("type 2 data needs a legacy AES-CBC-HMAC key")
        return _decrypt_type2(body, key)
    if kind == ENC_TYPE_COSE_ENCRYPT0:
        if isinstance(key, LegacyKey):
            raise UnsupportedEncryptionError("type 7 data with a legacy key is not supported")
        plaintext, _ = decrypt_cose_encrypt0(base64.b64decode(body), key)
        return plaintext
    raise UnsupportedEncryptionError(f"unsupported encryption type {kind}")


def decrypt_key(enc_string: str, wrapping_key: SymmetricKey) -> SymmetricKey:
    """Unwrap a key (user key, cipher item key) protected by *wrapping_key*."""
    if enc_type(enc_string) == ENC_TYPE_COSE_ENCRYPT0:
        if isinstance(wrapping_key, LegacyKey):
            raise UnsupportedEncryptionError("type 7 data with a legacy key is not supported")
        raw, content = decrypt_cose_encrypt0(
            base64.b64decode(enc_string.partition(".")[2]), wrapping_key
        )
        if content == COAP_COSE_KEY:
            return parse_cose_key(raw)
        return parse_key_bytes(raw)
    return parse_key_bytes(decrypt(enc_string, wrapping_key))


def encrypt_text(plaintext: str, key: SymmetricKey) -> str:
    """Encrypt UTF-8 text the way a current Bitwarden client does for *key*."""
    data = plaintext.encode("utf-8")
    if isinstance(key, LegacyKey):
        return encrypt_type2(data, key)
    cose = encrypt_cose_encrypt0(
        _pad(data, _TEXT_PAD_BLOCK * (1 + len(data) // _TEXT_PAD_BLOCK)),
        key,
        CONTENT_TYPE_PADDED_UTF8,
    )
    return f"7.{base64.b64encode(cose).decode('ascii')}"


def encrypt_type2(data: bytes, key: LegacyKey) -> str:
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(key.enc_key), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    mac = hmac_mod.new(key.mac_key, iv + ct, hashlib.sha256).digest()
    return "2.{}|{}|{}".format(
        base64.b64encode(iv).decode("ascii"),
        base64.b64encode(ct).decode("ascii"),
        base64.b64encode(mac).decode("ascii"),
    )


def _decrypt_type2(body: str, key: LegacyKey) -> bytes:
    segments = body.split("|")
    if len(segments) != 3:
        raise ValueError(f"expected 3 segments (iv|ct|mac), got {len(segments)}")
    iv, ct, mac = (base64.b64decode(s) for s in segments)
    expected = hmac_mod.new(key.mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(mac, expected):
        raise ValueError("HMAC verification failed")
    decryptor = Cipher(algorithms.AES(key.enc_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# --- COSE_Encrypt0 ----------------------------------------------------------------

_COSE_ENCRYPT0_TAG = 16


def _enc_structure(protected: bytes) -> bytes:
    """RFC 9052 Enc_structure used as AEAD associated data (external_aad empty)."""
    return cbor_encode(["Encrypt0", protected, b""])


def _parse_cose_encrypt0(data: bytes) -> tuple[bytes, dict, dict, bytes]:
    """Split a COSE_Encrypt0 message into ``(protected_bytes, protected, unprotected, ct)``."""
    message = cbor_decode(data)
    if isinstance(message, CborTag):
        if message.tag != _COSE_ENCRYPT0_TAG:
            raise ValueError(f"unexpected CBOR tag {message.tag}")
        message = message.value
    if not isinstance(message, list) or len(message) != 3:
        raise ValueError("COSE_Encrypt0 must be a 3-element array")
    protected_bytes, unprotected, ciphertext = message
    if not isinstance(protected_bytes, bytes) or not isinstance(ciphertext, bytes):
        raise ValueError("malformed COSE_Encrypt0")  # noqa: TRY004 -- malformed server data, not a caller type error
    protected = cbor_decode(protected_bytes) if protected_bytes else {}
    if not isinstance(protected, dict) or not isinstance(unprotected, dict):
        raise ValueError("malformed COSE_Encrypt0 headers")  # noqa: TRY004 -- malformed server data, not a caller type error
    return protected_bytes, protected, unprotected, ciphertext


def _open_cose_encrypt0(data: bytes, key: CoseSymmetricKey) -> tuple[bytes, dict]:
    """Authenticate and decrypt a COSE_Encrypt0 message, without unpadding.

    The protected algorithm must be exactly the key's algorithm and the key id
    must match, as the SDK requires.
    """
    protected_bytes, protected, unprotected, ciphertext = _parse_cose_encrypt0(data)
    alg = protected.get(_HDR_ALG)
    if alg is None:
        raise ValueError("COSE_Encrypt0 has no algorithm")
    if alg not in _COSE_KEY_TYPES:
        raise UnsupportedEncryptionError(f"unsupported COSE algorithm {alg}")
    if alg != key.alg:
        raise ValueError(f"COSE algorithm {alg} does not match the key ({key.alg})")
    if protected.get(_HDR_KID) != key.key_id:
        raise ValueError("COSE key id does not match the key")
    nonce = unprotected.get(_HDR_IV)
    if not isinstance(nonce, bytes) or len(nonce) != key.nonce_len:
        raise ValueError(f"COSE_Encrypt0 has no {key.nonce_len}-byte nonce")
    plaintext = _aead_decrypt(key, nonce, ciphertext, _enc_structure(protected_bytes))
    return plaintext, protected


def decrypt_cose_encrypt0(data: bytes, key: CoseSymmetricKey) -> tuple[bytes, object]:
    """Decrypt a COSE_Encrypt0 message. Returns ``(plaintext, content_type)``.

    Padding is removed for the padded UTF-8 content type, as the SDK does.
    """
    plaintext, protected = _open_cose_encrypt0(data, key)
    content_type = protected.get(_HDR_CONTENT_TYPE)
    if content_type is None:
        raise ValueError("COSE_Encrypt0 has no content type")
    if content_type == CONTENT_TYPE_PADDED_UTF8:
        plaintext = _unpad(plaintext)
    return plaintext, content_type


def encrypt_cose_encrypt0(
    plaintext: bytes,
    key: CoseSymmetricKey,
    content_type: object,
    extra_protected: dict | None = None,
) -> bytes:
    """Build a COSE_Encrypt0 message; *plaintext* must already be padded."""
    header = {_HDR_ALG: key.alg, _HDR_CONTENT_TYPE: content_type, _HDR_KID: key.key_id}
    protected = cbor_encode({**header, **(extra_protected or {})})
    nonce = os.urandom(key.nonce_len)
    ciphertext = _aead_encrypt(key, nonce, plaintext, _enc_structure(protected))
    return cbor_encode([protected, {_HDR_IV: nonce}, ciphertext])


def _aead_encrypt(key: CoseSymmetricKey, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if isinstance(key, XChaCha20Poly1305Key):
        return xchacha20poly1305_encrypt(key.key, nonce, plaintext, aad)
    if isinstance(key, XAes256GcmKey):
        return xaes256gcm_encrypt(key.key, nonce, plaintext, aad)
    return AESGCM(key.key).encrypt(nonce, plaintext, aad)


def _aead_decrypt(key: CoseSymmetricKey, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if isinstance(key, XChaCha20Poly1305Key):
        return xchacha20poly1305_decrypt(key.key, nonce, ciphertext, aad)
    if isinstance(key, XAes256GcmKey):
        return xaes256gcm_decrypt(key.key, nonce, ciphertext, aad)
    return AESGCM(key.key).decrypt(nonce, ciphertext, aad)


def encrypt_key(key: SymmetricKey, wrapping_key: SymmetricKey) -> str:
    """Wrap *key* the way clients do: type 2 under a legacy key, else type 7."""
    if isinstance(wrapping_key, LegacyKey):
        return encrypt_type2(encode_key_bytes(key), wrapping_key)
    if isinstance(key, LegacyKey):
        content, raw = CONTENT_TYPE_LEGACY_KEY, encode_key_bytes(key)
    else:
        content, raw = COAP_COSE_KEY, _unpad(encode_key_bytes(key))
    cose = encrypt_cose_encrypt0(raw, wrapping_key, content)
    return f"7.{base64.b64encode(cose).decode('ascii')}"


# --- sealed cipher blobs (bitwarden-vault cipher/blob, safe/data_envelope.rs) ---


def is_cipher_blob(data: object) -> bool:
    """Whether a cipher's ``data`` field is a sealed blob (a JSON object with ``format_version``)."""
    if not isinstance(data, str) or "format_version" not in data:
        return False
    try:
        parsed = json.loads(data)
    except ValueError:
        return False
    return isinstance(parsed, dict) and "format_version" in parsed


def open_data_envelope(envelope: bytes, cek: SymmetricKey, namespace: int) -> object:
    """Decrypt a DataEnvelope and return its decoded CBOR content."""
    if isinstance(cek, LegacyKey):
        raise UnsupportedEncryptionError("a DataEnvelope needs a COSE content-encryption key")
    plaintext, protected = _open_cose_encrypt0(envelope, cek)
    if protected.get(_HDR_SAFE_OBJECT_NAMESPACE) != _SAFE_OBJECT_DATA_ENVELOPE:
        raise ValueError("COSE message is not a DataEnvelope")
    if protected.get(_HDR_SAFE_CONTENT_NAMESPACE) != namespace:
        raise ValueError("DataEnvelope belongs to a different namespace")
    if protected.get(_HDR_CONTENT_TYPE) != CONTENT_TYPE_PADDED_CBOR:
        raise UnsupportedEncryptionError("unsupported DataEnvelope content type")
    return cbor_decode(_unpad(plaintext))


def seal_data_envelope(content: object, cek: CoseSymmetricKey, namespace: int) -> bytes:
    """Inverse of :func:`open_data_envelope` (used for tests)."""
    return encrypt_cose_encrypt0(
        _pad(cbor_encode(content), _DATA_ENVELOPE_PAD),
        cek,
        CONTENT_TYPE_PADDED_CBOR,
        {_HDR_SAFE_OBJECT_NAMESPACE: _SAFE_OBJECT_DATA_ENVELOPE,
         _HDR_SAFE_CONTENT_NAMESPACE: namespace},
    )


def open_cipher_blob(data: str, item_key: SymmetricKey) -> dict:
    """Decrypt a sealed cipher blob (``cipher.data``) and return its content.

    The content is a ``CipherBlobV1`` map with camelCase keys: ``name``,
    ``notes``, ``typeData`` (tagged by ``type``, e.g. ``"login"`` with
    ``username``, ``password`` and ``uris``), ``fields`` and
    ``passwordHistory``.
    """
    sealed = json.loads(data)
    if sealed.get("format_version") != _CIPHER_BLOB_FORMAT_VERSION:
        raise UnsupportedEncryptionError(
            f"unsupported cipher blob format version {sealed.get('format_version')}"
        )
    cek = decrypt_key(sealed["wrapped_cek"], item_key)
    blob = open_data_envelope(
        base64.b64decode(sealed["envelope"]), cek, DATA_ENVELOPE_VAULT_ITEM
    )
    if not isinstance(blob, dict) or blob.get("version") != "1":
        raise UnsupportedEncryptionError("unsupported cipher blob version")
    content = blob.get("content")
    if not isinstance(content, dict):
        raise ValueError("cipher blob has no content")  # noqa: TRY004 -- malformed server data, not a caller type error
    return content


def seal_cipher_blob(content: dict, item_key: SymmetricKey, cek: CoseSymmetricKey) -> str:
    """Inverse of :func:`open_cipher_blob` (used for tests)."""
    envelope = seal_data_envelope(
        {"version": "1", "content": content}, cek, DATA_ENVELOPE_VAULT_ITEM
    )
    return json.dumps(
        {
            "format_version": _CIPHER_BLOB_FORMAT_VERSION,
            "wrapped_cek": encrypt_key(cek, item_key),
            "envelope": base64.b64encode(envelope).decode("ascii"),
        }
    )


def _pad(data: bytes, min_length: int) -> bytes:
    """PKCS7-like padding from bitwarden-crypto ``keys/utils.rs``."""
    pad = max(min_length - len(data), 1)
    if pad > 255:
        raise ValueError("padding longer than 255 bytes")
    return data + bytes([pad]) * pad


def _unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("invalid padding")
    pad = data[-1]
    if pad == 0 or pad > len(data):
        raise ValueError("invalid padding")
    return data[:-pad]


# --- XAES-256-GCM (https://c2sp.org/XAES-256-GCM) -----------------------------


def _xaes_derive(key: bytes, nonce: bytes) -> tuple[AESGCM, bytes]:
    """Derive the per-nonce AES-256-GCM key (SP 800-108r1 counter KDF with CMAC-AES256)."""
    if len(key) != 32 or len(nonce) != 24:
        raise ValueError("XAES-256-GCM needs a 32-byte key and 24-byte nonce")
    # Single AES block operations for the CMAC subkey and KDF, not ECB-mode encryption.
    block = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    l_value = int.from_bytes(block.update(bytes(16)), "big")
    k1 = (l_value << 1) & ((1 << 128) - 1)
    if l_value >> 127:
        k1 ^= 0x87
    k1_bytes = k1.to_bytes(16, "big")
    inputs = (bytes([0, i, 0x58, 0]) + nonce[:12] for i in (1, 2))
    derived = b"".join(
        block.update(bytes(a ^ b for a, b in zip(m, k1_bytes, strict=True))) for m in inputs
    )
    return AESGCM(derived), nonce[12:]


def xaes256gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    aead, gcm_nonce = _xaes_derive(key, nonce)
    return aead.encrypt(gcm_nonce, plaintext, aad)


def xaes256gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    aead, gcm_nonce = _xaes_derive(key, nonce)
    return aead.decrypt(gcm_nonce, ciphertext, aad)


# --- XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03) ---------------------------


def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha-03 section 2.2)."""
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("HChaCha20 needs a 32-byte key and 16-byte nonce")
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8I", key))
    state += list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def _xchacha_parts(key: bytes, nonce: bytes) -> tuple[ChaCha20Poly1305, bytes]:
    if len(nonce) != 24:
        raise ValueError("XChaCha20-Poly1305 needs a 24-byte nonce")
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])), b"\x00" * 4 + nonce[16:]


def xchacha20poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    aead, chacha_nonce = _xchacha_parts(key, nonce)
    return aead.encrypt(chacha_nonce, plaintext, aad)


def xchacha20poly1305_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    aead, chacha_nonce = _xchacha_parts(key, nonce)
    return aead.decrypt(chacha_nonce, ciphertext, aad)


# --- minimal CBOR (RFC 8949) -----------------------------------------------------


@dataclass(frozen=True)
class CborTag:
    tag: int
    value: object


def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for info, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if value < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | info]) + struct.pack(fmt, value)
    raise ValueError("CBOR integer too large")


def cbor_encode(obj: object) -> bytes:
    """Encode ints, bytes, str, list, dict (insertion order kept), bools and None."""
    if obj is None:
        return b"\xf6"
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        return _cbor_head(0, obj) if obj >= 0 else _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b"".join(cbor_encode(v) for v in obj)
    if isinstance(obj, dict):
        return _cbor_head(5, len(obj)) + b"".join(
            cbor_encode(k) + cbor_encode(v) for k, v in obj.items()
        )
    if isinstance(obj, CborTag):
        return _cbor_head(6, obj.tag) + cbor_encode(obj.value)
    raise TypeError(f"cannot CBOR-encode {type(obj).__name__}")


def cbor_decode(data: bytes) -> object:
    value, end = _cbor_item(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes after CBOR item")
    return value


def _cbor_item(data: bytes, pos: int) -> tuple[object, int]:
    if pos >= len(data):
        raise ValueError("truncated CBOR")
    initial = data[pos]
    major, info = initial >> 5, initial & 0x1F
    pos += 1
    if major == 7:
        if info in (20, 21, 22, 23):
            return {20: False, 21: True, 22: None, 23: None}[info], pos
        if info in (25, 26, 27):
            size = 1 << (info - 24)
            if pos + size > len(data):
                raise ValueError("truncated CBOR")
            fmt = {25: ">e", 26: ">f", 27: ">d"}[info]
            return struct.unpack(fmt, data[pos : pos + size])[0], pos + size
        raise ValueError("unsupported CBOR simple value")
    if info < 24:
        arg = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise ValueError("truncated CBOR")
        arg = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    else:
        raise ValueError("unsupported CBOR encoding (indefinite length or float)")

    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if pos + arg > len(data):
            raise ValueError("truncated CBOR")
        raw = data[pos : pos + arg]
        return (raw if major == 2 else raw.decode("utf-8")), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _cbor_item(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping: dict = {}
        for _ in range(arg):
            k, pos = _cbor_item(data, pos)
            v, pos = _cbor_item(data, pos)
            mapping[k] = v
        return mapping, pos
    if major == 6:
        inner, pos = _cbor_item(data, pos)
        return CborTag(arg, inner), pos
    raise ValueError("unsupported CBOR simple value")
