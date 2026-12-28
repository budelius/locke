"""Bitwarden V2 (type 7) encryption: upstream KATs and a V2 account round trip."""

import base64
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from locke import bitwarden_crypto as bwc
from locke.vault import (
    VaultClient,
    _decrypt_symmetric_key,
    _decrypt_user_key,
    _make_master_key,
)

VECTORS = json.loads(
    (Path(__file__).parents[3] / "test-vectors" / "bitwarden-v2.json").read_text(encoding="utf-8")
)
ACCOUNT = VECTORS["account"]
h = bytes.fromhex


def _user_key() -> bwc.XChaCha20Poly1305Key:
    return bwc.XChaCha20Poly1305Key(h(ACCOUNT["user_key"]), h(ACCOUNT["user_key_id"]))


def test_hchacha20_draft_vector():
    v = VECTORS["hchacha20"]
    assert bwc.hchacha20(h(v["key"]), h(v["nonce"])).hex() == v["subkey"]


def test_xchacha20poly1305_draft_vector():
    v = VECTORS["xchacha20poly1305"]
    ct = bwc.xchacha20poly1305_encrypt(h(v["key"]), h(v["nonce"]), h(v["plaintext"]), h(v["aad"]))
    assert ct.hex() == v["ciphertext_and_tag"]
    assert bwc.xchacha20poly1305_decrypt(h(v["key"]), h(v["nonce"]), ct, h(v["aad"])) == h(
        v["plaintext"]
    )


def test_sdk_cose_encrypt0_vector():
    v = VECTORS["sdk_cose_encrypt0"]
    key = bwc.XChaCha20Poly1305Key(h(v["key"]), h(v["key_id"]))
    plaintext, content = bwc.decrypt_cose_encrypt0(h(v["message"]), key)
    assert plaintext == v["plaintext"].encode()
    assert content == bwc.COAP_OCTET_STREAM


def test_sdk_cose_encrypt0_rejects_wrong_key_id_and_tampering():
    v = VECTORS["sdk_cose_encrypt0"]
    with pytest.raises(ValueError, match="key id"):
        bwc.decrypt_cose_encrypt0(h(v["message"]), bwc.XChaCha20Poly1305Key(h(v["key"]), b"\1" * 16))
    tampered = bytearray(h(v["message"]))
    tampered[-1] ^= 1
    with pytest.raises(Exception):  # noqa: B017 -- cryptography's InvalidTag
        bwc.decrypt_cose_encrypt0(bytes(tampered), bwc.XChaCha20Poly1305Key(h(v["key"]), h(v["key_id"])))


def test_sdk_padded_key_parses_and_reencodes_byte_exact():
    v = VECTORS["sdk_padded_xchacha_key"]
    key = bwc.parse_key_bytes(base64.b64decode(v["b64"]))
    assert isinstance(key, bwc.XChaCha20Poly1305Key)
    assert key.key_id.hex() == v["key_id"]
    assert key.key.hex() == v["key"]
    assert base64.b64encode(bwc.encode_key_bytes(key)).decode() == v["b64"]


def test_v2_user_key_unwraps_from_token_key_field():
    master_key = _make_master_key(ACCOUNT["password"], ACCOUNT["email"], ACCOUNT["kdf_iterations"])
    assert _decrypt_user_key(ACCOUNT["Key"], master_key) == _user_key()
    with pytest.raises(ValueError, match="V2"):
        _decrypt_symmetric_key(ACCOUNT["Key"], master_key)


@pytest.mark.parametrize("field", ACCOUNT["fields"], ids=lambda f: repr(f["plaintext"][:12]))
def test_v2_fields_decrypt(field):
    assert bwc.decrypt(field["enc"], _user_key()).decode() == field["plaintext"]


def test_v2_item_keys_unwrap():
    cose = ACCOUNT["item_key_cose"]
    item = bwc.decrypt_key(cose["enc"], _user_key())
    assert item == bwc.XChaCha20Poly1305Key(h(cose["key"]), h(cose["key_id"]))
    assert bwc.decrypt(cose["field"], item).decode() == cose["plaintext"]

    legacy = ACCOUNT["item_key_legacy"]
    item = bwc.decrypt_key(legacy["enc"], _user_key())
    assert item == bwc.LegacyKey(h(legacy["enc_key"]), h(legacy["mac_key"]))
    assert bwc.decrypt(legacy["field"], item).decode() == legacy["plaintext"]


@pytest.mark.parametrize("text", ["", "a", "x" * 31, "x" * 32, "pässwörd ✓" * 20])
def test_v2_encrypt_roundtrip_and_padding(text):
    enc = bwc.encrypt_text(text, _user_key())
    assert enc.startswith("7.")
    assert bwc.decrypt(enc, _user_key()).decode() == text
    message = bwc.cbor_decode(base64.b64decode(enc[2:]))
    protected = bwc.cbor_decode(message[0])
    assert protected == {
        1: bwc.COSE_ALG_XCHACHA20_POLY1305,
        3: bwc.CONTENT_TYPE_PADDED_UTF8,
        4: _user_key().key_id,
    }
    # padded to the next 32-byte block, plus the 16-byte Poly1305 tag
    assert len(message[2]) == 32 * (1 + len(text.encode()) // 32) + 16


def test_type7_with_legacy_key_is_unsupported():
    field = ACCOUNT["fields"][0]
    with pytest.raises(bwc.UnsupportedEncryptionError):
        bwc.decrypt(field["enc"], bwc.LegacyKey(b"e" * 32, b"m" * 32))


def test_v2_account_end_to_end(monkeypatch):
    """Login, sync and write with a V2 account against a mocked Vaultwarden."""
    user_key = _user_key()
    item = ACCOUNT["item_key_cose"]
    sync = {
        "ciphers": [
            {
                "id": "c1",
                "name": bwc.encrypt_text("proj/prod/api_key", user_key),
                "login": {
                    "username": bwc.encrypt_text("svc", user_key),
                    "password": bwc.encrypt_text("v2-secret", user_key),
                },
            },
            {
                "id": "c2",
                "key": item["enc"],
                "name": bwc.encrypt_text("proj/prod/item", bwc.decrypt_key(item["enc"], user_key)),
                "login": {"password": item["field"]},
            },
        ],
        "folders": [{"id": "f1", "name": bwc.encrypt_text("proj/prod", user_key)}],
    }

    def fake_post(url, **kwargs):
        response = Mock()
        response.raise_for_status = Mock()
        if url.endswith("/identity/connect/token"):
            response.json = Mock(return_value={"access_token": "t", "Key": ACCOUNT["Key"]})
        else:
            fake_post.payload = kwargs["json"]
        return response

    def fake_get(url, **kwargs):
        response = Mock()
        response.raise_for_status = Mock()
        response.json = Mock(return_value=sync)
        return response

    monkeypatch.setattr("locke.vault.httpx.post", fake_post)
    monkeypatch.setattr("locke.vault.httpx.get", fake_get)
    monkeypatch.setattr("locke.vault._make_master_key", lambda p, e: _make_master_key(p, e, ACCOUNT["kdf_iterations"]))

    client = VaultClient.connect_with("https://vault.example", ACCOUNT["email"], ACCOUNT["password"])
    assert client.get_secret("proj/prod/api_key") == "v2-secret"
    assert client.get_secret_pair("proj/prod/api_key").username == "svc"
    assert client.get_secret("proj/prod/item") == item["plaintext"]

    assert client.set_secret("proj/prod/new", "fresh") == "created"
    payload = fake_post.payload
    assert payload["folderId"] == "f1"
    assert payload["login"]["password"].startswith("7.")
    assert bwc.decrypt(payload["login"]["password"], user_key) == b"fresh"
    assert bwc.decrypt(payload["name"], user_key) == b"proj/prod/new"


# --- XAES-256-GCM accounts and sealed cipher blobs (current clients) ------------

XAES = VECTORS["account_xaes"]


def _xaes_user_key() -> bwc.XAes256GcmKey:
    return bwc.XAes256GcmKey(h(XAES["user_key"]), h(XAES["user_key_id"]))


@pytest.mark.parametrize("v", VECTORS["xaes256gcm_c2sp"], ids=["vector1", "vector2"])
def test_xaes256gcm_c2sp_vectors(v):
    ct = bwc.xaes256gcm_encrypt(h(v["key"]), h(v["nonce"]), h(v["plaintext"]), h(v["aad"]))
    assert ct.hex() == v["ciphertext_and_tag"]
    assert bwc.xaes256gcm_decrypt(h(v["key"]), h(v["nonce"]), ct, h(v["aad"])) == h(v["plaintext"])
    with pytest.raises(Exception):  # noqa: B017 -- any authentication failure
        bwc.xaes256gcm_decrypt(h(v["key"]), h(v["nonce"]), ct, b"other aad")


def test_sdk_sealed_cipher_blob_vector():
    v = VECTORS["sdk_sealed_cipher_blob"]
    wrapping_key = bwc.parse_key_bytes(base64.b64decode(v["wrapping_key_b64"]))
    assert bwc.is_cipher_blob(v["data"])
    content = bwc.open_cipher_blob(v["data"], wrapping_key)
    assert content["name"] == v["name"]
    assert content["notes"] == v["notes"]
    assert content["typeData"]["type"] == v["type"]


def test_xaes_user_key_unwraps_from_token_key_field():
    master_key = _make_master_key(XAES["password"], XAES["email"], XAES["kdf_iterations"])
    assert _decrypt_user_key(XAES["Key"], master_key) == _xaes_user_key()


def test_xaes_fields_folder_and_item_key_decrypt():
    key = _xaes_user_key()
    assert bwc.decrypt(XAES["field"]["enc"], key).decode() == XAES["field"]["plaintext"]
    assert bwc.decrypt(XAES["folder"]["enc"], key).decode() == XAES["folder"]["plaintext"]
    item = bwc.decrypt_key(XAES["item_key_enc"], key)
    assert item == bwc.LegacyKey(h(XAES["item_enc_key"]), h(XAES["item_mac_key"]))


@pytest.mark.parametrize("name", ["blob_login", "blob_note"])
def test_xaes_sealed_blobs_open(name):
    v = XAES[name]
    item = bwc.decrypt_key(XAES["item_key_enc"], _xaes_user_key())
    content = bwc.open_cipher_blob(v["data"], item)
    type_data = content["typeData"]
    assert content["name"] == v["name"]
    assert content["notes"] == v["notes"]
    assert type_data.get("username") == v["username"]
    assert type_data.get("password") == v["password"]
    assert ((type_data.get("uris") or [{}])[0]).get("uri") == v["uri"]


def test_sealed_blob_rejects_wrong_key_and_tampering():
    v = XAES["blob_login"]
    item = bwc.decrypt_key(XAES["item_key_enc"], _xaes_user_key())
    with pytest.raises(Exception):  # noqa: B017 -- HMAC failure on the wrapped CEK
        bwc.open_cipher_blob(v["data"], bwc.LegacyKey(b"e" * 32, b"m" * 32))
    sealed = json.loads(v["data"])
    raw = bytearray(base64.b64decode(sealed["envelope"]))
    raw[-1] ^= 1
    sealed["envelope"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(Exception):  # noqa: B017 -- GCM authentication failure
        bwc.open_cipher_blob(json.dumps(sealed), item)
    sealed = json.loads(v["data"])
    sealed["format_version"] = 2
    with pytest.raises(bwc.UnsupportedEncryptionError):
        bwc.open_cipher_blob(json.dumps(sealed), item)


def test_data_envelope_namespace_is_checked():
    cek = bwc.Aes256GcmKey(b"k" * 32, b"i" * 16)
    envelope = bwc.seal_data_envelope({"version": "1"}, cek, namespace=99)
    with pytest.raises(ValueError, match="namespace"):
        bwc.open_data_envelope(envelope, cek, bwc.DATA_ENVELOPE_VAULT_ITEM)


def test_cose_algorithm_must_match_key():
    xchacha = bwc.encrypt_text("x", bwc.XChaCha20Poly1305Key(b"k" * 32, b"i" * 16))
    with pytest.raises(ValueError, match="does not match"):
        bwc.decrypt(xchacha, bwc.XAes256GcmKey(b"k" * 32, b"i" * 16))


@pytest.mark.parametrize("text", ["", "a", "x" * 32, "pässwörd ✓" * 20])
def test_xaes_encrypt_roundtrip(text):
    enc = bwc.encrypt_text(text, _xaes_user_key())
    assert bwc.decrypt(enc, _xaes_user_key()).decode() == text
    protected = bwc.cbor_decode(bwc.cbor_decode(base64.b64decode(enc[2:]))[0])
    assert protected[1] == bwc.COSE_ALG_XAES_256_GCM


def test_cbor_simple_values_and_floats_decode():
    assert bwc.cbor_decode(bytes.fromhex("83f4f5f6")) == [False, True, None]
    assert bwc.cbor_decode(bytes.fromhex("f93c00")) == 1.0
    assert bwc.cbor_decode(bwc.cbor_encode({"a": None, "b": True})) == {"a": None, "b": True}


def test_xaes_account_with_blob_ciphers_end_to_end(monkeypatch):
    """Login and sync a current-client V2 account (XAES user key, blob ciphers)."""
    sync = {
        "ciphers": [
            {"id": "c1", "type": 1, "name": None, "login": None, "key": XAES["item_key_enc"],
             "data": XAES["blob_login"]["data"]},
            {"id": "c2", "type": 2, "name": None, "login": None, "key": XAES["item_key_enc"],
             "data": XAES["blob_note"]["data"]},
            {"id": "c3", "type": 1, "name": bwc.encrypt_text("proj/prod/field", _xaes_user_key()),
             "login": {"password": XAES["field"]["enc"]}, "data": '{"password": "ignored"}'},
        ],
        "folders": [{"id": "f1", "name": XAES["folder"]["enc"]}],
    }

    def fake_post(url, **kwargs):
        response = Mock()
        response.raise_for_status = Mock()
        response.json = Mock(return_value={"access_token": "t", "Key": XAES["Key"]})
        return response

    def fake_get(url, **kwargs):
        response = Mock()
        response.raise_for_status = Mock()
        response.json = Mock(return_value=sync)
        return response

    monkeypatch.setattr("locke.vault.httpx.post", fake_post)
    monkeypatch.setattr("locke.vault.httpx.get", fake_get)
    monkeypatch.setattr(
        "locke.vault._make_master_key", lambda p, e: _make_master_key(p, e, XAES["kdf_iterations"])
    )

    client = VaultClient.connect_with("https://vault.example", XAES["email"], XAES["password"])
    login = XAES["blob_login"]
    assert client.get_secret(login["name"]) == login["password"]
    pair = client.get_secret_pair(login["name"])
    assert pair.username == login["username"]
    assert client.get_secret(XAES["blob_note"]["name"]) == XAES["blob_note"]["notes"]
    assert client.get_secret("proj/prod/field") == XAES["field"]["plaintext"]
