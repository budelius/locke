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
