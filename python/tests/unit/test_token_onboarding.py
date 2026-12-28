"""Tests for 1Password service-account creation and OpenBao token storage."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from locke.cli.main import cli
from locke.errors import OnePasswordError, VaultAuthError
from locke.onepassword import (
    SERVICE_ACCOUNT_KEYSTORE_NAME,
    create_service_account,
    parse_vault_grant,
    read_item_field,
)
from locke.openbao import OpenBaoClient, profile_token_keystore

SA_TOKEN = "ops_" + "A" * 60
BAO_TOKEN = "s.bao-token-value"


class FakeRun:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(
            argv, self.returncode, stdout=self.stdout, stderr=self.stderr
        )


@pytest.fixture()
def keystore(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    store: dict[str, str] = {}
    monkeypatch.setattr("locke.keystore.get_credential", lambda n: store.get(n))
    monkeypatch.setattr(
        "locke.keystore.set_credential", lambda n, v: store.__setitem__(n, v)
    )
    monkeypatch.setattr(
        "locke.keystore.delete_credential", lambda n: store.pop(n, None)
    )
    return store


@pytest.fixture()
def fake_op(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("locke.onepassword.shutil.which", lambda _n: "op")


# --- vault grants -------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("Ops", "Ops:read_items"),
        ("Ops:write_items", "Ops:read_items,write_items"),
        ("Team Vault:read_items,share_items", "Team Vault:read_items,share_items"),
    ],
)
def test_parse_vault_grant(spec: str, expected: str) -> None:
    assert parse_vault_grant(spec) == expected


@pytest.mark.parametrize("spec", ["", ":read_items", "Ops:delete_items"])
def test_parse_vault_grant_rejects(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_vault_grant(spec)


# --- create_service_account ---------------------------------------------------


def test_create_parses_json_token_and_never_uses_stored_tokens(
    monkeypatch: pytest.MonkeyPatch, fake_op: None
) -> None:
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_should_not_be_used")
    fake = FakeRun(json.dumps({"name": "ci", "token": SA_TOKEN}))
    monkeypatch.setattr("locke.onepassword.subprocess.run", fake)

    token = create_service_account(
        "ci", ["Ops"], account="team.1password.com", expires_in="90d"
    )

    assert token == SA_TOKEN
    call = fake.calls[0]
    assert call["argv"][:4] == ["op", "service-account", "create", "ci"]
    assert ["--vault", "Ops:read_items"] == call["argv"][4:6]
    assert "--expires-in" in call["argv"] and "90d" in call["argv"]
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in call["env"]


def test_create_falls_back_to_token_in_text(
    monkeypatch: pytest.MonkeyPatch, fake_op: None
) -> None:
    monkeypatch.setattr(
        "locke.onepassword.subprocess.run",
        FakeRun(f"Service account created.\nToken: {SA_TOKEN}\n"),
    )
    assert create_service_account("ci", ["Ops"]) == SA_TOKEN


def test_create_failure_surfaces_reason(
    monkeypatch: pytest.MonkeyPatch, fake_op: None
) -> None:
    monkeypatch.setattr(
        "locke.onepassword.subprocess.run",
        FakeRun("", 1, "[ERROR] service accounts are not available on this plan"),
    )
    with pytest.raises(OnePasswordError, match="not available on this plan"):
        create_service_account("ci", ["Ops"])


def test_create_requires_a_vault() -> None:
    with pytest.raises(ValueError):
        create_service_account("ci", [])


def test_read_item_field(monkeypatch: pytest.MonkeyPatch, fake_op: None) -> None:
    fake = FakeRun(BAO_TOKEN + "\n")
    monkeypatch.setattr("locke.onepassword.subprocess.run", fake)
    assert read_item_field("Bao", "password", vault="Ops") == BAO_TOKEN
    assert fake.calls[0]["argv"][:5] == ["op", "item", "get", "Bao", "--fields"]
    assert "--reveal" in fake.calls[0]["argv"]


def test_read_item_field_error_has_no_value(
    monkeypatch: pytest.MonkeyPatch, fake_op: None
) -> None:
    monkeypatch.setattr("locke.onepassword.subprocess.run", FakeRun("", 1, "nope"))
    with pytest.raises(OnePasswordError, match="could not read field"):
        read_item_field("Bao")


# --- CLI: service-account create ---------------------------------------------


def test_cli_create_stores_token_without_printing_it(
    monkeypatch: pytest.MonkeyPatch, keystore: dict[str, str], fake_op: None
) -> None:
    monkeypatch.setattr(
        "locke.onepassword.subprocess.run", FakeRun(json.dumps({"token": SA_TOKEN}))
    )
    result = CliRunner().invoke(
        cli,
        [
            "onepassword",
            "service-account",
            "create",
            "ci",
            "--vault",
            "Ops",
            "--expires-in",
            "90d",
        ],
    )
    assert result.exit_code == 0, result.output
    assert keystore[SERVICE_ACCOUNT_KEYSTORE_NAME] == SA_TOKEN
    assert SA_TOKEN not in result.output
    assert "Ops:read_items" in result.output


def test_cli_create_refuses_to_overwrite(
    keystore: dict[str, str], fake_op: None
) -> None:
    keystore[SERVICE_ACCOUNT_KEYSTORE_NAME] = "ops_old"
    result = CliRunner().invoke(
        cli, ["onepassword", "service-account", "create", "ci", "--vault", "Ops"]
    )
    assert result.exit_code != 0
    assert "--replace" in result.output
    assert keystore[SERVICE_ACCOUNT_KEYSTORE_NAME] == "ops_old"


# --- OpenBao token storage -----------------------------------------------------


def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setenv("LOCKE_SETTINGS_FILE", str(path))
    from locke import settings

    settings.clear_cache()


PROFILE = """
[openbao_profiles.internal]
addr = "https://bao.example.internal"
mount = "kv"
token_keystore = "INTERNAL_BAO_TOKEN"
"""


class LookupResponse:
    def __init__(self, status: int = 200) -> None:
        self.status_code = status

    def raise_for_status(self) -> None: ...

    def json(self) -> dict:
        return {
            "data": {
                "id": BAO_TOKEN,
                "accessor": "acc",
                "display_name": "token-ci",
                "policies": ["default", "app"],
                "ttl": 3600,
            }
        }


def test_profile_token_keystore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _settings(
        tmp_path,
        monkeypatch,
        PROFILE + '\n[openbao_profiles.bare]\naddr = "https://b"\n',
    )
    assert profile_token_keystore("internal") == "INTERNAL_BAO_TOKEN"
    with pytest.raises(VaultAuthError, match="token_keystore"):
        profile_token_keystore("bare")


def test_lookup_self_drops_token_and_accessor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("locke.transport.httpx.get", lambda *_a, **_k: LookupResponse())
    info = OpenBaoClient("https://b", BAO_TOKEN).lookup_self()
    assert "id" not in info and "accessor" not in info
    assert info["display_name"] == "token-ci"


def test_cli_token_set_from_stdin_verifies_then_stores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keystore: dict[str, str]
) -> None:
    _settings(tmp_path, monkeypatch, PROFILE)
    seen: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> LookupResponse:
        seen["url"], seen["headers"] = url, kwargs["headers"]
        return LookupResponse()

    monkeypatch.setattr("locke.transport.httpx.get", fake_get)
    result = CliRunner().invoke(
        cli,
        ["openbao", "token", "set", "--profile", "internal"],
        input=f"{BAO_TOKEN}\n",
    )
    assert result.exit_code == 0, result.output
    assert keystore["INTERNAL_BAO_TOKEN"] == BAO_TOKEN
    assert seen["url"].endswith("/v1/auth/token/lookup-self")
    assert seen["headers"]["X-Vault-Token"] == BAO_TOKEN
    assert BAO_TOKEN not in result.output
    assert "token-ci" in result.output


def test_cli_token_set_rejected_token_is_not_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keystore: dict[str, str]
) -> None:
    _settings(tmp_path, monkeypatch, PROFILE)
    monkeypatch.setattr(
        "locke.transport.httpx.get", lambda *_a, **_k: LookupResponse(403)
    )
    result = CliRunner().invoke(
        cli, ["openbao", "token", "set", "--profile", "internal"], input="wrong\n"
    )
    assert result.exit_code != 0
    assert "INTERNAL_BAO_TOKEN" not in keystore


def test_cli_token_set_from_onepassword(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    keystore: dict[str, str],
    fake_op: None,
) -> None:
    _settings(tmp_path, monkeypatch, PROFILE)
    fake = FakeRun(BAO_TOKEN + "\n")
    monkeypatch.setattr("locke.onepassword.subprocess.run", fake)
    result = CliRunner().invoke(
        cli,
        [
            "openbao",
            "token",
            "set",
            "--profile",
            "internal",
            "--from-onepassword",
            "Internal Bao",
            "--op-vault",
            "Ops",
            "--no-verify",
        ],
    )
    assert result.exit_code == 0, result.output
    assert keystore["INTERNAL_BAO_TOKEN"] == BAO_TOKEN
    assert BAO_TOKEN not in result.output
    assert "Internal Bao" in fake.calls[0]["argv"]


def test_cli_token_status_and_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keystore: dict[str, str]
) -> None:
    _settings(tmp_path, monkeypatch, PROFILE)
    runner = CliRunner()
    assert (
        runner.invoke(
            cli, ["openbao", "token", "status", "--profile", "internal"]
        ).exit_code
        == 1
    )

    keystore["INTERNAL_BAO_TOKEN"] = BAO_TOKEN
    monkeypatch.setattr("locke.transport.httpx.get", lambda *_a, **_k: LookupResponse())
    status = runner.invoke(cli, ["openbao", "token", "status", "--profile", "internal"])
    assert status.exit_code == 0, status.output
    assert "accepted" in status.output and BAO_TOKEN not in status.output

    cleared = runner.invoke(cli, ["openbao", "token", "clear", "--profile", "internal"])
    assert cleared.exit_code == 0
    assert "INTERNAL_BAO_TOKEN" not in keystore
