"""Tests for the SSH bastion transport and its use by the OpenBao client."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from locke.errors import VaultAuthError
from locke.openbao import OpenBaoClient
from locke.transport import (
    _STATUS_MARKER,
    HttpxTransport,
    SshCurlTransport,
    TransportError,
    make_transport,
)

TOKEN = "s.super-secret-token"


class FakeRun:
    """Stand-in for subprocess.run that records the call."""

    def __init__(self, stdout: bytes, returncode: int = 0, stderr: bytes = b""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(
            argv, self.returncode, stdout=self.stdout, stderr=self.stderr
        )


def _reply(body: bytes, status: int) -> bytes:
    return body + _STATUS_MARKER.encode() + str(status).encode()


def test_make_transport_picks_ssh_only_when_host_given() -> None:
    assert isinstance(make_transport(None), HttpxTransport)
    ssh = make_transport("bastion", ca_file="/etc/ssl/ca.pem")
    assert isinstance(ssh, SshCurlTransport)
    assert ssh.host == "bastion"
    assert ssh.ca_file == "/etc/ssl/ca.pem"


def test_token_and_body_go_to_stdin_never_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRun(_reply(b'{"ok":true}', 200))
    monkeypatch.setattr("locke.transport.subprocess.run", fake)
    transport = SshCurlTransport("bastion")

    response = transport.request(
        "POST",
        "https://bao.example.internal/v1/kv/data/app",
        headers={"X-Vault-Token": TOKEN},
        json_body={"data": {"password": 'p"w\\d'}},
    )

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    call = fake.calls[0]
    argv = call["argv"]
    assert argv[-2:] == ["bastion", "curl --config -"]
    assert all(TOKEN not in part for part in argv)
    config = call["input"].decode()
    assert f'header = "X-Vault-Token: {TOKEN}"' in config
    assert 'request = "POST"' in config
    assert 'url = "https://bao.example.internal/v1/kv/data/app"' in config
    # JSON body is escaped for the curl config's double-quoted string.
    assert (
        'data-binary = "{\\"data\\":{\\"password\\":\\"p\\\\\\"w\\\\\\\\d\\"}}"'
        in config
    )
    assert "BatchMode=yes" in argv


def test_query_params_are_encoded_into_url(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRun(_reply(b"{}", 200))
    monkeypatch.setattr("locke.transport.subprocess.run", fake)

    SshCurlTransport("bastion", ca_file="/ca.pem").request(
        "GET", "https://h/v1/kv/metadata/app", params={"list": "true"}
    )

    config = fake.calls[0]["input"].decode()
    assert 'url = "https://h/v1/kv/metadata/app?list=true"' in config
    assert 'cacert = "/ca.pem"' in config


def test_http_error_status_is_returned_not_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "locke.transport.subprocess.run", FakeRun(_reply(b'{"errors":[]}', 404))
    )
    response = SshCurlTransport("bastion").request("GET", "https://h/x")
    assert response.status_code == 404


def test_body_containing_marker_text_still_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b"a" + _STATUS_MARKER.encode() + b"999 tail"
    monkeypatch.setattr("locke.transport.subprocess.run", FakeRun(_reply(body, 201)))
    response = SshCurlTransport("bastion").request("GET", "https://h/x")
    assert response.status_code == 201
    assert response.content == body


def test_ssh_failure_raises_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "locke.transport.subprocess.run",
        FakeRun(b"", returncode=255, stderr=b"Connection refused"),
    )
    with pytest.raises(TransportError, match="ssh to bastion failed: Connection"):
        SshCurlTransport("bastion").request("GET", "https://h/x")


def test_curl_failure_raises_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "locke.transport.subprocess.run",
        FakeRun(b"", returncode=60, stderr=b"SSL certificate problem"),
    )
    with pytest.raises(TransportError, match="exit 60"):
        SshCurlTransport("bastion").request("GET", "https://h/x")


def test_header_with_line_break_is_refused() -> None:
    with pytest.raises(ValueError):
        SshCurlTransport("bastion").build_config(
            "GET", "https://h/x", headers={"X-Vault-Token": "a\nurl = evil"}
        )


def test_openbao_client_reads_through_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRun(_reply(b'{"data":{"data":{"username":"u","token":"t"}}}', 200))
    monkeypatch.setattr("locke.transport.subprocess.run", fake)
    client = OpenBaoClient(
        "https://bao.example.internal",
        TOKEN,
        mount="kv",
        transport=SshCurlTransport("bastion"),
    )

    assert client.read_data("app/registry") == {"username": "u", "token": "t"}
    config = fake.calls[0]["input"].decode()
    assert "/v1/kv/data/app/registry" in config


def test_list_uses_get_with_list_param(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class Response:
        status_code = 200

        def raise_for_status(self) -> None: ...

        def json(self) -> dict:
            return {"data": {"keys": ["a", "b/"]}}

    def fake_get(url: str, **kwargs: Any) -> Response:
        seen["url"] = url
        seen["params"] = kwargs.get("params")
        return Response()

    monkeypatch.setattr("locke.transport.httpx.get", fake_get)
    client = OpenBaoClient("https://bao.example", "tok", mount="kv")

    assert client.list_keys("app") == ["a", "b/"]
    assert seen["url"] == "https://bao.example/v1/kv/metadata/app"
    assert seen["params"] == {"list": "true"}


# --- profiles ---------------------------------------------------------------


def _write_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setenv("LOCKE_SETTINGS_FILE", str(path))
    from locke import settings

    settings.clear_cache()
    return path


PROFILE = """
vault_url = "https://vw.example"

[openbao_profiles.internal]
addr = "https://bao.example.internal/"
mount = "kv"
via_ssh = "bastion"
ca_file = "/etc/ssl/internal-ca.pem"
token_keystore = "INTERNAL_BAO_TOKEN"
"""


def test_profile_builds_ssh_client_with_keystore_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_settings(tmp_path, monkeypatch, PROFILE)
    monkeypatch.setenv("VAULT_TOKEN", "token-for-another-server")
    monkeypatch.setattr(
        "locke.keystore.get_credential",
        lambda name: TOKEN if name == "INTERNAL_BAO_TOKEN" else None,
    )

    client = OpenBaoClient.connect(profile="internal")

    assert client.addr == "https://bao.example.internal"
    assert client.mount == "kv"
    assert client.token == TOKEN
    assert isinstance(client.transport, SshCurlTransport)
    assert client.transport.host == "bastion"
    assert client.transport.ca_file == "/etc/ssl/internal-ca.pem"


def test_profile_missing_keystore_entry_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_settings(tmp_path, monkeypatch, PROFILE)
    monkeypatch.setattr("locke.keystore.get_credential", lambda _name: None)
    with pytest.raises(VaultAuthError, match="INTERNAL_BAO_TOKEN"):
        OpenBaoClient.from_profile("internal")


def test_unknown_profile_lists_known_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_settings(tmp_path, monkeypatch, PROFILE)
    with pytest.raises(VaultAuthError, match="known: internal"):
        OpenBaoClient.from_profile("nope")


def test_token_in_profile_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_settings(
        tmp_path,
        monkeypatch,
        '[openbao_profiles.p]\naddr = "https://b"\ntoken = "leaked"\n',
    )
    for name in ("LOCKE_OPENBAO_TOKEN", "OPENBAO_TOKEN", "VAULT_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(VaultAuthError, match="TOKEN"):
        OpenBaoClient.from_profile("p")


def test_config_set_preserves_profile_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_settings(tmp_path, monkeypatch, PROFILE)
    from locke import settings

    settings.set_setting("onepassword_vault", "Ops")
    settings.clear_cache()

    tables = settings.load_table("openbao_profiles")
    assert tables["internal"]["via_ssh"] == "bastion"
    assert tables["internal"]["token_keystore"] == "INTERNAL_BAO_TOKEN"
    assert settings.load_settings()["vault_url"] == "https://vw.example"
    assert settings.load_settings()["onepassword_vault"] == "Ops"
    assert "[openbao_profiles.internal]" in path.read_text(encoding="utf-8")


# --- CLI ----------------------------------------------------------------------


def test_cli_get_arbitrary_field_via_profile_and_token_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from locke.cli.main import cli

    _write_settings(tmp_path, monkeypatch, PROFILE)
    fake = FakeRun(_reply(b'{"data":{"data":{"robot_secret":"r0b0t"}}}', 200))
    monkeypatch.setattr("locke.transport.subprocess.run", fake)

    result = CliRunner().invoke(
        cli,
        [
            "openbao",
            "get",
            "app/registry",
            "--profile",
            "internal",
            "--token-stdin",
            "--field",
            "robot_secret",
        ],
        input=f"{TOKEN}\n",
    )

    assert result.exit_code == 0, result.output
    assert result.output.strip() == "r0b0t"
    assert TOKEN in fake.calls[0]["input"].decode()
    assert all(TOKEN not in part for part in fake.calls[0]["argv"])


def test_cli_get_unknown_field_lists_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from locke.cli.main import cli

    _write_settings(tmp_path, monkeypatch, PROFILE)
    monkeypatch.setattr(
        "locke.transport.subprocess.run",
        FakeRun(_reply(b'{"data":{"data":{"a":"1","b":"2"}}}', 200)),
    )
    result = CliRunner().invoke(
        cli,
        [
            "openbao",
            "get",
            "x",
            "--profile",
            "internal",
            "--token",
            "t",
            "--field",
            "c",
        ],
    )
    assert result.exit_code != 0
    assert "fields: a, b" in result.output


def test_cli_get_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from locke.cli.main import cli

    _write_settings(tmp_path, monkeypatch, PROFILE)
    monkeypatch.setattr(
        "locke.transport.subprocess.run",
        FakeRun(_reply(b'{"data":{"data":{"b":"2","a":"1"}}}', 200)),
    )
    result = CliRunner().invoke(
        cli, ["openbao", "get", "x", "--profile", "internal", "--token", "t", "--json"]
    )
    assert result.exit_code == 0, result.output
    assert '"a": "1"' in result.output


def test_cli_list_via_ssh_without_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    from locke.cli.main import cli

    # The CLI exports its options into os.environ; register them with
    # monkeypatch so they are removed again after the test.
    for name in (
        "LOCKE_OPENBAO_PROFILE",
        "LOCKE_OPENBAO_VIA_SSH",
        "LOCKE_OPENBAO_ADDR",
        "LOCKE_OPENBAO_MOUNT",
        "LOCKE_OPENBAO_TOKEN",
        "LOCKE_OPENBAO_CA_FILE",
    ):
        # setenv first: delenv alone does not record a variable that was absent.
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    fake = FakeRun(_reply(b'{"data":{"keys":["app/","other"]}}', 200))
    monkeypatch.setattr("locke.transport.subprocess.run", fake)

    result = CliRunner().invoke(
        cli,
        [
            "openbao",
            "list",
            "--addr",
            "https://bao.example.internal",
            "--mount",
            "kv",
            "--via-ssh",
            "bastion",
            "--token-stdin",
        ],
        input=f"{TOKEN}\n",
    )

    assert result.exit_code == 0, result.output
    assert result.output.split() == ["app/", "other"]
    assert "metadata/?list=true" in fake.calls[0]["input"].decode()
