"""CLI tests for `locke keystore set --stdin`."""

from click.testing import CliRunner

import locke.cli.keystore as ks_cli
from locke.cli.main import cli


def _capture(monkeypatch):
    stored = {}
    monkeypatch.setattr(ks_cli, "set_credential", lambda n, v: stored.__setitem__(n, v))
    return stored


def test_set_stdin_reads_first_line_without_newline(monkeypatch):
    stored = _capture(monkeypatch)
    result = CliRunner().invoke(cli, ["keystore", "set", "TOKEN", "--stdin"], input="s3cret\nignored\n")
    assert result.exit_code == 0, result.output
    assert stored == {"TOKEN": "s3cret"}
    assert "s3cret" not in result.output


def test_set_stdin_handles_crlf_and_no_trailing_newline(monkeypatch):
    stored = _capture(monkeypatch)
    assert CliRunner().invoke(cli, ["keystore", "set", "A", "--stdin"], input="v1\r\n").exit_code == 0
    assert CliRunner().invoke(cli, ["keystore", "set", "B", "--stdin"], input="v2").exit_code == 0
    assert stored == {"A": "v1", "B": "v2"}


def test_set_stdin_rejects_empty(monkeypatch):
    stored = _capture(monkeypatch)
    result = CliRunner().invoke(cli, ["keystore", "set", "TOKEN", "--stdin"], input="\n")
    assert result.exit_code == 1
    assert stored == {}


def test_set_value_sources_are_exclusive(monkeypatch):
    stored = _capture(monkeypatch)
    result = CliRunner().invoke(cli, ["keystore", "set", "T", "--stdin", "--value", "x"], input="y\n")
    assert result.exit_code == 1
    assert stored == {}


def test_set_without_source_still_errors(monkeypatch):
    _capture(monkeypatch)
    assert CliRunner().invoke(cli, ["keystore", "set", "T"]).exit_code == 1
