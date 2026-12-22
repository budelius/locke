"""OpenBao KV client.

Provides a small Locke-native interface over OpenBao's HTTP API. The client is
intentionally shaped like :mod:`locke.vault` so applications can migrate from
Vaultwarden to OpenBao without changing every call site.

Environment variables:
- ``LOCKE_OPENBAO_ADDR`` / ``OPENBAO_ADDR`` / ``VAULT_ADDR``: OpenBao base URL.
- ``LOCKE_OPENBAO_TOKEN`` / ``OPENBAO_TOKEN`` / ``VAULT_TOKEN``: token.
- ``LOCKE_OPENBAO_MOUNT``: KV mount name, default ``secret``.
- ``LOCKE_OPENBAO_KV_VERSION``: ``2`` (default) or ``1``.
- ``LOCKE_OPENBAO_VIA_SSH``: SSH host to run requests from (see
  :mod:`locke.transport`), for servers only reachable through a bastion.
- ``LOCKE_OPENBAO_CA_FILE``: CA bundle path on that SSH host (optional).

Named profiles in the user settings file bundle these per server, so several
servers can be used side by side without juggling environment variables::

    # ~/.config/locke/config.toml
    [openbao_profiles.internal]
    addr = "https://bao.example.internal"
    mount = "kv"
    via_ssh = "bastion"                     # optional
    token_keystore = "INTERNAL_BAO_TOKEN"   # OS keystore entry holding the token

The token itself never goes into the settings file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from locke.errors import SecretNotFoundError, VaultAuthError
from locke.transport import HttpxTransport, Transport, make_transport
from locke.vault import PLACEHOLDER_VALUE, CredentialPair, is_placeholder

#: Keys a profile may define. ``token`` is deliberately absent.
PROFILE_KEYS = frozenset(
    {"addr", "mount", "kv_version", "via_ssh", "ca_file", "token_keystore"}
)


class OpenBaoError(RuntimeError):
    """Base OpenBao client error."""


@dataclass
class OpenBaoClient:
    """HTTP client for OpenBao KV secrets."""

    addr: str
    token: str
    mount: str = "secret"
    kv_version: int = 2
    timeout: float = 10.0
    transport: Transport = field(default_factory=HttpxTransport, repr=False)

    @classmethod
    def connect(cls, profile: str | None = None) -> OpenBaoClient:
        """Create a client from a named profile or environment variables.

        With ``profile``, the profile's values win over the environment, so a
        token exported for another server is not sent to this one when the
        profile names a ``token_keystore`` entry. Without
        it, ``LOCKE_OPENBAO_PROFILE`` selects a profile; otherwise only the
        environment is used.
        """
        profile = profile or os.environ.get("LOCKE_OPENBAO_PROFILE") or None
        if profile:
            return cls.from_profile(profile)
        addr = _first_env("LOCKE_OPENBAO_ADDR", "OPENBAO_ADDR", "VAULT_ADDR")
        token = _first_env("LOCKE_OPENBAO_TOKEN", "OPENBAO_TOKEN", "VAULT_TOKEN")
        mount = os.environ.get("LOCKE_OPENBAO_MOUNT", "secret")
        kv_version_raw = os.environ.get("LOCKE_OPENBAO_KV_VERSION", "2")
        return cls._build(
            addr=addr,
            token=token,
            mount=mount,
            kv_version_raw=kv_version_raw,
            via_ssh=os.environ.get("LOCKE_OPENBAO_VIA_SSH") or None,
            ca_file=os.environ.get("LOCKE_OPENBAO_CA_FILE") or None,
        )

    @classmethod
    def from_profile(cls, name: str, token: str | None = None) -> OpenBaoClient:
        """Create a client from ``[openbao_profiles.<name>]`` in the settings.

        The token is, in order: the ``token`` argument; the OS keystore entry
        named by the profile's ``token_keystore``; and only for profiles
        without ``token_keystore``, the usual token environment variables.
        """
        from locke.settings import load_table

        profiles = load_table("openbao_profiles")
        raw = profiles.get(name)
        if not isinstance(raw, dict):
            known = ", ".join(sorted(profiles)) or "none"
            raise VaultAuthError(
                "openbao", f"OpenBao profile '{name}' not found (known: {known})"
            )
        unknown = set(raw) - PROFILE_KEYS
        if unknown:
            raise VaultAuthError(
                "openbao",
                f"OpenBao profile '{name}' has unsupported keys: "
                + ", ".join(sorted(unknown)),
            )
        keystore_name = str(raw.get("token_keystore") or "")
        if not token and not keystore_name:
            token = _first_env("LOCKE_OPENBAO_TOKEN", "OPENBAO_TOKEN", "VAULT_TOKEN")
        if not token and keystore_name:
            from locke.keystore import get_credential

            token = get_credential(keystore_name) or ""
            if not token:
                raise VaultAuthError(
                    str(raw.get("addr", "openbao")),
                    f"OS keystore entry '{keystore_name}' is empty or missing "
                    f"(locke keystore set {keystore_name} --stdin)",
                )
        return cls._build(
            addr=str(raw.get("addr") or ""),
            token=token,
            mount=str(raw.get("mount") or "secret"),
            kv_version_raw=str(raw.get("kv_version") or "2"),
            via_ssh=str(raw.get("via_ssh") or "") or None,
            ca_file=str(raw.get("ca_file") or "") or None,
        )

    @classmethod
    def _build(
        cls,
        *,
        addr: str,
        token: str,
        mount: str,
        kv_version_raw: str,
        via_ssh: str | None,
        ca_file: str | None,
    ) -> OpenBaoClient:
        if not addr:
            raise VaultAuthError(
                "openbao", "LOCKE_OPENBAO_ADDR/OPENBAO_ADDR/VAULT_ADDR is not set"
            )
        if not token:
            raise VaultAuthError(
                addr, "LOCKE_OPENBAO_TOKEN/OPENBAO_TOKEN/VAULT_TOKEN is not set"
            )
        try:
            kv_version = int(kv_version_raw)
        except ValueError as exc:
            raise VaultAuthError(
                addr, "LOCKE_OPENBAO_KV_VERSION must be 1 or 2"
            ) from exc
        if kv_version not in {1, 2}:
            raise VaultAuthError(addr, "LOCKE_OPENBAO_KV_VERSION must be 1 or 2")
        transport = (
            make_transport(via_ssh, ca_file=ca_file) if via_ssh else HttpxTransport()
        )
        return cls(
            addr=addr.rstrip("/"),
            token=token,
            mount=mount.strip("/"),
            kv_version=kv_version,
            transport=transport,
        )

    def lookup_self(self) -> dict[str, Any]:
        """Return metadata about the current token (never the token itself)."""
        response = self.transport.request(
            "GET",
            f"{self.addr}/v1/auth/token/lookup-self",
            headers=self._headers(),
            timeout=self.timeout,
        )
        if response.status_code in {401, 403}:
            raise VaultAuthError(
                self.addr, f"OpenBao rejected the token ({response.status_code})"
            )
        response.raise_for_status()
        data = dict(response.json().get("data") or {})
        for secret_key in ("id", "accessor"):
            data.pop(secret_key, None)
        return data

    def read_data(self, path: str) -> dict[str, Any]:
        """Return every field stored at ``path``."""
        return dict(self._read(path))

    def list_keys(self, prefix: str = "") -> list[str]:
        """Return the direct children of ``prefix`` (folders end with ``/``)."""
        return self._list_once(prefix.strip("/"))

    def list_paths(self, prefix: str = "") -> list[str]:
        """Return every secret path below ``prefix``, walking sub-folders."""
        return self._list_paths(prefix.strip("/"))

    def get_secret(self, path: str) -> str:
        """Return the string secret at ``path``.

        KV v2 payloads may be either ``{"value": "..."}`` or a raw string-ish
        value. ``password`` is also accepted to ease pair migration.
        """
        data = self._read(path)
        value = data.get("value", data.get("password", ""))
        if value is None:
            value = ""
        value = str(value)
        if is_placeholder(value):
            # Keep behavior aligned with Vaultwarden: placeholders are returned
            # but callers can detect them with ``locke.is_placeholder``.
            pass
        return value

    def set_secret(self, path: str, value: str | None = None, **_: Any) -> str:
        """Create or update a string secret at ``path``."""
        self._write(path, {"value": value or PLACEHOLDER_VALUE})
        return "updated"

    def get_secret_pair(self, path: str) -> CredentialPair:
        """Return username + password stored at ``path``."""
        data = self._read(path)
        password = data.get("password", data.get("value", ""))
        return CredentialPair(
            username=str(data["username"])
            if data.get("username") is not None
            else None,
            password=str(password or ""),
        )

    def set_secret_pair(
        self, path: str, username: str, password: str | None = None, **_: Any
    ) -> str:
        """Create or update username + password at ``path``."""
        self._write(
            path, {"username": username, "password": password or PLACEHOLDER_VALUE}
        )
        return "updated"

    def list_secrets(self, prefix: str = "") -> dict[str, str]:
        """Best-effort recursive list of secrets under ``prefix``.

        Requires the token to have ``list`` capability on the KV metadata path.
        """
        out: dict[str, str] = {}
        for path in self._list_paths(prefix.strip("/")):
            try:
                out[path] = self.get_secret(path)
            except SecretNotFoundError:
                continue
        return out

    def _headers(self) -> dict[str, str]:
        return {"X-Vault-Token": self.token}

    def _secret_url(self, path: str) -> str:
        path = path.strip("/")
        if self.kv_version == 2:
            return f"{self.addr}/v1/{self.mount}/data/{path}"
        return f"{self.addr}/v1/{self.mount}/{path}"

    def _metadata_url(self, path: str) -> str:
        path = path.strip("/")
        if self.kv_version == 2:
            return f"{self.addr}/v1/{self.mount}/metadata/{path}"
        return f"{self.addr}/v1/{self.mount}/{path}"

    def _read(self, path: str) -> dict[str, Any]:
        response = self.transport.request(
            "GET", self._secret_url(path), headers=self._headers(), timeout=self.timeout
        )
        if response.status_code == 404:
            raise SecretNotFoundError(path)
        if response.status_code in {401, 403}:
            raise VaultAuthError(
                self.addr, f"OpenBao denied secret read ({response.status_code})"
            )
        response.raise_for_status()
        payload = response.json().get("data", {})
        if self.kv_version == 2:
            payload = payload.get("data", {})
        if isinstance(payload, dict):
            return payload
        return {"value": payload}

    def _write(self, path: str, data: dict[str, Any]) -> None:
        payload = {"data": data} if self.kv_version == 2 else data
        response = self.transport.request(
            "POST",
            self._secret_url(path),
            headers=self._headers(),
            json_body=payload,
            timeout=self.timeout,
        )
        if response.status_code in {401, 403}:
            raise VaultAuthError(
                self.addr, f"OpenBao denied secret write ({response.status_code})"
            )
        response.raise_for_status()

    def _list_once(self, prefix: str) -> list[str]:
        # ``GET ?list=true`` is equivalent to the ``LIST`` verb and survives
        # proxies and ingresses that reject non-standard HTTP methods.
        response = self.transport.request(
            "GET",
            self._metadata_url(prefix),
            headers=self._headers(),
            params={"list": "true"},
            timeout=self.timeout,
        )
        if response.status_code == 404:
            return []
        if response.status_code in {401, 403}:
            raise VaultAuthError(
                self.addr, f"OpenBao denied secret list ({response.status_code})"
            )
        response.raise_for_status()
        return [str(key) for key in response.json().get("data", {}).get("keys", [])]

    def _list_paths(self, prefix: str) -> list[str]:
        paths: list[str] = []
        for key in self._list_once(prefix):
            child = f"{prefix.rstrip('/')}/{key}" if prefix else key
            if child.endswith("/"):
                paths.extend(self._list_paths(child.rstrip("/")))
            else:
                paths.append(child)
        return paths


def profile_token_keystore(name: str) -> str:
    """Return the OS keystore entry name a profile reads its token from."""
    from locke.settings import load_table

    profiles = load_table("openbao_profiles")
    raw = profiles.get(name)
    if not isinstance(raw, dict):
        known = ", ".join(sorted(profiles)) or "none"
        raise VaultAuthError(
            "openbao", f"OpenBao profile '{name}' not found (known: {known})"
        )
    entry = str(raw.get("token_keystore") or "")
    if not entry:
        raise VaultAuthError(
            str(raw.get("addr", "openbao")),
            f"OpenBao profile '{name}' has no token_keystore; add e.g. "
            f'token_keystore = "{name.upper().replace("-", "_")}_OPENBAO_TOKEN"',
        )
    return entry


def _first_env(*names: str) -> str:
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return ""


def get_openbao_secret(path: str) -> str:
    """Retrieve an OpenBao KV secret by path."""
    return OpenBaoClient.connect().get_secret(path)


def set_openbao_secret(path: str, value: str | None = None, **kwargs: Any) -> str:
    """Create or update an OpenBao KV secret by path."""
    return OpenBaoClient.connect().set_secret(path, value, **kwargs)


def get_openbao_secret_pair(path: str) -> CredentialPair:
    """Retrieve username + password stored in one OpenBao secret."""
    return OpenBaoClient.connect().get_secret_pair(path)


def set_openbao_secret_pair(
    path: str, username: str, password: str | None = None, **kwargs: Any
) -> str:
    """Create or update username + password in one OpenBao secret."""
    return OpenBaoClient.connect().set_secret_pair(path, username, password, **kwargs)
