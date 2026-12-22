"""HTTP transports for Locke's REST backends.

Most backends are reachable directly, and :class:`HttpxTransport` simply calls
``httpx``. Some services live on a private network that is only reachable
through an SSH bastion which refuses TCP forwarding (``ssh -W``, ``-L``, ``-D``
all fail with "administratively prohibited") but still allows running commands.
:class:`SshCurlTransport` covers that case: it runs ``curl`` *on the bastion*
over an ``ssh`` exec channel and returns the response as a normal
:class:`httpx.Response`, so the calling client cannot tell the difference.

Secrets never reach a command line on either side. The complete request —
URL, method, headers (including tokens) and body — travels as a curl config
file on stdin (``curl --config -``); the remote command line is always just
``curl --config -``.

Requirements on the bastion: ``curl`` on ``PATH`` and the private CA trusted by
it (or pass ``ca_file`` with a path on the bastion).
"""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

#: Marker written after the body so the status code can be split off reliably.
_STATUS_MARKER = "\n__LOCKE_HTTP_STATUS__:"


class TransportError(RuntimeError):
    """The request never produced an HTTP response (network, SSH, curl)."""


class Transport(Protocol):
    """Minimal request interface shared by all transports."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout: float = 10.0,
    ) -> httpx.Response: ...


class HttpxTransport:
    """Direct HTTP via ``httpx``."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout: float = 10.0,
    ) -> httpx.Response:
        method = method.upper()
        kwargs: dict[str, Any] = {"headers": dict(headers or {}), "timeout": timeout}
        if params:
            kwargs["params"] = dict(params)
        if method == "GET":
            return httpx.get(url, **kwargs)
        if json_body is not None:
            kwargs["json"] = json_body
        if method == "POST":
            return httpx.post(url, **kwargs)
        return httpx.request(method, url, **kwargs)


def _curl_quote(value: str) -> str:
    """Quote a value for a curl config file (double-quoted, escaped)."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


@dataclass
class SshCurlTransport:
    """Run each request as ``curl`` on an SSH host.

    ``host`` is anything ``ssh`` accepts (an alias from ``~/.ssh/config`` is
    the usual choice). ``ssh_args`` are inserted before the host, e.g.
    ``["-p", "2222"]``. ``ca_file`` is a CA bundle path *on the remote host*.
    """

    host: str
    ssh_command: str = "ssh"
    ssh_args: Sequence[str] = field(default_factory=tuple)
    curl_command: str = "curl"
    ca_file: str | None = None
    connect_timeout: int = 15

    def build_config(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout: float = 10.0,
    ) -> str:
        """Return the curl config text for one request (contains secrets)."""
        request = httpx.Request(method.upper(), url, params=dict(params or {}))
        lines = [
            f"url = {_curl_quote(str(request.url))}",
            f"request = {_curl_quote(request.method)}",
            "silent",
            "show-error",
            f"max-time = {max(1, int(timeout))}",
            f"write-out = {_curl_quote(_STATUS_MARKER + '%{http_code}')}",
        ]
        for name, value in (headers or {}).items():
            if "\n" in name or "\n" in value or "\r" in value:
                raise ValueError(f"header {name!r} contains a line break")
            lines.append(f"header = {_curl_quote(f'{name}: {value}')}")
        if json_body is not None:
            lines.append(f"header = {_curl_quote('Content-Type: application/json')}")
            body = json.dumps(json_body, separators=(",", ":"))
            lines.append(f"data-binary = {_curl_quote(body)}")
        if self.ca_file:
            lines.append(f"cacert = {_curl_quote(self.ca_file)}")
        return "\n".join(lines) + "\n"

    def command(self) -> list[str]:
        """Return the local ``ssh`` argv (never contains secrets)."""
        ssh = shutil.which(self.ssh_command) or self.ssh_command
        return [
            ssh,
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.connect_timeout}",
            *self.ssh_args,
            self.host,
            f"{shlex.quote(self.curl_command)} --config -",
        ]

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout: float = 10.0,
    ) -> httpx.Response:
        config = self.build_config(
            method,
            url,
            headers=headers,
            params=params,
            json_body=json_body,
            timeout=timeout,
        )
        try:
            result = subprocess.run(
                self.command(),
                input=config.encode("utf-8"),
                capture_output=True,
                timeout=timeout + self.connect_timeout + 5,
                check=False,
            )
        except FileNotFoundError as exc:
            raise TransportError(f"ssh client not found: {self.ssh_command}") from exc
        except subprocess.TimeoutExpired as exc:
            raise TransportError(f"request via {self.host} timed out") from exc

        stderr = result.stderr.decode("utf-8", "replace").strip()
        if result.returncode == 255:
            raise TransportError(f"ssh to {self.host} failed: {stderr or 'exit 255'}")
        if result.returncode != 0:
            raise TransportError(
                f"curl on {self.host} failed (exit {result.returncode}): "
                f"{stderr or 'no error output'}"
            )

        marker = _STATUS_MARKER.encode("utf-8")
        body, sep, status = result.stdout.rpartition(marker)
        if not sep:
            raise TransportError(f"curl on {self.host} returned no status code")
        try:
            status_code = int(status.strip() or b"0")
        except ValueError as exc:
            raise TransportError(
                f"curl on {self.host} returned an invalid status code"
            ) from exc
        if status_code == 0:
            raise TransportError(f"curl on {self.host} got no HTTP response")

        return httpx.Response(
            status_code,
            content=body,
            request=httpx.Request(method.upper(), url, params=dict(params or {})),
        )


def make_transport(via_ssh: str | None = None, **kwargs: Any) -> Transport:
    """Return an SSH transport for ``via_ssh`` or the direct transport."""
    if via_ssh:
        return SshCurlTransport(host=via_ssh, **kwargs)
    return HttpxTransport()
