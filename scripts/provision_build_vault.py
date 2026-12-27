#!/usr/bin/env python3
"""Provision the Vaultwarden build account and fill its vault with build secrets.

Build machines (budbot, Agent Ctrl nodes) need the App Store Connect key, the
signing certificates and a few test credentials, but must not hold the owner's
master password. This script gives them a separate Vaultwarden account whose
own vault contains copies of the build secrets only: ``stozn-build/...`` plus\nthe ``stoz3n-ios-chat/appstoreconnect/...`` items the deploy scripts read.
Existing locke works unchanged on those machines: point ``LOCKE_VAULT_USERNAME``
at the build account and ``locke vault get`` returns them.

What it does (idempotent; rerun it to refresh the copies):

1. Signs in to the owner account (locke's usual ``LOCKE_VAULT_*`` variables,
   optionally read from ``--env-file``).
2. Creates or reuses the build account's master password, stored in the owner
   vault as ``stozn-build/vaultwarden/master-password`` *before* the account
   exists, so it can never be lost.
3. If the build account does not exist yet: invites it through the admin API
   (sign-ups stay disabled) and registers it with client-side generated keys.
4. Collects the build secrets (owner vault, the local ``.p8`` file, and the
   signing files on ``--source-host``) and creates or updates them in the build
   vault.
5. Switches each ``--install-host`` to the build account: the password goes into
   the login keychain (service ``locke``) through a job in the desktop session,
   because SSH sessions cannot write it, and ``vault_email`` in
   ``~/.config/locke/config.toml`` is changed (backup:
   ``config.toml.before-build-vault``). It then checks that locke reads the App
   Store Connect key id there, and restores the settings if not.

It never prints a secret value, only item names and counts.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import secrets
import subprocess
import sys
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from locke.vault import (
    CLIENT_HEADERS,
    VaultClient,
    _decrypt_cipher_string,
    _make_master_key,
    _stretch_master_key,
)

PREFIX = "stozn-build"
# Owner items copied under their own names, because build scripts read them so
# (scripts/lib/app-store-connect-auth.sh in stoz3n-ios-chat).
OWNER_COPY_PREFIXES = ("stoz3n-ios-chat/appstoreconnect/",)
KDF_ITERATIONS = 600_000
PASSWORD_ITEM = f"{PREFIX}/vaultwarden/master-password"
EMAIL_ITEM = f"{PREFIX}/vaultwarden/email"

# App Store Connect key: ids are not secret; the .p8 is.
ASC_KEY_ID = "D38J4QF983"
ASC_ISSUER_ID = "69a6de71-a219-47e3-e053-5b8c7c11a4d1"


def log(msg: str) -> None:
    print(f"[build-vault] {msg}", flush=True)


def load_env_file(path: Path) -> None:
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        line = line.removeprefix("export ")
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key.strip(), value)


# --- Bitwarden crypto -------------------------------------------------------

def enc_bytes(data: bytes, enc_key: bytes, mac_key: bytes) -> str:
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return f"2.{b64(iv)}|{b64(ct)}|{b64(mac)}"


def enc_str(text: str, keys: tuple[bytes, bytes]) -> str:
    return enc_bytes(text.encode("utf-8"), *keys)


def password_hash(password: str, email: str) -> str:
    master_key = _make_master_key(password, email, KDF_ITERATIONS)
    hashed = hashlib.pbkdf2_hmac("sha256", master_key, password.encode("utf-8"), 1)
    return base64.b64encode(hashed).decode("ascii")


def registration_payload(email: str, password: str) -> dict:
    master_key = _make_master_key(password, email, KDF_ITERATIONS)
    stretched = _stretch_master_key(master_key)
    user_key = os.urandom(64)
    user_keys = (user_key[:32], user_key[32:])
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_der = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "email": email,
        "name": "STOZN Build",
        "masterPasswordHash": password_hash(password, email),
        "masterPasswordHint": None,
        "key": enc_bytes(user_key, *stretched),
        "kdf": 0,
        "kdfIterations": KDF_ITERATIONS,
        "keys": {
            "publicKey": base64.b64encode(public_der).decode("ascii"),
            "encryptedPrivateKey": enc_bytes(private_der, *user_keys),
        },
    }


# --- Vault access -------------------------------------------------------------

class Vault:
    """Personal-cipher view of one signed-in account."""

    def __init__(self, client: VaultClient):
        self.base = client._base_url
        self.headers = client._headers
        self.keys = (client._enc_key, client._mac_key)

    def _dec(self, value: str | None) -> str | None:
        return _decrypt_cipher_string(value, *self.keys)

    def ciphers(self) -> list[dict]:
        r = httpx.get(f"{self.base}/api/sync", headers=self.headers, timeout=30)
        r.raise_for_status()
        out = []
        for c in r.json().get("ciphers", []):
            if c.get("organizationId") or c.get("deletedDate"):
                continue
            name = self._dec(c.get("name"))
            if not name:
                continue
            login = c.get("login") or {}
            fields = {
                self._dec(f.get("name")): self._dec(f.get("value"))
                for f in (c.get("fields") or [])
            }
            out.append({
                "id": c["id"],
                "name": name,
                "password": self._dec(login.get("password")),
                "notes": self._dec(c.get("notes")),
                "fields": fields,
            })
        return out

    def upsert_note(self, name: str, value: str, existing: dict | None) -> str:
        body = {
            "type": 2,
            "name": enc_str(name, self.keys),
            "notes": enc_str(value, self.keys),
            "secureNote": {"type": 0},
            "folderId": None,
            "favorite": False,
            "reprompt": 0,
        }
        if existing is None:
            r = httpx.post(f"{self.base}/api/ciphers", headers=self.headers, json=body, timeout=30)
            r.raise_for_status()
            return "created"
        current = existing.get("notes") or existing.get("password")
        if current == value:
            return "unchanged"
        r = httpx.put(
            f"{self.base}/api/ciphers/{existing['id']}", headers=self.headers, json=body, timeout=30,
        )
        r.raise_for_status()
        return "updated"


def by_name(items: list[dict]) -> dict[str, dict]:
    return {i["name"]: i for i in items}


def value_of(item: dict) -> str | None:
    return item.get("password") or item.get("notes")


def admin_token(owner_items: list[dict], item_name: str) -> str:
    env = os.environ.get("VAULTWARDEN_ADMIN_TOKEN")
    if env:
        return env
    for item in owner_items:
        if item["name"] == item_name:
            token = item["fields"].get("admin_token") or value_of(item)
            if token:
                return token
    raise SystemExit(f"no admin token: item '{item_name}' (field admin_token) not found")


def invite(base: str, token: str, email: str) -> None:
    with httpx.Client(base_url=base, timeout=30, follow_redirects=False, headers=CLIENT_HEADERS) as s:
        r = s.post("/admin", data={"token": token})
        if r.status_code not in (200, 303) or "VW_ADMIN" not in s.cookies:
            raise SystemExit(f"admin sign-in failed (HTTP {r.status_code})")
        r = s.post("/admin/invite", json={"email": email})
        # 409/400 when the invitation already exists is fine; anything else is not.
        if r.status_code not in (200, 201) and "already" not in r.text.lower():
            raise SystemExit(f"admin invite failed (HTTP {r.status_code}): {r.text[:200]}")
    log("invited the build account through the admin API")


def register(base: str, email: str, password: str) -> None:
    payload = registration_payload(email, password)
    for path in ("/identity/accounts/register", "/api/accounts/register"):
        r = httpx.post(f"{base}{path}", json=payload, headers=CLIENT_HEADERS, timeout=60)
        if r.status_code == 404:
            continue
        if r.status_code >= 400:
            raise SystemExit(f"registration failed at {path} (HTTP {r.status_code}): {r.text[:300]}")
        log(f"registered the build account ({path})")
        return
    raise SystemExit("no registration endpoint answered")


def sign_in(base: str, email: str, password: str) -> VaultClient | None:
    try:
        return VaultClient.connect_with(base, email, password)
    except Exception as exc:  # noqa: BLE001 - report any sign-in failure and fall through
        log(f"build account sign-in: {type(exc).__name__}: {exc}")
        return None


# --- Build secrets ------------------------------------------------------------

def ssh_read(host: str, path: str, binary: bool = False) -> str | None:
    cmd = f"test -f {path} && " + (f"base64 < {path}" if binary else f"cat {path}")
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", host, cmd], check=False, capture_output=True, text=True)
    if r.returncode != 0:
        return None
    out = r.stdout
    return "".join(out.split()) if binary else out.rstrip("\n")


def collect(owner_items: list[dict], p8_path: Path | None, source_host: str | None) -> dict[str, str]:
    found: dict[str, str] = {
        f"{PREFIX}/appstoreconnect/key-id": ASC_KEY_ID,
        f"{PREFIX}/appstoreconnect/issuer-id": ASC_ISSUER_ID,
    }
    for item in owner_items:
        if item["name"].startswith(OWNER_COPY_PREFIXES) and value_of(item):
            found[item["name"]] = value_of(item)
    p8 = None
    for item in owner_items:
        if item["name"].endswith("appstoreconnect-api-key-p8") and value_of(item):
            p8 = value_of(item)
            break
    if not p8 and p8_path and p8_path.is_file():
        p8 = p8_path.read_text().strip()
    if p8:
        found[f"{PREFIX}/appstoreconnect/api-key-p8"] = p8
    else:
        log("WARNING: App Store Connect .p8 not found (owner vault or --p8)")

    if source_host:
        root = "~/ci-secrets"
        files = {
            f"{PREFIX}/signing/apple-development-p12-base64": (f"{root}/ios-signing/apple-development.p12", True),
            f"{PREFIX}/signing/apple-development-password": (f"{root}/ios-signing/apple-development.password", False),
            f"{PREFIX}/signing/apple-distribution-p12-base64": (f"{root}/ios-signing/apple-distribution.p12", True),
            f"{PREFIX}/signing/apple-distribution-password": (f"{root}/ios-signing/apple-distribution.password", False),
            f"{PREFIX}/ios/secrets-xcconfig": (f"{root}/Secrets.xcconfig", False),
        }
        for name, (path, binary) in files.items():
            value = ssh_read(source_host, path, binary)
            if value:
                found[name] = value
            else:
                log(f"WARNING: {path} not readable on {source_host}")
        env = ssh_read(source_host, f"{root}/feature-shots.env")
        for line in (env or "").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                value = value.strip().strip("'\"")
                if key.strip() and value:
                    found[f"{PREFIX}/feature-shots/{key.strip()}"] = value
    return found


def ssh(host: str, cmd: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", host, cmd], check=False, input=stdin, capture_output=True, text=True,
    )


def run_in_desktop(host: str, label: str, shell: str, timeout: int = 60) -> str | None:
    """Run *shell* as a one-off launchd job in the logged-in desktop session.

    An SSH session cannot use the login keychain, a desktop-session job can.
    Returns the job's output file, or None when it did not finish in time.
    """
    out = f"$HOME/.config/locke/.{label}.out"
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>ai.stozn.{label}</string>
<key>ProcessType</key><string>Interactive</string>
<key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>
<string>{{ {shell} ; }} &gt; "{out}.tmp" 2&gt;&amp;1; echo "exit=$?" &gt;&gt; "{out}.tmp"; mv "{out}.tmp" "{out}"</string></array>
</dict></plist>
"""
    script = f"""set -e
umask 077
P="$HOME/.config/locke/.{label}.plist"; rm -f "{out}"
cat > "$P"
launchctl bootout gui/$(id -u)/ai.stozn.{label} 2>/dev/null || true
launchctl bootstrap gui/$(id -u) "$P"
for _ in $(seq {timeout}); do [ -f "{out}" ] && break; sleep 1; done
launchctl bootout gui/$(id -u)/ai.stozn.{label} 2>/dev/null || true
rm -f "$P"
if [ -f "{out}" ]; then cat "{out}"; rm -f "{out}"; else echo "exit=timeout"; fi
"""
    r = ssh(host, script, plist)
    return r.stdout if r.returncode == 0 else None


def install(host: str, base: str, email: str, password: str) -> None:
    """Switch *host*'s locke to the build account; roll back the settings if it fails."""
    if ssh(host, "launchctl print gui/$(id -u) >/dev/null 2>&1").returncode != 0:
        raise SystemExit(f"{host}: nobody is logged in at the screen; the keychain cannot be written")
    if ssh(host, "pgrep -f deploy-everywhere >/dev/null").returncode == 0:
        raise SystemExit(f"{host}: a deployment is running; try again when it is finished")

    # The keychain command goes in a 0600 file that `security -i` reads, so the
    # password never appears in a process list; the job deletes the file.
    cmd = "$HOME/.config/locke/.kc-cmd"
    if ssh(host, f'umask 077; mkdir -p ~/.config/locke; cat > "{cmd}"',
           f"add-generic-password -U -s locke -a LOCKE_VAULT_PASSWORD -w {password}\n").returncode != 0:
        raise SystemExit(f"{host}: could not stage the keychain command")
    out = run_in_desktop(host, "build-vault-keychain", f'/usr/bin/security -i < "{cmd}" >/dev/null; rc=$?; rm -f "{cmd}"; exit $rc')
    ssh(host, f'rm -f "{cmd}"')
    if not out or "exit=0" not in out:
        raise SystemExit(f"{host}: keychain write failed; nothing else was changed")
    log(f"{host}: build account password stored in the login keychain (service locke)")

    switch = (
        "cd ~/.config/locke && cp -n config.toml config.toml.before-build-vault && "
        f"sed -i '' -E 's/^vault_email *=.*/vault_email = \"{email}\"/' config.toml && "
        f"grep -q '^vault_url *= *\"{base}\"' config.toml"
    )
    if ssh(host, switch).returncode != 0:
        raise SystemExit(f"{host}: could not switch ~/.config/locke/config.toml (vault_url must be {base})")
    check = run_in_desktop(
        host, "build-vault-check",
        "$HOME/.local/bin/locke vault get stoz3n-ios-chat/appstoreconnect/appstoreconnect-key-id >/dev/null",
    )
    if not check or "exit=0" not in check:
        ssh(host, "cd ~/.config/locke && cp config.toml.before-build-vault config.toml")
        raise SystemExit(
            f"{host}: locke could not read the build vault; config.toml restored, but the keychain now holds "
            "the build password. Re-enter the old one at the screen: locke keystore set LOCKE_VAULT_PASSWORD --prompt"
        )
    log(f"{host}: locke now signs in as the build account and reads the App Store Connect key id")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", type=Path, help="file with the owner's LOCKE_VAULT_* variables")
    ap.add_argument("--build-email", default="stozn-build@stozn.ai")
    ap.add_argument("--admin-item", default="pseekoo/vaultwarden-admin")
    ap.add_argument("--p8", type=Path, help="fallback path to the App Store Connect .p8")
    ap.add_argument("--source-host", default="budbot", help="ssh host holding ~/ci-secrets ('' to skip)")
    ap.add_argument("--install-host", action="append", default=[], help="ssh host to install the account on")
    ap.add_argument("--dry-run", action="store_true", help="sign in and report, change nothing")
    args = ap.parse_args()

    if args.env_file:
        load_env_file(args.env_file.expanduser())
    owner_client = VaultClient.connect()
    owner = Vault(owner_client)
    base = owner.base
    email = args.build_email.lower()
    owner_items = owner.ciphers()
    owner_map = by_name(owner_items)
    log(f"owner vault: {len(owner_items)} personal items")

    password = value_of(owner_map[PASSWORD_ITEM]) if PASSWORD_ITEM in owner_map else None
    build_client = sign_in(base, email, password) if password else None

    if args.dry_run:
        secrets_found = collect(owner_items, args.p8, args.source_host or None)
        log(f"dry run: build password {'stored' if password else 'not stored yet'}, "
            f"account {'signs in' if build_client else 'missing or not signing in'}")
        log("dry run: would write " + ", ".join(sorted(secrets_found)))
        return 0

    if not password:
        password = secrets.token_urlsafe(32)
        log(f"owner vault: {PASSWORD_ITEM} {owner.upsert_note(PASSWORD_ITEM, password, None)}")
    log(f"owner vault: {EMAIL_ITEM} {owner.upsert_note(EMAIL_ITEM, email, owner_map.get(EMAIL_ITEM))}")

    if build_client is None:
        invite(base, admin_token(owner_items, args.admin_item), email)
        register(base, email, password)
        build_client = sign_in(base, email, password)
        if build_client is None:
            raise SystemExit("the new build account does not sign in")

    build = Vault(build_client)
    existing = by_name(build.ciphers())
    for name, value in sorted(collect(owner_items, args.p8, args.source_host or None).items()):
        log(f"build vault: {name} {build.upsert_note(name, value, existing.get(name))}")

    check = VaultClient.connect_with(base, email, password).list_secrets("")
    needed = [n for n in check if n.startswith(OWNER_COPY_PREFIXES)]
    log(f"verified: build account reads {len(check)} items, {len(needed)} of them App Store Connect")
    if not needed:
        raise SystemExit("the build vault lacks the stoz3n-ios-chat/appstoreconnect/ items; not installing")

    for host in args.install_host:
        install(host, base, email, password)
    return 0


if __name__ == "__main__":
    sys.exit(main())
