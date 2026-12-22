"""Locke CLI entrypoint.

Thin wrapper around library functions — no business logic here.
"""

import json
import shlex
import sys

import click

from locke import __version__


@click.group()
@click.version_option(__version__, prog_name="locke")
@click.option("--verbose", is_flag=True, help="Show resolution source and timing")
@click.option("--quiet", is_flag=True, help="Suppress warnings")
def cli(verbose: bool, quiet: bool) -> None:
    """Locke — Unified credentials framework."""
    import logging

    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(name)s: %(message)s")
    elif quiet:
        logging.basicConfig(level=logging.ERROR)
    else:
        logging.basicConfig(level=logging.WARNING)


@cli.command()
@click.argument("config_path", required=False, default=None)
@click.option(
    "--config",
    "config_opt",
    default=None,
    help="Path to encrypted config file (alternative to positional arg)",
)
@click.option(
    "--key-name",
    default=None,
    help="Credential name for the encryption key",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["shell", "json", "dotenv"]),
    default="shell",
    help="Output format",
)
@click.option(
    "--env",
    "env_name",
    default=None,
    help="Environment name for auto-discovery",
)
@click.option(
    "--project-root",
    default=".",
    help="Project root for auto-discovery (default: current directory)",
)
def env(
    config_path: str | None,
    config_opt: str | None,
    key_name: str | None,
    output_format: str,
    env_name: str | None,
    project_root: str,
) -> None:
    """Decrypt, flatten, and output config as environment variables.

    \b
    Examples:
        locke env --key-name MYAPP_CONFIG_ENCRYPTION_KEY
        locke env config.encrypted.production.json --key-name MYAPP_CONFIG_ENCRYPTION_KEY
        locke env --env staging --key-name MYAPP_CONFIG_ENCRYPTION_KEY --format dotenv
    """
    from locke import find_config, load_config

    # Resolve config path: positional > --config > auto-discover
    path_str = config_path or config_opt
    if not path_str:
        found = find_config(project_root, env=env_name)
        if found:
            path_str = str(found)
            click.echo(f"# Auto-discovered: {path_str}", err=True)
        else:
            click.echo(
                "Error: no encrypted config file found. "
                "Provide a path or use --env / --project-root.",
                err=True,
            )
            sys.exit(1)

    try:
        flat = load_config(path_str, key_name=key_name or "LOCKE_ENCRYPTION_KEY")
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)

    if output_format == "json":
        click.echo(json.dumps(flat, indent=2, sort_keys=True))
    elif output_format == "dotenv":
        for key, value in sorted(flat.items()):
            click.echo(f"{key}={value}")
    else:  # shell
        for key, value in sorted(flat.items()):
            click.echo(f"export {key}={shlex.quote(value)}")


# Import and register subcommands
from locke.cli.config_cmd import config
from locke.cli.decrypt import decrypt
from locke.cli.encrypt import encrypt
from locke.cli.project_tools import genkeys, strip_jsonc_command
from locke.cli.status import status

cli.add_command(config)
cli.add_command(decrypt)
cli.add_command(encrypt)
cli.add_command(genkeys)
cli.add_command(status)
cli.add_command(strip_jsonc_command)


@cli.group()
def vault() -> None:
    """Manage Vaultwarden secrets."""


@vault.command("get")
@click.argument("path")
@click.option("--vault-url", default=None, help="Override vault URL")
@click.option(
    "--field",
    type=click.Choice(["password", "username", "both"]),
    default="password",
    help="Which field(s) of the entry to print (default: password)",
)
def vault_get(path: str, vault_url: str | None, field: str) -> None:
    """Retrieve a secret from Vaultwarden by path.

    \b
    Examples:
        locke vault get myapp/prod/api_key
        locke vault get myapp/prod/db_login --field username
        locke vault get myapp/prod/db_login --field both
    """
    import os

    if vault_url:
        os.environ["LOCKE_VAULT_URL"] = vault_url

    try:
        if field == "password":
            from locke.vault import get_vault_secret

            click.echo(get_vault_secret(path))
        else:
            from locke.vault import get_vault_secret_pair

            pair = get_vault_secret_pair(path)
            if field == "username":
                click.echo(pair.username or "")
            else:  # both
                click.echo(f"{pair.username or ''}:{pair.password}")
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@vault.command("set")
@click.argument("path")
@click.option("--vault-url", default=None, help="Override vault URL")
@click.option("--username", default=None, help="Username field of the entry")
@click.option(
    "--password",
    default=None,
    help="Password field of the entry (prompts if omitted and --username is set)",
)
@click.option(
    "--folder",
    default=None,
    help="Vault folder (default: derived from the path prefix)",
)
def vault_set(
    path: str,
    vault_url: str | None,
    username: str | None,
    password: str | None,
    folder: str | None,
) -> None:
    """Create or update a Vaultwarden entry.

    Pass ``--username`` together with ``--password`` to store both in one
    entry (the combined credential). Omit ``--username`` to store a plain
    single-value secret.

    \b
    Examples:
        locke vault set myapp/prod/api_key --password "sk_live_..."
        locke vault set myapp/prod/db_login --username admin --password "s3cr3t"
    """
    import os

    if vault_url:
        os.environ["LOCKE_VAULT_URL"] = vault_url

    if password is None and username is not None:
        password = click.prompt(
            "Password", hide_input=True, default="", show_default=False
        )

    try:
        if username is not None:
            from locke.vault import set_vault_secret_pair

            action = set_vault_secret_pair(path, username, password, folder=folder)
        else:
            from locke.vault import set_vault_secret

            action = set_vault_secret(path, password, folder=folder)
        click.echo(f"{action}: {path}", err=True)
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@cli.group(name="onepassword")
def onepassword() -> None:
    """Manage structured Login items through the official 1Password CLI."""


@onepassword.command("authorize")
@click.option("--account", default=None, help="Override the configured 1Password account")
@click.option("--vault", "vault_name", default=None, help="Override the configured vault")
def onepassword_authorize(account: str | None, vault_name: str | None) -> None:
    """Authorize non-interactive Locke consumers from this terminal.

    Runs an interactive ``op signin``, verifies access to the explicitly
    configured vault, and stores only the short-lived session token in Locke's
    OS keystore. The token is never printed.
    """
    try:
        from locke.onepassword import OnePasswordClient

        client = OnePasswordClient.connect(account=account, vault=vault_name)
        client.authorize()
        click.echo(
            f"authorized 1Password account {client.account!r} for vault {client.vault!r}; "
            "session cached in the OS keystore",
            err=True,
        )
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@onepassword.command("forget-session")
@click.option("--account", default=None, help="Override the configured 1Password account")
@click.option("--vault", "vault_name", default=None, help="Override the configured vault")
def onepassword_forget_session(account: str | None, vault_name: str | None) -> None:
    """Delete Locke's cached 1Password session for one account."""
    try:
        from locke.onepassword import OnePasswordClient

        client = OnePasswordClient.connect(account=account, vault=vault_name)
        client.forget_session()
        click.echo(f"forgot cached 1Password session for {client.account!r}", err=True)
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@onepassword.command("get")
@click.argument("path")
@click.option("--account", default=None, help="Override the configured 1Password account")
@click.option("--vault", "vault_name", default=None, help="Override the configured vault")
@click.option(
    "--field",
    type=click.Choice(["password", "username", "both", "url", "settings"]),
    default="password",
    help="Which part of the Login item to print",
)
def onepassword_get(
    path: str,
    account: str | None,
    vault_name: str | None,
    field: str,
) -> None:
    """Retrieve an exact-title Login item from 1Password."""
    try:
        from locke.onepassword import OnePasswordClient

        item = OnePasswordClient.connect(account=account, vault=vault_name).get_item(path)
        if field == "password":
            click.echo(item.password)
        elif field == "username":
            click.echo(item.username or "")
        elif field == "both":
            click.echo(f"{item.username or ''}:{item.password}")
        elif field == "url":
            click.echo(item.url or "")
        else:
            click.echo(json.dumps(item.settings, indent=2, sort_keys=True))
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@onepassword.command("set")
@click.argument("path")
@click.option("--account", default=None, help="Override the configured 1Password account")
@click.option("--vault", "vault_name", default=None, help="Override the configured vault")
@click.option("--username", default=None, help="Username field of the Login item")
@click.option("--url", default=None, help="Primary URL of the Login item")
@click.option(
    "--setting",
    "setting_values",
    multiple=True,
    metavar="KEY=VALUE",
    help="Non-secret structured field; repeat as needed",
)
def onepassword_set(
    path: str,
    account: str | None,
    vault_name: str | None,
    username: str | None,
    url: str | None,
    setting_values: tuple[str, ...],
) -> None:
    """Create or update a 1Password Login item.

    The password is always read from a hidden prompt. Locke intentionally has
    no password command-line option because process arguments and shell history
    are not secret-safe transports.
    """
    settings: dict[str, str] = {}
    for assignment in setting_values:
        key, separator, value = assignment.partition("=")
        if not separator or not key:
            raise click.UsageError("--setting must use KEY=VALUE")
        if key in settings:
            raise click.UsageError(f"duplicate --setting key: {key}")
        settings[key] = value

    password = click.prompt("Password", hide_input=True, confirmation_prompt=False)
    try:
        from locke.onepassword import OnePasswordClient

        action = OnePasswordClient.connect(account=account, vault=vault_name).set_secret_pair(
            path,
            username,
            password,
            url=url,
            settings=settings,
        )
        click.echo(f"{action}: {path}", err=True)
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@onepassword.group("token")
def onepassword_token() -> None:
    """Store a 1Password service-account token so `op` runs without app popups."""


@onepassword_token.command("set")
def onepassword_token_set() -> None:
    """Save a service-account token (hidden prompt) in the OS keystore."""
    from locke.keystore import set_credential
    from locke.onepassword import SERVICE_ACCOUNT_KEYSTORE_NAME

    token = click.prompt("Service-account token", hide_input=True).strip()
    if not token.startswith("ops_"):
        raise click.UsageError("a 1Password service-account token starts with 'ops_'")
    set_credential(SERVICE_ACCOUNT_KEYSTORE_NAME, token)
    click.echo(f"Stored as {SERVICE_ACCOUNT_KEYSTORE_NAME} in the OS keystore.", err=True)


@onepassword_token.command("status")
def onepassword_token_status() -> None:
    """Report whether a service-account token is stored for non-interactive use."""
    from locke.onepassword import stored_service_account_token

    if stored_service_account_token():
        click.echo("service-account token stored in the OS keystore")
    else:
        click.echo(
            "no service-account token; non-interactive callers use the "
            "'locke onepassword authorize' session or desktop-app approvals"
        )


@onepassword_token.command("clear")
def onepassword_token_clear() -> None:
    """Remove the stored service-account token."""
    from locke.keystore import delete_credential
    from locke.onepassword import SERVICE_ACCOUNT_KEYSTORE_NAME

    delete_credential(SERVICE_ACCOUNT_KEYSTORE_NAME)
    click.echo("Removed.", err=True)


@cli.group()
def openbao() -> None:
    """Manage OpenBao KV secrets.

    Servers on a private network that is only reachable through an SSH bastion
    work with --via-ssh HOST (or a profile with via_ssh): every request runs as
    curl on that host, with the token passed on stdin, never on a command line.
    """


def _openbao_options(func):  # type: ignore[no-untyped-def]
    """Connection options shared by every ``locke openbao`` command."""
    options = [
        click.option(
            "--profile",
            default=None,
            help="Named profile from [openbao_profiles.<name>] in the settings file",
        ),
        click.option("--addr", default=None, help="Override OpenBao address"),
        click.option(
            "--token",
            default=None,
            help="Override OpenBao token (prefer --token-stdin: argv is visible "
            "to other processes)",
        ),
        click.option(
            "--token-stdin",
            is_flag=True,
            default=False,
            help="Read the token from the first line of stdin",
        ),
        click.option("--mount", default=None, help="Override KV mount"),
        click.option(
            "--via-ssh",
            default=None,
            metavar="HOST",
            help="Send requests from this SSH host (runs curl there)",
        ),
        click.option(
            "--ca-file",
            default=None,
            help="CA bundle path on the --via-ssh host",
        ),
    ]
    for option in reversed(options):
        func = option(func)
    return func


def _openbao_client(
    profile: str | None,
    addr: str | None,
    token: str | None,
    token_stdin: bool,
    mount: str | None,
    via_ssh: str | None,
    ca_file: str | None,
):  # type: ignore[no-untyped-def]
    """Build an OpenBao client from CLI options, a profile and the env."""
    import dataclasses
    import os

    from locke.openbao import OpenBaoClient
    from locke.transport import make_transport

    if token_stdin:
        token = sys.stdin.readline().strip()
        if not token:
            raise click.UsageError("--token-stdin given but stdin was empty")

    if profile:
        client = OpenBaoClient.from_profile(profile, token=token)
    else:
        if addr:
            os.environ["LOCKE_OPENBAO_ADDR"] = addr
        if token:
            os.environ["LOCKE_OPENBAO_TOKEN"] = token
        if mount:
            os.environ["LOCKE_OPENBAO_MOUNT"] = mount
        if via_ssh:
            os.environ["LOCKE_OPENBAO_VIA_SSH"] = via_ssh
        if ca_file:
            os.environ["LOCKE_OPENBAO_CA_FILE"] = ca_file
        return OpenBaoClient.connect()

    changes: dict[str, object] = {}
    if addr:
        changes["addr"] = addr.rstrip("/")
    if mount:
        changes["mount"] = mount.strip("/")
    if via_ssh or ca_file:
        host = via_ssh or getattr(client.transport, "host", None)
        if not host:
            raise click.UsageError("--ca-file needs --via-ssh or a profile via_ssh")
        changes["transport"] = make_transport(host, ca_file=ca_file)
    return dataclasses.replace(client, **changes) if changes else client


@openbao.command("get")
@click.argument("path")
@_openbao_options
@click.option(
    "--field",
    default="password",
    show_default=True,
    help="Field to print: password (value or password), username, both "
    "(username:password), or any other field name stored at PATH",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Print every field at PATH as a JSON object",
)
def openbao_get(
    path: str,
    profile: str | None,
    addr: str | None,
    token: str | None,
    token_stdin: bool,
    mount: str | None,
    via_ssh: str | None,
    ca_file: str | None,
    field: str,
    as_json: bool,
) -> None:
    """Retrieve a secret from OpenBao KV by path."""
    import json

    try:
        client = _openbao_client(
            profile, addr, token, token_stdin, mount, via_ssh, ca_file
        )
        if as_json:
            click.echo(json.dumps(client.read_data(path), indent=2, sort_keys=True))
        elif field == "password":
            click.echo(client.get_secret(path))
        elif field in {"username", "both"}:
            pair = client.get_secret_pair(path)
            if field == "username":
                click.echo(pair.username or "")
            else:
                click.echo(f"{pair.username or ''}:{pair.password}")
        else:
            data = client.read_data(path)
            if field not in data:
                fields = ", ".join(sorted(data)) or "none"
                raise click.ClickException(
                    f"field '{field}' not found at {path} (fields: {fields})"
                )
            value = data[field]
            click.echo(value if isinstance(value, str) else json.dumps(value))
    except click.ClickException:
        raise
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@openbao.command("list")
@click.argument("prefix", default="")
@_openbao_options
@click.option(
    "--recursive",
    "-r",
    is_flag=True,
    default=False,
    help="Walk sub-folders and print full secret paths",
)
def openbao_list(
    prefix: str,
    profile: str | None,
    addr: str | None,
    token: str | None,
    token_stdin: bool,
    mount: str | None,
    via_ssh: str | None,
    ca_file: str | None,
    recursive: bool,
) -> None:
    """List keys under PREFIX (folders end with '/'). Prints names only."""
    try:
        client = _openbao_client(
            profile, addr, token, token_stdin, mount, via_ssh, ca_file
        )
        keys = client.list_paths(prefix) if recursive else client.list_keys(prefix)
        for key in keys:
            click.echo(key)
    except click.ClickException:
        raise
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


@openbao.command("set")
@click.argument("path")
@_openbao_options
@click.option("--username", default=None, help="Username field of the entry")
@click.option("--password", default=None, help="Password/value field")
def openbao_set(
    path: str,
    profile: str | None,
    addr: str | None,
    token: str | None,
    token_stdin: bool,
    mount: str | None,
    via_ssh: str | None,
    ca_file: str | None,
    username: str | None,
    password: str | None,
) -> None:
    """Create or update an OpenBao KV secret."""
    try:
        client = _openbao_client(
            profile, addr, token, token_stdin, mount, via_ssh, ca_file
        )
        if password is None:
            password = click.prompt(
                "Password", hide_input=True, default="", show_default=False
            )
        if username is not None:
            action = client.set_secret_pair(path, username, password)
        else:
            action = client.set_secret(path, password)
        click.echo(f"{action}: {path}", err=True)
    except click.ClickException:
        raise
    except Exception as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)


def _register_optional_commands() -> None:
    """Register commands that may not exist yet (later phases)."""
    try:
        from locke.cli.keystore import keystore

        cli.add_command(keystore)
    except ImportError:
        pass
    try:
        from locke.cli.init_cmd import init

        cli.add_command(init)
    except ImportError:
        pass
    try:
        from locke.cli.registry import registry

        cli.add_command(registry)
    except ImportError:
        pass
    try:
        from locke.cli.validate_cmd import validate

        cli.add_command(validate)
    except ImportError:
        pass
    try:
        from locke.cli.vault_import import vault_import_cmd

        vault.add_command(vault_import_cmd)
    except ImportError:
        pass
    try:
        from locke.cli.vault_setup import vault_setup

        vault.add_command(vault_setup)
    except ImportError:
        pass
    try:
        from locke.cli.bio import bio

        cli.add_command(bio)
    except ImportError:
        pass


_register_optional_commands()

if __name__ == "__main__":
    cli()
