"""The secrets of the service: the credentials section of the configuration and the credential store of maya-creds.

The system names are invented. The fake store of the fixture ``credentials_store`` stands for the credential daemon
and the vault.
"""
from __future__ import annotations

import dataclasses

import pytest
from fakes import SECRET_VALUES, SECRETS, VAULT, settings
from maya_creds import CredentialStore, SecretNotFoundError

from maya_cve_scanner import cli
from maya_cve_scanner.config import ConfigError, Credentials, SecretRef, parse


def raw_settings() -> dict[str, object]:
    """The configuration of fakes.settings as parsed YAML."""
    creds = settings().credentials
    return {
        "approvers": ["nestor"],
        "mattermost": {"base_url": "http://mm", "channel": "team:channel", "callback_url": "http://s/action"},
        "trivy": {"image": "aquasec/trivy:0.76.2@sha256:" + "a" * 64},
        "deployment": {"workspace_folder": "projects/deployment_h", "host_clone": "/home/u/repos/deployment_h"},
        "credentials": {"vault": creds.vault, "socket": creds.socket, "secrets": {
            name: {"system": ref.system, "key": ref.key, "env": ref.env} for name, ref in creds.secrets.items()}},
    }


def test_the_configuration_gives_the_vault_the_socket_and_each_secret() -> None:
    assert settings().credentials == Credentials(vault=VAULT, socket="/run/example/maya-creds-vaultkeeper-daemon.sock",
                                                 secrets=SECRETS)


def test_the_socket_is_optional_and_absolute() -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["socket"]
    assert parse(raw).credentials.socket == ""
    section["socket"] = "relative.sock"
    with pytest.raises(ConfigError, match="credentials.socket"):
        parse(raw)


def test_the_env_of_a_secret_is_optional() -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["secrets"]["mattermost_token"]["env"]
    assert parse(raw).credentials.secrets["mattermost_token"].env is None


def test_the_secret_of_the_service_must_be_configured() -> None:
    raw = raw_settings()
    section = raw["credentials"]
    assert isinstance(section, dict)
    del section["secrets"]["mattermost_token"]
    with pytest.raises(ConfigError, match="mattermost_token"):
        parse(raw)


def test_the_store_gives_the_preloaded_value_of_each_secret(credentials_store: CredentialStore) -> None:
    creds = settings().credentials
    for name, value in SECRET_VALUES.items():
        assert cli.read_secret(credentials_store, creds, name) == value


def test_a_missing_secret_raises(credentials_store: CredentialStore) -> None:
    creds = settings().credentials
    missing = dataclasses.replace(creds, secrets={
        **creds.secrets, "mattermost_token": SecretRef(system="Example Mattermost 01", key="missing", env=None)})
    with pytest.raises(SecretNotFoundError):
        cli.read_secret(credentials_store, missing, "mattermost_token")
