
import json

import pytest

from kernelguard.config import load_config


def _valid_config():
    """Return a valid base KernelGuard configuration."""
    return {
        "target": {
            "pid": None
        },
        "network": {
            "default_action": "deny",
            "allowlist": ["127.0.0.1"]
        },
        "file": {
            "default_action": "deny",
            "allowlist": []
        },
        "logging": {
            "level": "INFO",
            "format": "json"
        }
    }


def _load_network_config(tmp_path, default_action, allowlist):
    """Write and load a configuration with specific network settings."""
    config = _valid_config()

    config["network"]["default_action"] = default_action
    config["network"]["allowlist"] = allowlist

    config_path = tmp_path / "network-policy.json"
    config_path.write_text(
        json.dumps(config),
        encoding="utf-8"
    )

    return load_config(config_path)


@pytest.mark.parametrize("default_action", ["allow", "deny"])
def test_network_default_action_scenarios(
    tmp_path,
    default_action
):
    config = _load_network_config(
        tmp_path,
        default_action,
        ["127.0.0.1"]
    )

    assert config["network"]["default_action"] == default_action
    assert config["network"]["allowlist"] == ["127.0.0.1"]


def test_network_default_allow_with_empty_allowlist(tmp_path):
    config = _load_network_config(
        tmp_path,
        "allow",
        []
    )

    assert config["network"]["default_action"] == "allow"
    assert config["network"]["allowlist"] == []


def test_network_default_deny_with_empty_allowlist(tmp_path):
    config = _load_network_config(
        tmp_path,
        "deny",
        []
    )

    assert config["network"]["default_action"] == "deny"
    assert config["network"]["allowlist"] == []


def test_multiple_network_allowlist_entries_are_preserved(tmp_path):
    entries = [
        "127.0.0.1",
        "::1",
        "example.test"
    ]

    config = _load_network_config(
        tmp_path,
        "deny",
        entries
    )

    assert config["network"]["allowlist"] == entries
    assert len(config["network"]["allowlist"]) == 3


def test_network_allowlist_entries_are_preserved_as_strings(tmp_path):
    entries = [
        "192.168.1.10",
        "2001:db8::1",
        "localhost"
    ]

    config = _load_network_config(
        tmp_path,
        "allow",
        entries
    )

    assert config["network"]["allowlist"] == entries
    assert all(
        isinstance(entry, str)
        for entry in config["network"]["allowlist"]
    )
