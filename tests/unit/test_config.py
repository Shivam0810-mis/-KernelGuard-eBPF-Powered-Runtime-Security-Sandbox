
import json

import pytest

from kernelguard.config import ConfigError, load_config


def _valid_config():
    """Return a valid KernelGuard configuration for testing."""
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


def _write_config(tmp_path, config):
    """Write a temporary JSON configuration file."""
    config_path = tmp_path / "test-policy.json"
    config_path.write_text(
        json.dumps(config),
        encoding="utf-8"
    )
    return config_path


def test_load_default_configuration():
    config = load_config("policies/default.json")

    assert config["network"]["default_action"] == "deny"
    assert config["file"]["default_action"] == "deny"


def test_missing_configuration_file():
    with pytest.raises(ConfigError):
        load_config("policies/missing.json")


@pytest.mark.parametrize(
    ("section", "action"),
    [
        ("network", "allow"),
        ("network", "deny"),
        ("file", "allow"),
        ("file", "deny"),
    ],
)
def test_valid_default_actions_are_accepted(tmp_path, section, action):
    config = _valid_config()
    config[section]["default_action"] = action

    config_path = _write_config(tmp_path, config)

    loaded_config = load_config(config_path)

    assert loaded_config[section]["default_action"] == action


@pytest.mark.parametrize("section", ["network", "file"])
def test_invalid_default_action_is_rejected(tmp_path, section):
    config = _valid_config()
    config[section]["default_action"] = "block"

    config_path = _write_config(tmp_path, config)

    with pytest.raises(ConfigError, match="default_action"):
        load_config(config_path)


@pytest.mark.parametrize("section", ["network", "file"])
def test_missing_allowlist_is_rejected(tmp_path, section):
    config = _valid_config()
    del config[section]["allowlist"]

    config_path = _write_config(tmp_path, config)

    with pytest.raises(ConfigError, match="allowlist"):
        load_config(config_path)


@pytest.mark.parametrize("section", ["network", "file"])
def test_non_list_allowlist_is_rejected(tmp_path, section):
    config = _valid_config()
    config[section]["allowlist"] = "127.0.0.1"

    config_path = _write_config(tmp_path, config)

    with pytest.raises(ConfigError, match="allowlist"):
        load_config(config_path)


@pytest.mark.parametrize("section", ["network", "file"])
def test_empty_allowlist_entry_is_rejected(tmp_path, section):
    config = _valid_config()
    config[section]["allowlist"] = [""]

    config_path = _write_config(tmp_path, config)

    with pytest.raises(ConfigError, match="non-empty strings"):
        load_config(config_path)


@pytest.mark.parametrize("section", ["network", "file"])
def test_non_string_allowlist_entry_is_rejected(tmp_path, section):
    config = _valid_config()
    config[section]["allowlist"] = [123]

    config_path = _write_config(tmp_path, config)

    with pytest.raises(ConfigError, match="non-empty strings"):
        load_config(config_path)
