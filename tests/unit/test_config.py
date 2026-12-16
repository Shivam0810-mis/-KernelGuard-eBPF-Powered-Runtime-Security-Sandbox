
import pytest

from kernelguard.config import ConfigError, load_config


def test_load_default_configuration():
    config = load_config("policies/default.json")

    assert config["network"]["default_action"] == "deny"
    assert config["file"]["default_action"] == "deny"


def test_missing_configuration_file():
    with pytest.raises(ConfigError):
        load_config("policies/missing.json")
