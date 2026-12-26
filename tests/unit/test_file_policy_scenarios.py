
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


def _load_file_config(tmp_path, default_action, allowlist):
    """Write and load a configuration with specific file policy settings."""
    config = _valid_config()

    config["file"]["default_action"] = default_action
    config["file"]["allowlist"] = allowlist

    config_path = tmp_path / "file-policy.json"
    config_path.write_text(
        json.dumps(config),
        encoding="utf-8"
    )

    return load_config(config_path)


@pytest.mark.parametrize("default_action", ["allow", "deny"])
def test_file_default_action_scenarios(tmp_path, default_action):
    entries = ["reports/output.txt"]

    config = _load_file_config(
        tmp_path,
        default_action,
        entries
    )

    assert config["file"]["default_action"] == default_action
    assert config["file"]["allowlist"] == entries


@pytest.mark.parametrize("default_action", ["allow", "deny"])
def test_file_default_action_with_empty_allowlist(
    tmp_path,
    default_action
):
    config = _load_file_config(
        tmp_path,
        default_action,
        []
    )

    assert config["file"]["default_action"] == default_action
    assert config["file"]["allowlist"] == []


def test_multiple_file_path_entries_are_preserved(tmp_path):
    entries = [
        "reports/output.txt",
        "logs/application.log",
        "data/results.json"
    ]

    config = _load_file_config(
        tmp_path,
        "deny",
        entries
    )

    assert config["file"]["allowlist"] == entries
    assert len(config["file"]["allowlist"]) == 3


def test_relative_and_absolute_file_paths_are_preserved(tmp_path):
    absolute_path = str(tmp_path / "output" / "result.txt")

    entries = [
        "reports/output.txt",
        absolute_path
    ]

    config = _load_file_config(
        tmp_path,
        "allow",
        entries
    )

    assert config["file"]["allowlist"] == entries
    assert config["file"]["allowlist"][0] == "reports/output.txt"
    assert config["file"]["allowlist"][1] == absolute_path


def test_file_allowlist_entries_are_preserved_as_strings(tmp_path):
    entries = [
        "config/settings.json",
        "logs/kernelguard.log",
        "output/report.txt"
    ]

    config = _load_file_config(
        tmp_path,
        "deny",
        entries
    )

    assert config["file"]["allowlist"] == entries
    assert all(
        isinstance(entry, str)
        for entry in config["file"]["allowlist"]
    )
