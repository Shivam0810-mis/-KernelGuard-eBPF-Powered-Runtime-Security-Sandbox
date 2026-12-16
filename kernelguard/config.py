
import json
from pathlib import Path


class ConfigError(Exception):
    """Raised when the security configuration is invalid."""


def load_config(config_path):
    """Load and validate a KernelGuard JSON configuration."""

    path = Path(config_path)

    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")

    try:
        with path.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON: {exc}") from exc

    if not isinstance(config, dict):
        raise ConfigError("Configuration must be a JSON object")

    for section in ("target", "network", "file", "logging"):
        if not isinstance(config.get(section), dict):
            raise ConfigError(f"Missing or invalid section: {section}")

    pid = config["target"].get("pid")
    if pid is not None and (
        isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
    ):
        raise ConfigError("Target PID must be a positive integer or null")

    for section in ("network", "file"):
        rules = config[section]
        if rules.get("default_action") not in ("allow", "deny"):
            raise ConfigError(f"Invalid default_action in {section}")

        if not isinstance(rules.get("allowlist"), list):
            raise ConfigError(f"{section}.allowlist must be a list")

        if not all(isinstance(item, str) and item for item in rules["allowlist"]):
            raise ConfigError(f"{section}.allowlist must contain non-empty strings")

    return config
