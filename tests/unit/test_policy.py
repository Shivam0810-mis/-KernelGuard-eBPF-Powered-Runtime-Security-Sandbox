import pytest
from kernelguard.policy import PolicyEngine


@pytest.fixture
def sample_config():
    return {
        "network": {
            "default_action": "deny",
            "allowlist": ["127.0.0.1"]
        },
        "file": {
            "default_action": "allow",
            "allowlist": ["sample.txt"]
        }
    }


def test_get_network_policy(sample_config):
    engine = PolicyEngine(sample_config)

    assert engine.get_network_policy()["default_action"] == "deny"


def test_get_file_policy(sample_config):
    engine = PolicyEngine(sample_config)

    assert engine.get_file_policy()["default_action"] == "allow"


def test_network_default_action(sample_config):
    engine = PolicyEngine(sample_config)

    assert engine.get_default_action("network") == "deny"


def test_file_default_action(sample_config):
    engine = PolicyEngine(sample_config)

    assert engine.get_default_action("file") == "allow"


def test_unsupported_event_type(sample_config):
    engine = PolicyEngine(sample_config)

    with pytest.raises(ValueError):
        engine.get_default_action("process")