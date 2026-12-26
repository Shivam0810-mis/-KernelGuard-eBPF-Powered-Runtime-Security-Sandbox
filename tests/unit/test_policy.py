import pytest
from kernelguard.policy import PolicyEngine
from kernelguard.events import create_network_event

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
def test_allowlisted_network_destination(sample_config):
    engine = PolicyEngine(sample_config)

    event = create_network_event(1234, "127.0.0.1")

    assert engine.evaluate_network_event(event) == "allow"


def test_non_allowlisted_network_destination(sample_config):
    engine = PolicyEngine(sample_config)

    event = create_network_event(1234, "192.168.1.10")

    assert engine.evaluate_network_event(event) == "deny"


def test_network_event_with_different_default_action(sample_config):
    sample_config["network"]["default_action"] = "allow"

    engine = PolicyEngine(sample_config)
    event = create_network_event(1234, "192.168.1.10")

    assert engine.evaluate_network_event(event) == "allow"


def test_reject_non_network_event(sample_config):
    engine = PolicyEngine(sample_config)

    from kernelguard.events import create_file_event
    event = create_file_event(1234, "sample.txt")

    with pytest.raises(ValueError):
        engine.evaluate_network_event(event)


def test_reject_empty_network_destination(sample_config):
    engine = PolicyEngine(sample_config)

    from kernelguard.events import create_event
    event = create_event("network", 1234, {"destination": ""})

    with pytest.raises(ValueError):
        engine.evaluate_network_event(event)