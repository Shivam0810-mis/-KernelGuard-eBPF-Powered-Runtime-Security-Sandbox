
import os
import sys

import pytest

from kernelguard.controller import KernelGuardController


def test_controller_tracks_existing_process():
    controller = KernelGuardController(target_pid=os.getpid())

    assert controller.start() is True
    assert controller.is_target_running() is True


def test_controller_rejects_invalid_pid():
    controller = KernelGuardController(target_pid=-1)

    with pytest.raises(ValueError):
        controller.start()


def test_controller_rejects_nonexistent_pid():
    controller = KernelGuardController(target_pid=99999999)

    with pytest.raises(ValueError):
        controller.start()


def test_controller_launches_and_stops_target():
    controller = KernelGuardController()

    pid = controller.launch_target(
        "examples/monitor_demo.py"
    )

    assert pid > 0
    assert controller.is_target_running() is True

    controller.stop()

    assert controller.process.poll() is not None

def test_controller_does_not_stop_unrelated_process():
    """Stopping an existing-process target must not stop another process."""
    import subprocess
    import sys
    import time

    unrelated_process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"]
    )

    try:
        controller = KernelGuardController(target_pid=os.getpid())

        assert controller.start() is True
        assert unrelated_process.poll() is None

        controller.stop()

        # Controller must not terminate a process it did not launch.
        assert unrelated_process.poll() is None
        assert controller.is_target_running() is True

    finally:
        if unrelated_process.poll() is None:
            unrelated_process.terminate()
            unrelated_process.wait(timeout=5)


from types import SimpleNamespace


def make_event(event_type, details, pid=1234):
    """Create a lightweight event for controller integration tests."""
    return SimpleNamespace(
        event_type=event_type,
        pid=pid,
        details=details,
        timestamp=1000,
    )


def test_controller_allows_allowlisted_network_event():
    controller = KernelGuardController(target_pid=os.getpid())
    controller.configure_policy({
        "network": {
            "default_action": "deny",
            "allowlist": ["127.0.0.1"],
        },
        "file": {
            "default_action": "deny",
            "allowlist": [],
        },
    })

    event = make_event(
        "network",
        {"destination": "127.0.0.1", "port": 8080},
    )

    result = controller.handle_event(event)

    assert result == "allow"
    assert len(controller.alert_manager.get_alerts()) == 1
    assert controller.alert_manager.get_alerts()[0]["action"] == "allow"


def test_controller_denies_non_allowlisted_network_event():
    controller = KernelGuardController(target_pid=os.getpid())
    controller.configure_policy({
        "network": {
            "default_action": "deny",
            "allowlist": ["127.0.0.1"],
        },
        "file": {
            "default_action": "deny",
            "allowlist": [],
        },
    })

    event = make_event(
        "network",
        {"destination": "192.0.2.10", "port": 443},
    )

    result = controller.handle_event(event)

    assert result == "deny"
    assert controller.alert_manager.get_alerts()[0]["action"] == "deny"


def test_controller_allows_allowlisted_file_event():
    controller = KernelGuardController(target_pid=os.getpid())
    controller.configure_policy({
        "network": {
            "default_action": "deny",
            "allowlist": [],
        },
        "file": {
            "default_action": "deny",
            "allowlist": ["/tmp/sample.txt"],
        },
    })

    event = make_event(
        "file",
        {"path": "/tmp/sample.txt", "count": 20},
    )

    result = controller.handle_event(event)

    assert result == "allow"
    assert controller.alert_manager.get_alerts()[0]["action"] == "allow"


def test_controller_denies_file_event_without_path():
    controller = KernelGuardController(target_pid=os.getpid())
    controller.configure_policy({
        "network": {
            "default_action": "deny",
            "allowlist": [],
        },
        "file": {
            "default_action": "allow",
            "allowlist": [],
        },
    })

    event = make_event(
        "file",
        {"count": 20, "path_available": False},
    )

    result = controller.handle_event(event)

    assert result == "unavailable"
    assert controller.alert_manager.get_alerts()[0]["action"] == "deny"


def test_controller_ignores_process_event():
    controller = KernelGuardController(target_pid=os.getpid())
    controller.configure_policy({
        "network": {"default_action": "deny", "allowlist": []},
        "file": {"default_action": "deny", "allowlist": []},
    })

    event = make_event(
        "process",
        {"command": "/bin/true"},
    )

    result = controller.handle_event(event)

    assert result == "ignored"
    assert controller.alert_manager.get_alerts() == []


def test_controller_rejects_event_without_configured_policy():
    controller = KernelGuardController(target_pid=os.getpid())

    event = make_event(
        "network",
        {"destination": "127.0.0.1"},
    )

    with pytest.raises(RuntimeError, match="Policy engine is not configured"):
        controller.handle_event(event)

    assert controller.alert_manager.get_alerts() == []
