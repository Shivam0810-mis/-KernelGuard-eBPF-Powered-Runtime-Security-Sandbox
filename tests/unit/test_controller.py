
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
