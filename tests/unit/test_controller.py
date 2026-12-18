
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
