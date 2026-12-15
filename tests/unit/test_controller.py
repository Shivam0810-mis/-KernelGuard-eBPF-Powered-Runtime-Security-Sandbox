
from kernelguard.controller import KernelGuardController


def test_controller_starts_and_stops():
    controller = KernelGuardController(target_pid=1234)

    assert controller.start() is True
    assert controller.running is True

    assert controller.stop() is False
    assert controller.running is False


def test_controller_rejects_invalid_pid():
    controller = KernelGuardController(target_pid=-1)

    try:
        controller.start()
        assert False, "Expected ValueError"
    except ValueError:
        assert True
