
import pytest
from kernelguard.events import create_event
from kernelguard.events import create_process_event
from kernelguard.events import create_network_event
from kernelguard.events import create_file_event

def test_create_process_event():
    event = create_event("process", 1234, {"command": "python"})
    assert event.event_type == "process"
    assert event.pid == 1234


def test_create_network_event():
    event = create_event("network", 1234, {"destination": "127.0.0.1"})
    assert event.event_type == "network"


def test_create_file_event():
    event = create_event("file", 1234, {"path": "sample.txt"})
    assert event.event_type == "file"


def test_reject_invalid_event_type():
    with pytest.raises(ValueError):
        create_event("unknown", 1234, {})


def test_reject_invalid_pid():
    with pytest.raises(ValueError):
        create_event("process", -1, {})


def test_convert_event_to_json():
    event = create_event("process", 1234, {"command": "python"})
    assert '"pid": 1234' in event.to_json()

def test_create_process_event_with_command():
    event = create_process_event(1234, "python app.py")

    assert event.event_type == "process"
    assert event.pid == 1234
    assert event.details["command"] == "python app.py"
    assert event.timestamp is not None


def test_process_event_rejects_empty_command():
    with pytest.raises(ValueError):
        create_process_event(1234, "")


def test_process_event_rejects_invalid_pid():
    with pytest.raises(ValueError):
        create_process_event(-1, "python app.py")
def test_create_network_event_with_destination():
    event = create_network_event(1234, "127.0.0.1")

    assert event.event_type == "network"
    assert event.pid == 1234
    assert event.details["destination"] == "127.0.0.1"
    assert event.timestamp is not None


def test_network_event_rejects_empty_destination():
    with pytest.raises(ValueError):
        create_network_event(1234, "")


def test_network_event_rejects_invalid_pid():
    with pytest.raises(ValueError):
        create_network_event(-1, "127.0.0.1")
def test_create_file_event_with_path():
    event = create_file_event(1234, "sample.txt")

    assert event.event_type == "file"
    assert event.pid == 1234
    assert event.details["path"] == "sample.txt"
    assert event.timestamp is not None


def test_file_event_rejects_empty_path():
    with pytest.raises(ValueError):
        create_file_event(1234, "")


def test_file_event_rejects_invalid_pid():
    with pytest.raises(ValueError):
        create_file_event(-1, "sample.txt")