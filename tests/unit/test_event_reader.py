
import json
import pytest

from kernelguard.event_reader import EventReader
from kernelguard.events import create_event
from kernelguard.event_reader import filter_events_by_pid
from kernelguard.event_reader import EventReader

def test_parse_dictionary_event():
    reader = EventReader()
    event = reader.parse_event({
        "event_type": "process",
        "pid": 1234,
        "details": {"command": "python"}
    })

    assert event.event_type == "process"
    assert event.pid == 1234


def test_parse_json_event():
    reader = EventReader()
    raw = json.dumps({
        "event_type": "network",
        "pid": 1234,
        "details": {"destination": "127.0.0.1"}
    })

    event = reader.parse_event(raw)
    assert event.event_type == "network"


def test_reject_invalid_json():
    with pytest.raises(ValueError):
        EventReader().parse_event("{invalid json}")


def test_reject_missing_fields():
    with pytest.raises(ValueError):
        EventReader().parse_event({"event_type": "process"})


def test_parse_batch():
    reader = EventReader()
    events = reader.parse_batch([
        {"event_type": "process", "pid": 100, "details": {}},
        {"event_type": "file", "pid": 200, "details": {"path": "test.txt"}}
    ])

    assert len(events) == 2
    assert events[0].event_type == "process"
    assert events[1].event_type == "file"


def test_reject_non_list_batch():
    with pytest.raises(TypeError):
        EventReader().parse_batch({})
def test_filter_events_by_pid():
    events = [
        create_event("process", 1001, {"command": "python"}),
        create_event("network", 1002, {"destination": "127.0.0.1"}),
        create_event("file", 1001, {"path": "sample.txt"}),
    ]

    result = filter_events_by_pid(events, 1001)

    assert len(result) == 2
    assert all(event.pid == 1001 for event in result)


def test_filter_events_returns_empty_list():
    events = [
        create_event("process", 1001, {"command": "python"})
    ]

    result = filter_events_by_pid(events, 2000)

    assert result == []


def test_filter_events_rejects_invalid_pid():
    events = []

    with pytest.raises(ValueError):
        filter_events_by_pid(events, -1)


def test_filter_events_rejects_non_list():
    with pytest.raises(TypeError):
        filter_events_by_pid("invalid", 1001)
def test_validate_valid_event():
    reader = EventReader()
    event = {
        "event_type": "process",
        "pid": 1234,
        "details": {"command": "python"}
    }

    assert reader.validate_event(event) is True


def test_validate_event_rejects_invalid_type():
    reader = EventReader()
    event = {
        "event_type": "unknown",
        "pid": 1234,
        "details": {}
    }

    with pytest.raises(ValueError):
        reader.validate_event(event)


def test_validate_event_rejects_invalid_details():
    reader = EventReader()
    event = {
        "event_type": "network",
        "pid": 1234,
        "details": "invalid"
    }

    with pytest.raises(ValueError):
        reader.validate_event(event)


def test_validate_event_rejects_invalid_pid():
    reader = EventReader()
    event = {
        "event_type": "file",
        "pid": -1,
        "details": {}
    }

    with pytest.raises(ValueError):
        reader.validate_event(event)
