
import json
import pytest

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
    with pytest.raises(ValueError):
        EventReader().parse_batch({})
