
import ctypes as ct

from kernelguard.loader import (
    BPFLoader,
    EventHeader,
    ExecEvent,
    ConnectEvent,
    FileWriteEvent,
)


def make_header(event_type):
    header = EventHeader()
    header.ts_ns = 123456789
    header.pid = 1234
    header.ppid = 1000
    header.uid = 1000
    header.event_type = event_type
    header.comm = b"python"
    return header


def test_decode_process_event():
    received = []
    loader = BPFLoader(1234, received.append)

    event = ExecEvent()
    event.hdr = make_header(1)
    event.filename = b"/usr/bin/python"

    loader._handle_exec(
        0, ct.addressof(event), ct.sizeof(event)
    )

    assert len(received) == 1
    assert received[0].event_type == "process"
    assert received[0].pid == 1234
    assert received[0].details["filename"] == "/usr/bin/python"


def test_decode_network_event():
    received = []
    loader = BPFLoader(1234, received.append)

    event = ConnectEvent()
    event.hdr = make_header(2)
    event.family = 2
    event.dport = 9
    event.daddr = (
        127 | (0 << 8) | (0 << 16) | (1 << 24)
    )

    loader._handle_connect(
        0, ct.addressof(event), ct.sizeof(event)
    )

    assert len(received) == 1
    assert received[0].event_type == "network"
    assert received[0].details["destination"] == "127.0.0.1"
    assert received[0].details["port"] == 2304


def test_decode_file_write_event():
    received = []
    loader = BPFLoader(1234, received.append)

    event = FileWriteEvent()
    event.hdr = make_header(3)
    event.count = 128

    loader._handle_file_write(
        0, ct.addressof(event), ct.sizeof(event)
    )

    assert len(received) == 1
    assert received[0].event_type == "file"
    assert received[0].details["count"] == 128
    assert received[0].details["path_available"] is False


def test_ignore_incomplete_process_event():
    received = []
    loader = BPFLoader(1234, received.append)

    event = ExecEvent()

    loader._handle_exec(
        0, ct.addressof(event), ct.sizeof(event) - 1
    )

    assert received == []

