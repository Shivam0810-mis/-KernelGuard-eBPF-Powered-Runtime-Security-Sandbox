
import ctypes as ct
import socket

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
    event.dport = socket.htons(9)
    event.daddr = (
        127 | (0 << 8) | (0 << 16) | (1 << 24)
    )

    loader._handle_connect(
        0, ct.addressof(event), ct.sizeof(event)
    )

    assert len(received) == 1
    assert received[0].event_type == "network"
    assert received[0].details["destination"] == "127.0.0.1"
    assert received[0].details["port"] == 9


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


class FakeTable:
    def __init__(self):
        self.ring_callback = None
        self.perf_callback = None
        self.pid_writes = []

    def __setitem__(self, key, value):
        self.pid_writes.append((key.value, value.value))

    def open_ring_buffer(self, callback):
        self.ring_callback = callback

    def open_perf_buffer(self, callback):
        self.perf_callback = callback
class FakeBPF:
    def __init__(self, fail_attach=False):
        self.tables = {}
        self.poll_calls = []
        self.attached_kprobes = []
        self.fail_attach = fail_attach
        self.cleanup_called = False

    def __getitem__(self, name):
        return self.tables.setdefault(name, FakeTable())

    def attach_kprobe(self, event, fn_name):
        if self.fail_attach:
            raise RuntimeError("Simulated kprobe attachment failure")

        self.attached_kprobes.append((event, fn_name))

    def ring_buffer_poll(self, timeout=100):
        self.poll_calls.append(("ring", timeout))

    def perf_buffer_poll(self, timeout=100):
        self.poll_calls.append(("perf", timeout))

    def cleanup(self):
        self.cleanup_called = True


def test_start_registers_correct_buffer_types(monkeypatch):
    loader = BPFLoader(1234, lambda event: None)

    exec_bpf = FakeBPF()
    network_bpf = FakeBPF()
    file_bpf = FakeBPF()

    fake_programs = {
        "exec_events.c": exec_bpf,
        "tcp_connect.c": network_bpf,
        "file_write.c": file_bpf,
    }

    monkeypatch.setattr(
        loader,
        "_load_bpf",
        lambda source: fake_programs[source],
    )

    loader.start()

    # All three programs must use Perf Buffers.
    assert exec_bpf.tables["events"].perf_callback is not None
    assert exec_bpf.tables["events"].ring_callback is None

    assert network_bpf.tables["connect_events"].perf_callback is not None
    assert network_bpf.tables["connect_events"].ring_callback is None

    assert file_bpf.tables["file_events"].perf_callback is not None
    assert file_bpf.tables["file_events"].ring_callback is None

    loader.stop()

def test_poll_uses_correct_polling_methods(monkeypatch):
    loader = BPFLoader(1234, lambda event: None)

    exec_bpf = FakeBPF()
    network_bpf = FakeBPF()
    file_bpf = FakeBPF()

    loader.bpf_programs = {
        "process": exec_bpf,
        "network": network_bpf,
        "file": file_bpf,
    }

    loader.running = True
    loader.poll(timeout=50)

    # All three programs must use perf_buffer_poll.
    assert exec_bpf.poll_calls == [("perf", 50)]
    assert network_bpf.poll_calls == [("perf", 50)]
    assert file_bpf.poll_calls == [("perf", 50)]

def test_start_cleans_up_all_loaded_programs_on_failure(monkeypatch):
    loader = BPFLoader(1234, lambda event: None)

    exec_bpf = FakeBPF()
    network_bpf = FakeBPF(fail_attach=True)

    fake_programs = {
        "exec_events.c": exec_bpf,
        "tcp_connect.c": network_bpf,
    }

    monkeypatch.setattr(
        loader,
        "_load_bpf",
        lambda source: fake_programs[source],
    )

    import pytest

    with pytest.raises(
        RuntimeError,
        match="Simulated kprobe attachment failure",
    ):
        loader.start()

    assert exec_bpf.cleanup_called is True
    assert network_bpf.cleanup_called is True
    assert loader.bpf_programs == {}
    assert loader.running is False