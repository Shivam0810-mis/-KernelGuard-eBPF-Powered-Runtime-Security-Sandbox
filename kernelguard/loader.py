
import ctypes as ct
import os
import socket
from pathlib import Path

from kernelguard.events import create_event


COMM_LEN = 16
PATH_LEN = 256

EVENT_EXEC = 1
EVENT_CONNECT = 2
EVENT_FILE_WRITE = 3


class EventHeader(ct.Structure):
    _fields_ = [
        ("ts_ns", ct.c_ulonglong),
        ("pid", ct.c_uint),
        ("ppid", ct.c_uint),
        ("uid", ct.c_uint),
        ("event_type", ct.c_uint),
        ("comm", ct.c_char * COMM_LEN),
    ]


class ExecEvent(ct.Structure):
    _fields_ = [
        ("hdr", EventHeader),
        ("filename", ct.c_char * PATH_LEN),
    ]


class ConnectEvent(ct.Structure):
    _fields_ = [
        ("hdr", EventHeader),
        ("family", ct.c_uint),
        ("dport", ct.c_uint),
        ("daddr", ct.c_uint),
        ("policy", ct.c_uint),
    ]


class FileWriteEvent(ct.Structure):
    _fields_ = [
        ("hdr", EventHeader),
        ("count", ct.c_ulonglong),
    ]


def decode_string(value):
    return bytes(value).split(b"\0", 1)[0].decode(
        "utf-8", errors="replace"
    )


class BPFLoader:
    """Load BPF programs and receive normalized kernel events."""

    def __init__(self, target_pid, event_handler):
        if (
            isinstance(target_pid, bool)
            or not isinstance(target_pid, int)
            or target_pid <= 0
        ):
            raise ValueError("Target PID must be a positive integer")

        if not callable(event_handler):
            raise TypeError("event_handler must be callable")

        self.target_pid = target_pid
        self.event_handler = event_handler

        # PID namespace identifiers are resolved when BPF programs load.
        self.pid_namespace_device = None
        self.pid_namespace_inode = None

        self.bpf_programs = {}
        self.running = False

        self.bpf_dir = Path(__file__).resolve().parent.parent / "bpf"

    def _get_pid_namespace(self):
        """Resolve the PID namespace of the target process."""

        if self.pid_namespace_device is not None:
            return

        target_ns_path = f"/proc/{self.target_pid}/ns/pid"

        try:
            namespace = os.stat(target_ns_path)
        except OSError as exc:
            raise RuntimeError(
                f"Cannot inspect target PID namespace: {target_ns_path}"
            ) from exc

        self.pid_namespace_device = namespace.st_dev
        self.pid_namespace_inode = namespace.st_ino

    def _load_bpf(self, source_name):
        try:
            from bcc import BPF
        except ImportError as exc:
            raise RuntimeError(
                "BCC is required. Run KernelGuard in a compatible Linux environment."
            ) from exc

        source_path = self.bpf_dir / source_name

        if not source_path.is_file():
            raise FileNotFoundError(
                f"BPF source file not found: {source_path}"
            )

        self._get_pid_namespace()

        return BPF(
            src_file=str(source_path),
            cflags=[
                f"-I{self.bpf_dir}",
                "-DKG_CGROUP_SUPPORTED=0",
                f"-DKG_PIDNS_DEV={self.pid_namespace_device}",
                f"-DKG_PIDNS_INO={self.pid_namespace_inode}",
            ],
        )

    def _configure_pid(self, bpf):
        bpf["target_pid"][ct.c_uint(self.target_pid)] = ct.c_ubyte(1)

    def _handle_exec(self, cpu, data, size):
        expected = ct.sizeof(ExecEvent)

        if size < expected:
            return

        raw = ct.string_at(data, expected)
        event = ExecEvent.from_buffer_copy(raw)
        header = event.hdr

        normalized = create_event(
            "process",
            header.pid,
            {
                "command": decode_string(header.comm),
                "filename": decode_string(event.filename),
                "ppid": header.ppid,
                "uid": header.uid,
                "kernel_ts_ns": header.ts_ns,
            },
        )

        self.event_handler(normalized)

    def _handle_connect(self, cpu, data, size):
        expected = ct.sizeof(ConnectEvent)

        if size < expected:
            return

        raw = ct.string_at(data, expected)
        event = ConnectEvent.from_buffer_copy(raw)
        header = event.hdr

        destination = ".".join(
            str((event.daddr >> (8 * i)) & 0xff)
            for i in range(4)
        )

        port = socket.ntohs(event.dport & 0xffff)

        normalized = create_event(
            "network",
            header.pid,
            {
                "destination": destination,
                "port": port,
                "family": event.family,
                "comm": decode_string(header.comm),
                "uid": header.uid,
                "kernel_ts_ns": header.ts_ns,
            },
        )

        self.event_handler(normalized)

    def _handle_file_write(self, cpu, data, size):
        expected = ct.sizeof(FileWriteEvent)

        if size < expected:
            return

        raw = ct.string_at(data, expected)
        event = FileWriteEvent.from_buffer_copy(raw)
        header = event.hdr

        normalized = create_event(
            "file",
            header.pid,
            {
                "count": event.count,
                "comm": decode_string(header.comm),
                "uid": header.uid,
                "kernel_ts_ns": header.ts_ns,
                "path_available": False,
            },
        )

        self.event_handler(normalized)

    def start(self):
        if self.running:
            raise RuntimeError("BPF loader is already running")

        try:
            # Process execution monitoring.
            exec_bpf = self._load_bpf("exec_events.c")
            self._configure_pid(exec_bpf)

            exec_bpf["events"].open_ring_buffer(
                self._handle_exec
            )

            self.bpf_programs["process"] = exec_bpf

            # Network connection monitoring.
            network_bpf = self._load_bpf("tcp_connect.c")
            self._configure_pid(network_bpf)

            network_bpf.attach_kprobe(
                event="tcp_v4_connect",
                fn_name="trace_tcp_connect",
            )

            network_bpf["connect_events"].open_ring_buffer(
                self._handle_connect
            )

            self.bpf_programs["network"] = network_bpf

            # File-write monitoring.
            file_bpf = self._load_bpf("file_write.c")
            self._configure_pid(file_bpf)

            file_bpf.attach_kprobe(
                event="vfs_write",
                fn_name="trace_vfs_write",
            )

            file_bpf["file_events"].open_ring_buffer(
                self._handle_file_write
            )

            self.bpf_programs["file"] = file_bpf

            self.running = True

        except Exception:
            self.stop()
            raise

    def poll(self, timeout=100):
        if not self.running:
            raise RuntimeError("BPF loader is not running")

        # All three C programs use BPF_RINGBUF_OUTPUT.
        for bpf in self.bpf_programs.values():
            bpf.ring_buffer_poll(timeout=timeout)

    def stop(self):
        self.running = False

        for bpf in self.bpf_programs.values():
            try:
                bpf.cleanup()
            except Exception:
                pass

        self.bpf_programs.clear()
