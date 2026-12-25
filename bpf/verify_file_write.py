#!/usr/bin/env python3
"""Load bpf/file_write.c, write to a temp file, and check the event."""
import ctypes as ct
import os
import sys
import tempfile
import time

from bcc import BPF

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(SRC_DIR, "file_write.c")
COMM_LEN = 16


class EventHeader(ct.Structure):
    _fields_ = [
        ("ts_ns", ct.c_ulonglong),
        ("pid", ct.c_uint),
        ("ppid", ct.c_uint),
        ("uid", ct.c_uint),
        ("event_type", ct.c_uint),
        ("comm", ct.c_char * COMM_LEN),
    ]


class FileWriteEvent(ct.Structure):
    _fields_ = [
        ("hdr", EventHeader),
        ("count", ct.c_ulonglong),
    ]


try:
    b = BPF(src_file=SRC, cflags=[f"-I{SRC_DIR}"])
except Exception as exc:
    print(f"[FAIL] could not load: {exc}")
    sys.exit(1)

target_pid = b["target_pid"]
target_pid[ct.c_uint(os.getpid())] = ct.c_ubyte(1)

seen = []


def handle(cpu, data, size):
    seen.append(ct.cast(data, ct.POINTER(FileWriteEvent)).contents)


b.attach_kprobe(event="vfs_write", fn_name="trace_vfs_write")
b["file_events"].open_perf_buffer(handle)

with tempfile.NamedTemporaryFile() as f:
    f.write(b"kernelguard-test\n")
    f.flush()

deadline = time.time() + 2
while time.time() < deadline:
    b.perf_buffer_poll(timeout=100)

match = [e for e in seen if e.hdr.pid == os.getpid() and e.count > 0]
if not match:
    print(f"[FAIL] no file-write event for pid {os.getpid()}; saw {len(seen)} events")
    sys.exit(1)

e = match[0]
print(f"[ OK ] pid={e.hdr.pid} type={e.hdr.event_type} bytes={e.count}")
sys.exit(0)
