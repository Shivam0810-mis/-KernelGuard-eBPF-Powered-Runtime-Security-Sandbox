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



def current_cgroup_id():
    with open("/proc/self/cgroup") as f:
        for line in f:
            hierarchy, controllers, path = line.strip().split(":", 2)
            if hierarchy == "0" and controllers == "":
                cgroup_path = os.path.join("/sys/fs/cgroup", path.lstrip("/"))
                return os.stat(cgroup_path).st_ino
    raise RuntimeError("Could not find unified cgroup v2 path")


def cgroup_helper_supported():
    probe = r"""
#include <uapi/linux/ptrace.h>
int check_cgroup_helper(void *ctx)
{
    u64 id = bpf_get_current_cgroup_id();
    return id == 0;
}
"""
    try:
        probe_bpf = BPF(text=probe)
        return True
    except Exception as exc:
        print("[WARN] cgroup helper unavailable; using PID-only fallback")
        print(exc)
        return False


CGROUP_SUPPORTED = cgroup_helper_supported()


def configure_cgroup_filter(bpf):
    if not CGROUP_SUPPORTED:
        print("[INFO] cgroup filtering disabled; PID-only mode")
        return

    cgid = current_cgroup_id()
    bpf["target_cgroup"][ct.c_ulonglong(cgid)] = ct.c_ubyte(1)
    bpf["cgroup_filter_enabled"][ct.c_int(0)] = ct.c_uint(1)
    print(f"[INFO] cgroup filtering enabled; cgroup_id={cgid}")

try:
    b = BPF(src_file=SRC, cflags=[f"-I{SRC_DIR}", f"-DKG_CGROUP_SUPPORTED={int(CGROUP_SUPPORTED)}"])
except Exception as exc:
    print(f"[FAIL] could not load: {exc}")
    sys.exit(1)

configure_cgroup_filter(b)

target_pid = b["target_pid"]
target_pid[ct.c_uint(os.getpid())] = ct.c_ubyte(1)

seen = []

class KgEventHeader(ct.Structure):
    _fields_ = [
        ("ts_ns", ct.c_ulonglong),
        ("pid", ct.c_uint),
        ("ppid", ct.c_uint),
        ("uid", ct.c_uint),
        ("event_type", ct.c_uint),
        ("comm", ct.c_char * 16),
    ]

class EventStruct(ct.Structure):
    _fields_ = [
        ("hdr", KgEventHeader),
        ("count", ct.c_ulonglong),
    ]

def handle(ctx, data, size):
    if size < ct.sizeof(EventStruct):
        print(f"Invalid event size: {size}")
        return

    event = ct.cast(data, ct.POINTER(EventStruct)).contents


    seen.append(EventStruct.from_buffer_copy(
        ct.string_at(data, size)
    ))
    
    print(
    f"PID={event.hdr.pid} "
    f"PPID={event.hdr.ppid} "
    f"COMM={event.hdr.comm.decode(errors='replace')} "
    f"COUNT={event.count}"
)


b.attach_kprobe(event="vfs_write", fn_name="trace_vfs_write")
b["file_events"].open_ring_buffer(handle)

with tempfile.NamedTemporaryFile() as f:
    f.write(b"kernelguard-test\n")
    f.flush()

deadline = time.time() + 2
while time.time() < deadline:
    b.ring_buffer_poll(timeout=100)

match = [e for e in seen if e.hdr.pid == os.getpid() and e.count > 0]
if not match:
    print(f"[FAIL] no file-write event for pid {os.getpid()}; saw {len(seen)} events")
    sys.exit(1)

e = match[0]
print(f"[ OK ] pid={e.hdr.pid} type={e.hdr.event_type} bytes={e.count}")
sys.exit(0)
