#!/usr/bin/env python3
"""Load file_write.c and verify a temporary file-write event."""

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
                cgroup_path = os.path.join(
                    "/sys/fs/cgroup", path.lstrip("/")
                )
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
        probe_bpf.cleanup()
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


target_pid_value = os.getpid()
pid_namespace = os.stat(f"/proc/{target_pid_value}/ns/pid")

try:
    b = BPF(
        src_file=SRC,
        cflags=[
            f"-I{SRC_DIR}",
            f"-DKG_CGROUP_SUPPORTED={int(CGROUP_SUPPORTED)}",
            f"-DKG_PIDNS_DEV={pid_namespace.st_dev}",
            f"-DKG_PIDNS_INO={pid_namespace.st_ino}",
        ],
    )
except Exception as exc:
    print(f"[FAIL] could not load: {exc}")
    sys.exit(1)

configure_cgroup_filter(b)

b["target_pid"][ct.c_uint(target_pid_value)] = ct.c_ubyte(1)

seen = []


def handle(ctx, data, size):
    expected_size = ct.sizeof(FileWriteEvent)

    if size < expected_size:
        print(f"[WARN] incomplete file-write event: size={size}")
        return

    raw = ct.string_at(data, expected_size)
    event = FileWriteEvent.from_buffer_copy(raw)
    seen.append(event)

    print(
        f"PID={event.hdr.pid} "
        f"PPID={event.hdr.ppid} "
        f"COMM={event.hdr.comm.decode(errors='replace')} "
        f"COUNT={event.count}"
    )


b.attach_kprobe(
    event="vfs_write",
    fn_name="trace_vfs_write",
)

b["file_events"].open_perf_buffer(handle)

with tempfile.NamedTemporaryFile() as f:
    f.write(b"kernelguard-test\n")
    f.flush()

    deadline = time.time() + 2
    while time.time() < deadline:
        b.perf_buffer_poll(timeout=100)

match = [
    event
    for event in seen
    if event.hdr.pid == target_pid_value and event.count > 0
]

if not match:
    print(
        f"[FAIL] no file-write event for pid {target_pid_value}; "
        f"saw {len(seen)} events"
    )
    b.cleanup()
    sys.exit(1)

total_bytes = sum(event.count for event in match)

print(
    f"[ OK ] pid={target_pid_value} "
    f"events={len(match)} "
    f"total_bytes={total_bytes}"
)

b.cleanup()
sys.exit(0)
