#!/usr/bin/env python3
"""Load bpf/exec_events.c, exec a harmless command, and check the event."""
import ctypes as ct
import os
import subprocess
import sys
import time

from bcc import BPF

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(SRC_DIR, "exec_events.c")
COMM_LEN = 16
PATH_LEN = 256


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


def cstr(raw):
    return bytes(raw).split(b"\0", 1)[0].decode(errors="replace")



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

seen = []


def handle(cpu, data, size):
    seen.append(ct.cast(data, ct.POINTER(ExecEvent)).contents)


b["events"].open_perf_buffer(handle)

# Child waits until parent adds its PID to the BPF map.
read_fd, write_fd = os.pipe()
pid = os.fork()

if pid == 0:
    os.close(write_fd)
    try:
        os.read(read_fd, 1)
    finally:
        os.close(read_fd)
    os.execv("/bin/true", ["/bin/true"])

os.close(read_fd)
try:
    target_pid = b["target_pid"]
    target_pid[ct.c_uint(pid)] = ct.c_ubyte(1)
    os.write(write_fd, b"1")
finally:
    os.close(write_fd)

os.waitpid(pid, 0)

deadline = time.time() + 2
while time.time() < deadline:
    b.perf_buffer_poll(timeout=100)

match = [e for e in seen if e.hdr.pid == pid]
if not match:
    print(f"[FAIL] no event for pid {pid}; saw {len(seen)} other events")
    sys.exit(1)

e = match[0]
h = e.hdr
print(f"[ OK ] pid={h.pid} ppid={h.ppid} uid={h.uid} type={h.event_type} "
      f"comm={cstr(h.comm)} file={cstr(e.filename)}")
sys.exit(0)
