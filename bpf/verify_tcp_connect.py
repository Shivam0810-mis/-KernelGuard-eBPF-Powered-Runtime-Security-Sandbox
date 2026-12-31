#!/usr/bin/env python3
"""Load tcp_connect.c, open a TCP socket, and verify the connect event."""

import ctypes as ct
import os
import socket
import sys
import time
import struct

from bcc import BPF

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(SRC_DIR, "tcp_connect.c")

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


class ConnectEvent(ct.Structure):
    _fields_ = [
        ("hdr", EventHeader),
        ("family", ct.c_uint),
        ("dport", ct.c_uint),
        ("daddr", ct.c_uint),
        ("policy", ct.c_uint),
    ]


class NetworkPolicyKey(ct.Structure):
    _fields_ = [
        ("family", ct.c_ushort),
        ("dport", ct.c_ushort),
        ("daddr", ct.c_uint),
    ]


def current_cgroup_id():
    with open("/proc/self/cgroup") as f:
        for line in f:
            hierarchy, controllers, path = line.strip().split(":", 2)

            if hierarchy == "0" and controllers == "":
                cgroup_path = os.path.join(
                    "/sys/fs/cgroup",
                    path.lstrip("/"),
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
        BPF(text=probe)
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

    if os.getenv("KG_TEST_WRONG_CGROUP") == "1":
        cgid += 1
        print("[TEST] Using intentionally wrong cgroup ID")

    bpf["target_cgroup"][ct.c_ulonglong(cgid)] = ct.c_ubyte(1)
    bpf["cgroup_filter_enabled"][ct.c_int(0)] = ct.c_uint(1)

    print(f"[INFO] cgroup filtering enabled; cgroup_id={cgid}")


target_pid_value = os.getpid()
pid_namespace = os.stat(f"/proc/{target_pid_value}/ns/pid")

PIDNS_DEV = pid_namespace.st_dev
PIDNS_INO = pid_namespace.st_ino

try:
    b = BPF(
        src_file=SRC,
        cflags=[
            f"-I{SRC_DIR}",
            f"-DKG_CGROUP_SUPPORTED={int(CGROUP_SUPPORTED)}",
            f"-DKG_PIDNS_DEV={PIDNS_DEV}",
            f"-DKG_PIDNS_INO={PIDNS_INO}",
        ],
    )
except Exception as exc:
    print(f"[FAIL] could not load: {exc}")
    sys.exit(1)


configure_cgroup_filter(b)

policy_map = b["network_policy"]

policy_key = NetworkPolicyKey(
    socket.AF_INET,
    socket.htons(9),
    struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0],
)

policy_map[policy_key] = ct.c_uint(2)
print("[TEST] Inserted DENY policy for 127.0.0.1:9")

target_pid = b["target_pid"]
target_pid_value = os.getpid() + 1 if os.getenv("KG_TEST_WRONG_PID") == "1" else os.getpid()
target_pid[ct.c_uint(target_pid_value)] = ct.c_ubyte(1)

if os.getenv("KG_TEST_WRONG_PID") == "1":
    print(f"[TEST] Using intentionally wrong PID: {target_pid_value}")

seen = []


def handle(ctx, data, size):
    event = ConnectEvent.from_buffer_copy(ct.string_at(data, size))
    seen.append(event)

# Attach the TCP connect kprobe and register the Perf Buffer callback.
b.attach_kprobe(
    event="tcp_v4_connect",
    fn_name="trace_tcp_connect",
)

b.attach_kprobe(event="tcp_v4_connect", fn_name="trace_tcp_connect")
b["connect_events"].open_ring_buffer(handle)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    s.connect(("127.0.0.1", 9))
except OSError:
    pass
finally:
    s.close()


# Poll the Perf Buffer for incoming events.
deadline = time.time() + 2

while time.time() < deadline:
    b.ring_buffer_poll(timeout=100)


match = [
    event
    for event in seen
    if event.hdr.pid == target_pid_value
]

if os.getenv("KG_TEST_WRONG_PID") == "1":
    if match:
        print("[FAIL] event captured despite wrong PID")
        sys.exit(1)

    print("[ OK ] event correctly rejected for wrong PID")
    sys.exit(0)

if os.getenv("KG_TEST_WRONG_CGROUP") == "1":
    if match:
        print("[FAIL] event captured despite wrong cgroup ID")
        sys.exit(1)

    print("[ OK ] event correctly rejected for wrong cgroup")
    sys.exit(0)


if not match:
    print(
        f"[FAIL] no connect event for pid {target_pid_value}; "
        f"saw {len(seen)} events"
    )
    sys.exit(1)

e = match[0]
h = e.hdr
ip = ".".join(str((e.daddr >> (8 * i)) & 0xff) for i in range(4))
print(f"[ OK ] pid={h.pid} type={h.event_type} family={e.family} "
      f"dst={ip}:{socket.ntohs(e.dport)} policy={e.policy}")
sys.exit(0)
