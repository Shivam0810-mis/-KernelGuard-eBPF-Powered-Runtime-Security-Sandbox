#!/usr/bin/env python3
"""Verify userspace access to the KernelGuard network policy BPF map."""

import ctypes as ct
import os
import socket
import struct
import sys

from bcc import BPF

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(SRC_DIR, "tcp_connect.c")

KG_POLICY_ALLOW = 1
KG_POLICY_DENY = 2


class NetworkPolicyKey(ct.Structure):
    _fields_ = [
        ("family", ct.c_ushort),
        ("dport", ct.c_ushort),
        ("daddr", ct.c_uint),
    ]


try:
    b = BPF(
        src_file=SRC,
        cflags=[
            f"-I{SRC_DIR}",
            "-DKG_CGROUP_SUPPORTED=0",
        ],
    )
except Exception as exc:
    print(f"[FAIL] BPF load failed: {exc}")
    sys.exit(1)


policy_map = b["network_policy"]

allow_key = NetworkPolicyKey(
    socket.AF_INET,
    socket.htons(8080),
    struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0],
)

deny_key = NetworkPolicyKey(
    socket.AF_INET,
    socket.htons(9090),
    struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0],
)

try:
    policy_map[allow_key] = ct.c_uint(KG_POLICY_ALLOW)
    policy_map[deny_key] = ct.c_uint(KG_POLICY_DENY)

    allow_result = policy_map[allow_key]
    deny_result = policy_map[deny_key]

    if allow_result.value != KG_POLICY_ALLOW:
        raise RuntimeError("ALLOW policy value mismatch")

    if deny_result.value != KG_POLICY_DENY:
        raise RuntimeError("DENY policy value mismatch")

    print("[ OK ] ALLOW policy inserted and verified")
    print("[ OK ] DENY policy inserted and verified")
    print("[SUCCESS] Userspace BPF policy map interface works")

except Exception as exc:
    print(f"[FAIL] Policy map test failed: {exc}")
    sys.exit(1)

finally:
    try:
        del policy_map[allow_key]
        del policy_map[deny_key]
    except Exception:
        pass

