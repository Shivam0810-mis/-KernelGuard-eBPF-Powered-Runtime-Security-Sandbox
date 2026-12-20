#!/usr/bin/env python3
"""Load bpf/exec_events.c, exec a harmless command, and check the event."""
import os
import subprocess
import sys
import time

from bcc import BPF

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exec_events.c")

try:
    b = BPF(src_file=SRC)
except Exception as exc:
    print(f"[FAIL] could not load: {exc}")
    sys.exit(1)

seen = []


def handle(cpu, data, size):
    seen.append(b["events"].event(data))


b["events"].open_perf_buffer(handle)

proc = subprocess.Popen(["/bin/true"])
proc.wait()

deadline = time.time() + 2
while time.time() < deadline:
    b.perf_buffer_poll(timeout=100)

match = [e for e in seen if e.pid == proc.pid]
if not match:
    print(f"[FAIL] no event for pid {proc.pid}; saw {len(seen)} other events")
    sys.exit(1)

e = match[0]
print(f"[ OK ] pid={e.pid} ppid={e.ppid} uid={e.uid} type={e.event_type} "
      f"comm={e.comm.decode()} file={e.filename.decode()}")
sys.exit(0)
