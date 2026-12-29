#!/usr/bin/env python3
"""Load bpf/minimal.c, run a harmless command, and read the counter."""
import os
import subprocess
import sys

from bcc import BPF

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "minimal.c")

try:
    b = BPF(src_file=SRC)
    b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="on_exec")
except Exception as exc:
    print(f"[FAIL] could not load or attach: {exc}")
    sys.exit(1)

subprocess.run(["/bin/true"], check=True)
count = b["exec_count"][0].value
print(f"[ OK ] program loaded; execve count = {count}")
sys.exit(0 if count > 0 else 1)
