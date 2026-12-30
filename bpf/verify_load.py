#!/usr/bin/env python3
"""Load minimal eBPF program with robust error handling."""

import os
import subprocess
import sys

from bcc import BPF

SRC = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "minimal.c"
)


def find_execve_symbol():
    """Find an available execve kernel symbol."""

    candidates = [
        "__x64_sys_execve",
        "sys_execve",
        "__arm64_sys_execve",
    ]

    try:
        with open("/proc/kallsyms", "r") as symbols:
            available = {
                line.split()[-1]
                for line in symbols
                if len(line.split()) >= 3
            }

    except OSError as exc:
        raise RuntimeError(
            f"Cannot read kernel symbols: {exc}"
        )

    for symbol in candidates:
        if symbol in available:
            return symbol

    raise RuntimeError(
        "No supported execve kernel symbol found."
    )


def main():

    # Check BPF source file
    if not os.path.isfile(SRC):
        print(f"[FAIL] BPF source missing: {SRC}")
        return 1

    # Detect kernel symbol
    try:
        symbol = find_execve_symbol()
        print(f"[ OK ] Found kernel symbol: {symbol}")

    except RuntimeError as exc:
        print(f"[FAIL] Symbol detection: {exc}")
        return 1

    b = None

    try:
        # Compile and load BPF program
        try:
            b = BPF(src_file=SRC)
            print("[ OK ] BPF program compiled and loaded")

        except Exception as exc:
            print(f"[FAIL] BPF compilation/load failed: {exc}")
            print(f"Error type: {type(exc).__name__}")
            print(f"Details: {exc}")
            return 1

        # Attach kprobe
        try:
            b.attach_kprobe(
                event=symbol,
                fn_name="on_exec"
            )
            print(f"[ OK ] Attached kprobe: {symbol}")

        except Exception as exc:
            print("[FAIL] Kprobe attachment failed")
            print(f"Error type: {type(exc).__name__}")
            print(f"Symbol: {symbol}")
            print(f"Details: {exc}")
            return 1

        # Runtime verification
        try:
            subprocess.run(
                ["/bin/true"],
                check=True
            )

            count = b["exec_count"][0].value

            print(f"[ OK ] execve count = {count}")

            if count > 0:
                print("[SUCCESS] eBPF verification passed")
                return 0

            print("[FAIL] No execve event detected")
            return 1

        except Exception as exc:
            print(f"[FAIL] Runtime verification failed")
            print(f"Error type: {type(exc).__name__}")
            print(f"Details: {exc}")
            return 1

    finally:
        if b is not None:
            del b


if __name__ == "__main__":
    sys.exit(main())
