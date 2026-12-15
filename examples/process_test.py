"""Harmless process execution fixture for KernelGuard."""

import subprocess
import sys

def main():
    print("[TEST] Starting process execution test")

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "print('[CHILD] KernelGuard test process executed successfully')",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    print(result.stdout.strip())
    print("[TEST] Process execution test completed successfully")

if __name__ == "__main__":
    main()
