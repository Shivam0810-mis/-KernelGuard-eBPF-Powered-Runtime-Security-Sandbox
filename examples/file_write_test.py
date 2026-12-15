"""Harmless temporary file-write fixture for KernelGuard."""

import tempfile
from pathlib import Path


def main():
    print("[TEST] Starting file write test")

    test_content = "KernelGuard temporary file write test"

    with tempfile.TemporaryDirectory(prefix="kernelguard_") as temp_dir:
        file_path = Path(temp_dir) / "test_output.txt"

        file_path.write_text(test_content, encoding="utf-8")

        print(f"[TEST] File created: {file_path}")

        received_content = file_path.read_text(encoding="utf-8")

        print(f"[TEST] File content: {received_content}")

        assert received_content == test_content

        print("[TEST] File write and read verification successful")

    print("[TEST] Temporary directory cleaned up")
    print("[TEST] File write test completed successfully")


if __name__ == "__main__":
    main()
