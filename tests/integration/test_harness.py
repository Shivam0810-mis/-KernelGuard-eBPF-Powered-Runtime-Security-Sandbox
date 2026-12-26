"""KernelGuard integration test harness.

Runs harmless activity fixtures and records their execution results.
This harness does not claim to capture actual eBPF kernel events.
"""

import json
import subprocess
import sys
import re
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = PROJECT_ROOT / "examples"
RESULTS_DIR = PROJECT_ROOT / "test-results"
REPORT_FILE = RESULTS_DIR / "harness-results.json"

def redact_sensitive_paths(text):
    """Hide the local user profile path from saved test evidence."""
    user_home = str(Path.home())

    if user_home:
        text = re.sub(
            re.escape(user_home),
            "<USER_HOME>",
            text,
            flags=re.IGNORECASE,
        )

    return text

FIXTURES = [
    {
        "name": "process_execution",
        "script": "process_test.py",
        "expected_markers": [
            "[TEST] Starting process execution test",
            "[CHILD] KernelGuard test process executed successfully",
            "[TEST] Process execution test completed successfully",
        ],
        "expected_activity": "Child process execution",
    },
    {
        "name": "network_connection",
        "script": "network_test.py",
        "expected_markers": [
            "[TEST] Starting localhost network test",
            "[TEST] Connection accepted from",
            "[TEST] Received: KernelGuard localhost test",
            "[TEST] Network test completed successfully",
        ],
        "expected_activity": "Localhost TCP connection",
    },
    {
        "name": "file_write",
        "script": "file_write_test.py",
        "expected_markers": [
            "[TEST] Starting file write test",
            "[TEST] File write and read verification successful",
            "[TEST] Temporary directory cleaned up",
            "[TEST] File write test completed successfully",
        ],
        "expected_activity": "Temporary file write and read",
    },
]


def run_fixture(fixture):
    """Run one fixture and validate its expected output."""

    script_path = EXAMPLES_DIR / fixture["script"]
    started_at = datetime.now(timezone.utc).isoformat()

    result = {
        "name": fixture["name"],
        "script": fixture["script"],
        "expected_activity": fixture["expected_activity"],
        "started_at": started_at,
        "return_code": None,
        "stdout": "",
        "stderr": "",
        "missing_markers": [],
        "status": "FAILED",
        "error": None,
    }

    if not script_path.is_file():
        result["error"] = f"Fixture not found: {script_path}"
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        return result

    try:
        process = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

        result["return_code"] = process.returncode
        result["stdout"] = redact_sensitive_paths(process.stdout)
        result["stderr"] = redact_sensitive_paths(process.stderr)

        combined_output = process.stdout + process.stderr

        result["missing_markers"] = [
            marker
            for marker in fixture["expected_markers"]
            if marker not in combined_output
        ]

        if process.returncode == 0 and not result["missing_markers"]:
            result["status"] = "PASSED"

    except subprocess.TimeoutExpired:
        result["error"] = "Fixture execution timed out after 20 seconds"

    except OSError as error:
        result["error"] = redact_sensitive_paths(str(error))

    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    return result


def main():
    """Run all fixtures and save a JSON report."""

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("KernelGuard - Integration Test Harness")
    print("=" * 60)

    results = []

    for fixture in FIXTURES:
        print(f"\n[RUNNING] {fixture['name']}")

        result = run_fixture(fixture)
        results.append(result)

        print(f"[{result['status']}] {fixture['script']}")

        if result["return_code"] is not None:
            print(f"Exit code: {result['return_code']}")

        if result["missing_markers"]:
            print("Missing expected output markers:")
            for marker in result["missing_markers"]:
                print(f"  - {marker}")

        if result["error"]:
            print(f"Error: {result['error']}")

    passed = sum(item["status"] == "PASSED" for item in results)
    failed = len(results) - passed

    report = {
        "project": "KernelGuard",
        "suite": "Benign Activity Fixture Execution",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
        },
        "ebpf_event_capture": {
            "status": "NOT_CONNECTED",
            "note": (
                "This harness validates fixture execution only. "
                "Actual eBPF event capture requires the integrated "
                "eBPF and Python controller pipeline."
            ),
        },
        "results": results,
    }

    REPORT_FILE.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8",
    )

    print("\n" + "=" * 60)
    print(f"Total: {len(results)} | Passed: {passed} | Failed: {failed}")
    print(f"Report saved: {REPORT_FILE.relative_to(PROJECT_ROOT)}")
    print("Actual eBPF event capture: NOT CONNECTED")
    print("=" * 60)

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
