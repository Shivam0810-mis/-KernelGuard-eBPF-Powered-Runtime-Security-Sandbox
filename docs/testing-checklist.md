# KernelGuard - Repeatable Testing Checklist

**Prepared on:** 16 December 2026
**Updated on:** 17 December 2026

## 1. Purpose

This checklist defines repeatable benign tests for generating process execution, localhost network activity, and temporary file write activity.

These tests generate normal system activity. They do not independently verify eBPF event capture.

## 2. Prerequisites

- [ ] Python is installed and accessible from PowerShell.
- [ ] Git repository is available locally.
- [ ] Repository root directory is open in PowerShell.
- [ ] Test fixture files exist inside the examples directory.

## 3. Process Execution Test

Fixture: `examples/process_test.py`

Command:

`python examples/process_test.py`

Expected result:
- [ ] Python child process is created.
- [ ] Child process executes successfully.
- [ ] Output confirms successful execution.
- [ ] No unexpected error occurs.

## 4. Localhost Network Test

Fixture: `examples/network_test.py`

Command:

`python examples/network_test.py`

Expected result:
- [ ] Local TCP server starts.
- [ ] Client connects using localhost.
- [ ] Server receives the test payload.
- [ ] Connection completes without unexpected errors.

## 5. Temporary File Write Test

Fixture: `examples/file_write_test.py`

Command:

`python examples/file_write_test.py`

Expected result:
- [ ] Temporary directory is created.
- [ ] Test file is written successfully.
- [ ] Written content is read and verified.
- [ ] Temporary directory is cleaned up.

## 6. Combined Fixture Test

Run all three fixtures:

`python examples/process_test.py`

`python examples/network_test.py`

`python examples/file_write_test.py`

- [ ] All three scripts execute successfully.
- [ ] No unexpected errors occur.
- [ ] Temporary test data is cleaned up.

## 7. eBPF Integration Verification

To be completed after integration with the eBPF monitoring components in a verified Linux environment.

- [ ] Process execution event is observed.
- [ ] Localhost network event is observed.
- [ ] File write event is observed.
- [ ] Captured events contain expected metadata.
- [ ] No unexpected system instability occurs.

## 8. Test Result Recording

| Test | Result | Notes |
|---|---|---|
| Process fixture | Passed | Verified through Day 5 test harness |
| Localhost network fixture | Passed | Verified through Day 5 test harness |
| Temporary file fixture | Passed | Verified through Day 5 test harness |
| Combined fixture execution | Passed | 3 out of 3 fixtures passed |
| Test harness | Passed | JSON report generated successfully |
| Actual eBPF event capture | Pending | Requires Linux integration testing |

## 9. Important Testing Note

Successful fixture execution only confirms that the test activities can be generated.

It does not prove that KernelGuard detects, reports, or blocks those activities. Those capabilities must be verified through integration testing.

## 10. Day 5 - Automated Test Harness

Harness file: `tests/integration/test_harness.py`

Run command:

`python tests/integration/test_harness.py`

The harness:
- Executes all three benign activity fixtures.
- Captures standard output and standard error.
- Records process exit codes.
- Checks expected output markers.
- Records individual fixture pass/fail status.
- Generates a structured JSON test report.

Report location:

`test-results/harness-results.json`

Verified results on 17 December 2026:

| Metric | Result |
|---|---|
| Total fixtures | 3 |
| Passed | 3 |
| Failed | 0 |
| JSON report | Generated |
| Actual eBPF event capture | Not connected |

**Verification limitation:** The automated harness validates fixture execution only. It does not capture or verify actual eBPF kernel events. Actual event capture remains pending until the eBPF and Python controller pipeline is integrated and tested in a supported Linux environment.


## 11. Day 8 - eBPF PID and Cgroup Filtering

Verified on Ubuntu 26.04.1 LTS with kernel 7.0.0-48-generic,
BCC 0.35.0 and cgroup v2.

| Verification | Result |
|---|---|
| TCP connect with matching PID and cgroup | Passed |
| TCP connect with mismatched cgroup | Passed - event rejected |
| Exec event capture with configured cgroup | Passed |
| File-write event capture with configured cgroup | Passed |
| Python verification script syntax | Passed |

The TCP negative test used an intentionally incorrect cgroup ID.
No matching event was captured, confirming cgroup-based rejection.

The unsupported-helper PID-only fallback is implemented but
has not yet been tested on a kernel without helper support.

These results verify the individual eBPF hooks and their
verification scripts; they do not establish completion of the
full controller-to-policy integration pipeline.
