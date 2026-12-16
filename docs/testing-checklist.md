# KernelGuard - Repeatable Testing Checklist

**Prepared on:** 16 December 2026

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
| Process fixture | Passed previously | Benign child process execution verified |
| Localhost network fixture | Passed previously | Local TCP communication verified |
| Temporary file fixture | Passed previously | Write, read, and cleanup verified |
| Combined fixture execution | Passed previously | All three fixtures executed |
| Actual eBPF event capture | Pending | Requires Linux integration testing |

## 9. Important Testing Note

Successful fixture execution only confirms that the test activities can be generated.

It does not prove that KernelGuard detects, reports, or blocks those activities. Those capabilities must be verified through integration testing.
