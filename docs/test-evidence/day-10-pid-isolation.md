# Day 10 – Process Ownership and PID Isolation Test Evidence

## Objective

Verify that the KernelGuard controller does not terminate an unrelated process when stopping a target process that was not launched by the controller.

## Test Environment

- Operating System: Windows
- Python: 3.13.12
- Pytest: 9.1.1
- Test date: 22 December 2026

## Test Implemented

A new controller unit test was added:

`test_controller_does_not_stop_unrelated_process`

The test performs the following operations:

1. Starts a separate Python process as an unrelated process.
2. Creates a controller targeting the current Python process.
3. Starts controller tracking for the current process.
4. Verifies that the unrelated process is still running.
5. Calls the controller's stop method.
6. Verifies that the unrelated process remains running.
7. Verifies that the tracked existing process remains running.
8. Terminates the unrelated test process during cleanup.

## Controller Unit Test Results

- Total tests: 5
- Passed: 5
- Failed: 0

The new process-ownership isolation test passed successfully.

## Complete Test Suite Results

- Total tests: 7
- Passed: 7
- Failed: 0
- Execution time: 0.20 seconds

## Integration Harness Results

All three benign activity fixtures passed:

1. Process execution – PASSED
2. Localhost network connection – PASSED
3. Temporary file write – PASSED

Summary:
- Total fixtures: 3
- Passed: 3
- Failed: 0

The harness report was generated at:

`test-results/harness-results.json`

## Actual eBPF PID Filtering Status

Status: NOT CONNECTED / NOT VERIFIED

The new test verifies controller-level process ownership behaviour. It confirms that the controller does not terminate an unrelated process when stopping an existing-process target.

It does not verify that eBPF kernel hooks filter events by target PID or exclude unrelated process events.

Actual kernel-level PID isolation remains dependent on the integration of:

- Member 1: eBPF hooks and target PID filtering.
- Member 2: BCC event collection, decoding, and controller integration.

These tests were executed on Windows and do not constitute Linux eBPF runtime verification.

## Conclusion

Day 10 controller-level process ownership isolation testing passed successfully. The complete test suite passed 7/7 tests, and the integration harness passed 3/3 fixtures.

Actual eBPF PID-based event filtering remains pending and must be verified separately in a compatible Linux environment after the kernel and userspace monitoring pipeline is integrated.
