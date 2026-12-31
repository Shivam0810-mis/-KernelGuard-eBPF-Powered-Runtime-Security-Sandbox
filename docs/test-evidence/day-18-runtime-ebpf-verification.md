# Day 18 – Runtime eBPF Verification

**Date:** 31 December 2026  
**Project:** KernelGuard – eBPF-Powered Runtime Security Sandbox  
**Role:** Member 3 – Integration, QA, Testing & Documentation  
**Environment:** WSL2, Ubuntu 24.04

## 1. Objective

Resolve runtime event-capture issues and verify process execution, file-write and TCP connection monitoring using standalone eBPF verification scripts.

## 2. Issues Identified and Resolved

### PID Namespace Mismatch

The BPF programs originally used the global PID returned by `bpf_get_current_pid_tgid()`, while userspace registered namespace-visible PIDs.

This mismatch prevented the target PID map from matching the monitored process.

**Resolution:** Implemented namespace-aware PID retrieval using `bpf_get_ns_current_pid_tgid()` and passed the target PID namespace device and inode through compiler flags.

### Perf Buffer Compatibility

The eBPF programs use `BPF_PERF_OUTPUT`, but the loader and verification scripts previously used Ring Buffer APIs for some programs.

**Resolution:** Standardized event handling on `open_perf_buffer()` and `perf_buffer_poll()` for process, network and file-write monitoring.

## 3. Runtime Verification Results

### Process Execution Monitoring

Command:

`sudo -E python3 bpf/verify_exec_events.py`

Result:
- Process execution event successfully captured.
- Namespace-visible PID correctly reported.
- Executable path `/bin/true` captured.

**Status: PASS**

### File-Write Monitoring

Command:

`sudo -E python3 bpf/verify_file_write.py`

Result:
- File-write events successfully captured.
- Two matching events observed.
- Individual event counts: 4 and 17.
- Total observed event count: 21 bytes.

**Status: PASS**

Note: The total represents the sum of observed event counts, not an independently verified application-payload size.

### TCP Connection Monitoring

Command:

`sudo -E python3 bpf/verify_tcp_connect.py`

Result:
- TCP connection event successfully captured.
- Destination address: `127.0.0.1`
- Destination port: `9`
- Address family: IPv4.

**Status: PASS**

## 4. Cgroup Filtering Verification

An intentionally incorrect cgroup ID was supplied using:

`KG_TEST_WRONG_CGROUP=1`

Command:

`sudo -E env KG_TEST_WRONG_CGROUP=1 python3 bpf/verify_tcp_connect.py`

Result:
- Incorrect cgroup ID was selected.
- The event was correctly rejected by the filter.

**Status: PASS**

This verifies cgroup filtering in the standalone TCP verification program. It does not establish that cgroup filtering is enabled in the integrated loader.

## 5. Automated Regression Testing

Command:

`python3 -m pytest -v`

Result:

**79 tests passed in 3.25 seconds.**

Additional validation:

`git diff --check`

Result: No whitespace errors reported.

## 6. Technical Changes

The following files were modified:

- `bpf/exec_events.c`
- `bpf/file_write.c`
- `bpf/tcp_connect.c`
- `bpf/verify_exec_events.py`
- `bpf/verify_file_write.py`
- `bpf/verify_tcp_connect.py`
- `kernelguard/loader.py`
- `tests/unit/test_loader.py`

## 7. Verification Limitations

- Standalone runtime verification demonstrated actual eBPF event capture for process execution, file writes and TCP connection attempts.
- The Python regression suite passed, but unit tests alone do not establish complete end-to-end controller and policy integration.
- File-write events currently report write counts without verified file-path information.
- Kernel-level blocking or enforcement has not been established by these tests.
- Cgroup filtering was verified in the standalone TCP test; the integrated loader currently compiles with cgroup support disabled.

## 8. Conclusion

Day 18 resolved the PID namespace mismatch and Perf Buffer compatibility issues. Actual runtime event capture was verified for all three monitoring categories in WSL2.

The automated regression suite passed all 79 tests. These results provide runtime verification evidence for the standalone eBPF monitoring components while keeping remaining integration and enforcement limitations documented accurately.
