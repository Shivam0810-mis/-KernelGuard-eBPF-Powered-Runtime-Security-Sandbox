# Day 19 – Controller Policy and BPF Loader Integration Verification

**Date:** 1 January 2027  
**Project:** KernelGuard – eBPF-Powered Runtime Security Sandbox  
**Role:** Member 3 – Integration, QA, Testing & Documentation

## 1. Objective

Strengthen controller-level policy testing, verify BPF loader cleanup during partial initialization failures, correct network port decoding, and improve environment verification for WSL2.

## 2. Controller Policy Integration Tests

Six controller tests were added:

| Test | Expected behavior | Result |
|---|---|---|
| Allowlisted network event | Returns allow and records an allow alert | PASS |
| Non-allowlisted network event | Returns deny and records a deny alert | PASS |
| Allowlisted file event | Returns allow and records an allow alert | PASS |
| File event without path | Returns unavailable and records a deny alert | PASS |
| Process event | Returns ignored without generating an alert | PASS |
| Event without configured policy | Raises the expected RuntimeError | PASS |

These tests verify controller-side policy decisions and alert reporting, not kernel-level enforcement.

## 3. BPF Loader Cleanup Verification

Updated `kernelguard/loader.py` to register each successfully loaded BPF object immediately after loading it.

This allows the cleanup routine to access partially initialized BPF programs if a later initialization step fails.

Added a simulated kprobe attachment failure test.

**Verification:**
- Process BPF object loaded successfully.
- Network BPF object loaded.
- Simulated network kprobe attachment failure occurred.
- Both loaded BPF objects received cleanup calls.
- BPF program registry was cleared.
- Loader running state remained false.

**Result: PASS**

## 4. Network Event Port Decoding

Corrected the network event unit test to represent the destination port in network byte order using `socket.htons(9)`.

The loader's `socket.ntohs()` conversion correctly produces destination port `9`.

**Result: PASS**

## 5. Standalone eBPF Verification Improvements

Updated execution and file-write verification scripts to use BCC perf buffers instead of ring buffers.

### Execution monitoring

- Uses `open_perf_buffer()` and `perf_buffer_poll()`.
- Validates event size before decoding.
- Captures PID, PPID, UID, command name and filename.
- Registers the child PID before allowing execution.

### File-write monitoring

- Uses `open_perf_buffer()` and `perf_buffer_poll()`.
- Validates event size before decoding.
- Records matching file-write events.
- Aggregates reported write counts for matching events.

The aggregate write count is the sum of captured `vfs_write` event counts. It is not an independent measurement of final file size or unique application payload bytes.

## 6. Environment Checker Improvements

Updated `bpf/check_env.sh` for better compatibility with WSL2.

**Changes:**
- Reads kernel configuration from `/proc/config.gz` when available.
- Falls back to `/boot/config-$(uname -r)`.
- Checks BPF, BPF syscall, BPF LSM and KPROBES configuration options.
- Separates BPF LSM compile-time configuration from runtime activation.
- Treats unavailable standard kernel headers as a warning rather than automatically failing.
- Clarifies that static checks do not replace actual BPF compilation, loading and event-capture verification.

**Observed environment:**
- Kernel: 6.6.87.2-microsoft-standard-WSL2
- BTF: Available
- cgroup v2: Available
- Clang: Available
- Python 3: Available
- BCC Python binding: Available
- CONFIG_BPF: Enabled
- CONFIG_BPF_SYSCALL: Enabled
- CONFIG_BPF_LSM: Enabled
- CONFIG_KPROBES: Enabled

**Warnings:**
- Standard kernel headers unavailable.
- BPF LSM runtime status unavailable through the securityfs interface.
- Root privileges required for BCC operations.

Static environment checks passed with zero failures. Runtime verification remains separate.

## 7. Full Regression Test Results

**Environment:**
- OS: WSL2 Ubuntu 24.04
- Python: 3.12.3
- Pytest: 7.4.4

**Execution command:**

```bash
python3 -m pytest -v
```

**Test results:**

```text
======================== 86 passed in 1.11s ========================
```

| Metric | Result |
|---|---:|
| Total tests collected | 86 |
| Tests passed | 86 |
| Tests failed | 0 |
| Execution time | 1.11 seconds |
| Overall status | PASS |

The complete test suite passed successfully after the controller, loader, BPF verification scripts and environment checker updates.

## 8. Runtime Verification Evidence

The standalone eBPF verification scripts were also used for runtime checks in the WSL2 environment.

### Execution monitoring

- Successfully loaded the execution monitoring BPF program.
- Captured an execution event for `/bin/true`.
- Retrieved PID, PPID, UID and command information.

### File-write monitoring

- Successfully loaded the file-write monitoring BPF program.
- Captured matching file-write events.
- Recorded two events with reported write counts of 4 and 17.
- Aggregated reported write count: 21.

These results demonstrate standalone runtime event capture. They do not independently establish that every integrated KernelGuard monitoring component is operational.

## 9. Known Limitations

The following limitations remain documented:

1. **File path visibility:** Current file-write events do not contain the target file path. Therefore, the controller cannot evaluate the actual file path against the configured file allowlist for these events.
2. **Kernel enforcement:** Controller policy decisions and alerts do not establish kernel-level blocking or enforcement.
3. **Cgroup integration:** Integrated loader cgroup support remains disabled.
4. **BPF LSM:** Compile-time configuration is enabled, but runtime BPF LSM activation has not been verified.
5. **Environment verification:** Static environment checks cannot guarantee successful BPF attachment or actual event capture. These require separate runtime tests.

## 10. Conclusion

Day 19 strengthened KernelGuard's controller-level policy testing, BPF loader cleanup handling, network event port decoding and standalone eBPF verification scripts.

All 86 automated tests passed successfully in the WSL2 Ubuntu environment, completing in 1.11 seconds.

The changes improve integration reliability, test coverage and diagnostic accuracy while keeping unverified kernel-level functionality clearly documented.

**Day 19 Status: Completed – Member 3 Integration, QA, Testing & Documentation.**