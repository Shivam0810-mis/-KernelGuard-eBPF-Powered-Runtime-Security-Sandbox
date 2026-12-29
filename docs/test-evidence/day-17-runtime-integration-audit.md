# Day 17 – Runtime Integration and PID Filtering Investigation

**Date:** 29 December 2026  
**Branch:** `feat/member3-tests-docs`  
**Role:** Member 3 – Integration, QA, Testing & Documentation

## 1. Objective

Integrate the available Member 1 eBPF hook implementation and Member 2 Python loader/controller implementation into the Member 3 branch, review their compatibility, and investigate the unresolved runtime event-capture failure.

## 2. Integration Work

The following components were brought into the Member 3 working tree:

- Member 1 BPF source files under `bpf/`.
- Member 2 Python loader and event-processing implementation.
- Event schema and event-reader components.
- Policy, controller, CLI and alert components.
- Corresponding unit tests.

The integration was performed directly on the existing Member 3 branch without creating a new branch or performing a merge/cherry-pick.

## 3. Windows Unit Test Results

Previously executed after integrating Member 1 and Member 2 changes:

| Test result | Count |
|---|---:|
| Passed | 77 |
| Failed | 0 |

These tests validate Python-side components. They do not establish successful live eBPF event capture.

## 4. Fixture Integration Harness

The integration harness executed the following fixtures:

| Fixture | Result |
|---|---|
| Process execution | PASS |
| Network connection | PASS |
| File write | PASS |

**Total: 3 passed, 0 failed.**

The generated report explicitly identifies actual eBPF event capture as `NOT_CONNECTED`. Fixture execution is not considered proof of kernel event capture.

## 5. WSL2 Runtime Investigation

Environment:
- Ubuntu 24.04 under WSL2
- Kernel: `6.6.87.2-microsoft-standard-WSL2`
- Python: 3.12.3
- BCC: 0.29.1

### 5.1 Basic BPF loading

The basic BPF loading verification completed successfully.

Result: PASS.

### 5.2 Unfiltered exec tracepoint

A standalone diagnostic without target PID filtering received three exec events.

Result: PASS.

This establishes that the tested exec tracepoint and perf-buffer delivery can receive events in this environment.

### 5.3 Target PID filtering

The cgroup-disabled target PID diagnostic did not receive the expected target event.

Result: FAIL.

A separate diagnostic that reported target PID map lookups observed:

- Userspace registered PID: 615
- BPF-observed PID: 1340
- Target PID map match: 0

A further diagnostic observed:

- Userspace child PID: 651
- `/proc` child PID: 651
- BPF-observed PID: 1444
- `/proc` NSpid field: 651

These observations indicate a possible userspace/kernel PID representation mismatch. However, the exact namespace mapping and root cause have not yet been conclusively established.

### 5.4 Cgroup filtering

The standalone verifier enabled cgroup filtering when its helper probe succeeded. The production Python loader currently compiles its programs with `KG_CGROUP_SUPPORTED=0`.

These execution configurations differ and require coordinated verification.

## 6. Source Review Findings

- The Python event structures appear consistent with the corresponding C event structures by field order and declared types.
- The exec hook uses `sys_enter_execve`.
- The network hook currently targets IPv4 `tcp_v4_connect`.
- The network hook reads the supplied userspace socket-address pointer using `bpf_probe_read_kernel`; this requires review and validation.
- The file-write event structure does not contain a file path. Therefore, path-based file policy evaluation is not fully supported by the current event schema.
- The production loader registers the configured target PID in the BPF map, but the runtime diagnostics indicate that PID filtering needs further investigation.

## 7. Pending Work

1. Investigate and resolve userspace-to-kernel PID mapping.
2. Verify target PID filtering in all three BPF programs.
3. Review network address pointer-reading logic.
4. Verify file-write event capture and determine the required path-capture implementation.
5. Align cgroup-filtering behavior between standalone verifiers and the production loader.
6. Verify loader callbacks and controller integration using actual kernel events.
7. Repeat WSL2 runtime verification after the implementation fixes are available.

## 8. Conclusion

The Member 1 and Member 2 implementation components have been integrated into the Member 3 working tree, and the previously executed Python unit tests and fixture harness passed.

Basic BPF loading and unfiltered exec tracepoint delivery were also verified in WSL2.

However, target PID-filtered event capture remains unsuccessful. Consequently, complete end-to-end eBPF runtime monitoring and enforcement are not yet verified.

**Overall status: PARTIAL PASS – Runtime integration investigation ongoing.**
