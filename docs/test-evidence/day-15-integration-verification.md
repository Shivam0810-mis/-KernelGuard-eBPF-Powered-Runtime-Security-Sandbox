# Day 15 – Runtime Integration Verification

**Project:** KernelGuard – eBPF-Powered Runtime Security Sandbox  
**Role:** Member 3 – Integration, QA, Testing & Documentation  
**Date:** 28 December 2026  
**Reviewed main commit:** `7c990d3`  
**Documentation branch:** `feat/member3-tests-docs`

## 1. Objective

The objective of Day 15 was to review the latest integrated implementation, verify runtime behavior of the eBPF monitoring components, investigate PID filtering failures, and document integration issues based on observed results.

The verification focused on process execution, outbound network connection, file-write monitoring, BPF loading, PID filtering, and event delivery.

## 2. Environment

| Component | Environment |
|---|---|
| Operating System | Windows 10 with WSL2 Ubuntu 24.04 |
| WSL Kernel | 6.6.87.2-microsoft-standard-WSL2 |
| Python (Windows) | 3.13.12 |
| Python (WSL2) | 3.12.3 |
| BCC | 0.29.1 |
| Clang/LLVM | 18.1.3 |
| Pytest | 9.1.1 |

## 3. Latest Main Branch Regression Testing

The latest main commit reviewed was:

`7c990d3 – Merge pull request #27 from feat/member2-controller`

### Unit test suite

Command:

```bash
python -m pytest -v
```

**Result:** 73 tests passed in 1.43 seconds.

This confirms that the available automated test suite passed on the reviewed main branch in the Windows environment.

## 4. Integration Fixture Harness

Command:

```bash
python tests/integration/test_harness.py
```

**Result:**

| Fixture | Result |
|---|---|
| Process execution fixture | PASS |
| Network activity fixture | PASS |
| File-write fixture | PASS |
| Total | 3 passed, 0 failed |

The harness generated its report at:

`test-results/harness-results.json`

**Important:** These results confirm that the test fixtures executed successfully. They do not establish that actual eBPF events were captured and delivered to the KernelGuard application.

Actual eBPF event capture remained `NOT CONNECTED`.

## 5. WSL2 BPF Loading Verification

The BCC environment was checked inside WSL2 Ubuntu 24.04.

Command:

```bash
sudo python3 bpf/verify_load.py
```

**Observed result:**

`[ OK ] program loaded; execve count = 1`

This confirms that the basic BPF loading and execve counting smoke test worked.

It does not establish successful end-to-end operation of all three KernelGuard monitoring hooks.

## 6. Original Runtime Verifier Results

The three original runtime verification scripts were executed using sudo in WSL2.

| Verification script | Observed result |
|---|---|
| `bpf/verify_exec_events.py` | Expected PID event not received |
| `bpf/verify_tcp_connect.py` | Expected PID event not received |
| `bpf/verify_file_write.py` | Expected PID event not received |

The scripts reported that the expected target PID did not receive a matching event.

The relevant kernel symbols were present:

- `tcp_v4_connect`
- `vfs_write`

BCC also identified both kprobe functions.

However, symbol availability alone does not prove successful event delivery.

## 7. PID Namespace Investigation

Further investigation was performed to understand the PID mismatch observed during runtime verification.

The WSL2 PID namespace information was:

- PID namespace link: `pid:[4026532221]`
- Namespace device: `4`
- Namespace inode: `4026532221`

A controlled diagnostic using `bpf_get_ns_current_pid_tgid()` produced the following observations:

| PID information | Value |
|---|---:|
| Python userspace PID | 1303 |
| BPF global PID | 7143 |
| BPF global TGID | 7143 |
| BPF namespace PID | 1303 |
| BPF namespace TGID | 1303 |
| Helper return value | 0 |

The namespace PID matched the Python userspace PID.

**Finding:** This provides strong evidence that a PID namespace representation mismatch is a likely explanation for the observed PID filtering problem in WSL2.

However, this diagnostic alone does not prove that the issue has been fixed across all three production monitoring hooks.

### Recommended follow-up for Member 1

- Investigate namespace-aware PID retrieval in all three monitoring hooks.
- Ensure that userspace and BPF use a consistent PID representation.
- Avoid hardcoding namespace device or inode values.
- Handle helper failures and kernel compatibility appropriately.
- Re-run the original runtime verification scripts after implementation.

No production PID-filtering implementation change was made as part of this Member 3 verification.

## 8. Perf Event Payload Size Investigation

A separate investigation compared Python ctypes structure sizes with the payload sizes received by the BCC callbacks.

| Event structure | Python expected size | Observed callback size |
|---|---:|---:|
| Exec event | 296 bytes | 300 bytes |
| Connect event | 56 bytes | 60 bytes |
| File-write event | 48 bytes | 52 bytes |

Each observed callback payload was 4 bytes larger than its corresponding Python structure.

A minimal diagnostic BPF structure also showed a 4-byte difference between its expected structure size and callback size.

The exact cause of this discrepancy remains unresolved.

**Finding:** The C and Python event structure compatibility requires further investigation. The payload-size difference must not be assumed harmless without validating the actual binary layout and field decoding.

## 9. Additional Runtime Observations

The following observations were recorded:

1. Basic BPF loading and execve counting succeeded.
2. Unfiltered diagnostic versions received events from other processes.
3. The received events did not match the expected target PID.
4. The controlled PID namespace diagnostic demonstrated a difference between global and namespace PID values.
5. The event payload sizes showed a consistent 4-byte discrepancy.
6. Actual end-to-end event decoding and delivery into the Python application were not verified.

## 10. Issues Pending Resolution

| Issue | Status | Responsibility / Follow-up |
|---|---|---|
| PID namespace-aware filtering | Pending | Member 1 investigation and implementation |
| Event payload size discrepancy | Unresolved | Member 1 and Member 2 technical investigation |
| Binary BPF event decoding | Not verified | Integration follow-up |
| End-to-end process event capture | Not verified | Pending production fix and retest |
| End-to-end network event capture | Not verified | Pending production fix and retest |
| End-to-end file-write event capture | Not verified | Pending production fix and retest |
| Windows regression tests | PASS | Member 3 verification |
| Integration fixture harness | PASS | Member 3 verification |

## 11. Conclusion

**Overall Status: PARTIAL PASS**

The latest main branch passed the available Windows automated test suite with 73 passing tests. The integration fixture harness also completed successfully with all three fixtures passing.

Basic BPF loading was verified in WSL2. However, the original process, network, and file-write runtime verification scripts did not receive matching events for their expected target PIDs.

The PID namespace investigation identified a likely explanation for the observed PID mismatch. A separate 4-byte event payload-size discrepancy also remains unresolved.

Therefore, the Day 15 verification is recorded as a partial pass. Full runtime integration, binary event decoding, and end-to-end eBPF event capture must remain pending until the identified issues are addressed and successfully retested.

**Member 3 responsibility:** Runtime verification, regression testing, investigation evidence, integration status reporting, and documentation.
