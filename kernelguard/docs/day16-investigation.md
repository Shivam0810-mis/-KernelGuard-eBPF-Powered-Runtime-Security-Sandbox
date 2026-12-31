# KernelGuard – Day 16 Investigation

## Work Completed
- Inspected PID handling in all three BPF programs.
- Reviewed PID filtering in the Python BPF loader.
- Identified the existing global TGID comparison.
- Measured Python ctypes event structure sizes:
  - EventHeader: 40 bytes
  - ExecEvent: 296 bytes
  - ConnectEvent: 56 bytes
  - FileWriteEvent: 48 bytes
- Executed Python unit tests successfully (49 passed).

## Pending
- Implement namespace-aware PID handling.
- Coordinate BPF changes with Member 1.
- Investigate the 4-byte payload mismatch on Linux.
- Perform live BPF integration testing.
