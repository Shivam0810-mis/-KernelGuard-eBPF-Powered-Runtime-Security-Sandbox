# KernelGuard - Environment Baseline

**Recorded on:** 16 December 2026

## 1. Host Development Environment

| Component | Details |
|---|---|
| Operating System | Windows 10 Home Single Language |
| Windows Version | 2009 |
| Architecture | 64-bit |
| Processor | 11th Gen Intel Core i3-1115G4 @ 3.00 GHz |
| CPU Cores | 2 |
| Logical Processors | 4 |
| Total RAM | 7.65 GB |
| Python Version | 3.13.12 |
| Python Executable | C:\Users\deepa\AppData\Local\Programs\Python\Python313\python.exe |
| Git Version | 2.55.0.windows.3 |

## 2. WSL Environment

| Component | Details |
|---|---|
| WSL Version | 2 |
| Default Distribution | docker-desktop |
| Installed Distributions | docker-desktop only |
| Distribution State | Stopped |
| Linux Kernel | 6.6.87.2-microsoft-standard-WSL2 |

## 3. eBPF Runtime Readiness

- WSL2 kernel is available.
- Only the docker-desktop distribution is currently listed.
- A general-purpose Linux development distribution has not been verified.
- BCC installation and version are not yet verified.
- Required eBPF capabilities and kernel features are pending verification.

## 4. Environment Notes

The current host environment is Windows 10.

The Windows environment is used for project development, Python-based fixture execution, Git operations, documentation, and integration preparation.

Actual eBPF runtime testing must be verified separately in a suitable Linux environment.

No claim is made that eBPF event capture has been tested on this host.

## 5. Baseline Status

- [x] Host operating system recorded
- [x] CPU and RAM recorded
- [x] Python version recorded
- [x] Git version recorded
- [x] WSL version recorded
- [x] WSL kernel version recorded
- [x] Installed WSL distributions checked
- [ ] Linux development environment verified
- [ ] BCC/eBPF tooling verified
- [ ] Kernel feature compatibility verified
