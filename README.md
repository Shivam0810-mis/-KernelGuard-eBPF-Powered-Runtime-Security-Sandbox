# KernelGuard
### eBPF-Powered Runtime Security Sandbox


## Overview

**KernelGuard** is a Linux-based runtime security sandbox designed to monitor selected activities of a target Python process using eBPF (Extended Berkeley Packet Filter).

The project aims to combine kernel-level event monitoring with a Python-based userspace controller, allowing security policies to be evaluated dynamically and supported restrictions to be enforced where the Linux kernel permits.

The system is being developed as part of a Python Development internship project at **Infotact Solutions**.

## Project Objectives

The primary objectives of KernelGuard are:

- Monitor process execution activities.
- Observe outbound network connection attempts.
- Monitor file-write activities.
- Restrict monitoring to a selected target process using PID and cgroup-based scoping where supported.
- Capture and transfer kernel events to userspace.
- Implement a JSON-based security policy engine.
- Evaluate allow/deny decisions for configured network and file rules.
- Generate structured security alerts.
- Implement supported runtime enforcement mechanisms.
- Provide a Python-based command-line interface.
- Maintain reliable event handling, cleanup, testing and documentation.

## Core Technologies

| Technology | Purpose |
|---|---|
| Python | Userspace controller and policy engine |
| C | eBPF kernel-side programs |
| eBPF | Kernel-level activity monitoring |
| BCC | Loading and managing eBPF programs |
| Linux | Target operating system |
| JSON | Security policy configuration |
| Git & GitHub | Version control and collaboration |
| Pytest | Python testing |
| GitHub Actions | Continuous integration |

## System Architecture

KernelGuard is planned around three major components:

### 1. Kernel Space – eBPF

Responsible for observing selected kernel activities:

- Process execution (`execve`)
- Network connection attempts (`tcp_connect`)
- File-write activity (`vfs_write`)

It will use appropriate kernel hooks, BPF maps and event transport mechanisms depending on system compatibility.

### 2. User Space – Python Controller

Responsible for:

- Loading eBPF programs through BCC.
- Launching and tracking the target process.
- Receiving kernel events.
- Parsing and normalizing events.
- Managing PID/cgroup scoping.
- Evaluating security policies.
- Generating alerts and audit logs.
- Managing application lifecycle and cleanup.

### 3. Security Policy Engine

The policy engine will process JSON-based rules to evaluate configured network and file-access restrictions.

Supported enforcement mechanisms will be implemented only after verifying the required kernel capabilities.

## Planned Project Structure

```text
kernelguard/
│
├── bpf/
│   ├── process_monitor.c
│   ├── network_monitor.c
│   ├── file_monitor.c
│   └── shared_events.h
│
├── kernelguard/
│   ├── __init__.py
│   ├── controller.py
│   ├── loader.py
│   ├── config.py
│   ├── events.py
│   ├── policy.py
│   ├── alerts.py
│   └── cli.py
│
├── policies/
│   ├── example.json
│   └── default.json
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fixtures/
│   └── conftest.py
│
├── examples/
│   ├── monitor_demo.py
│   ├── network_demo.py
│   └── file_demo.py
│
├── docs/
│   ├── architecture.md
│   ├── installation.md
│   ├── testing.md
│   ├── troubleshooting.md
│   ├── limitations.md
│   └── performance.md
│
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── .gitignore
├── pyproject.toml
├── requirements.txt
└── README.md
```

*Note: This is the proposed target structure. Files will be added as their corresponding components are implemented.*

## Development Roadmap

The project is planned for 30 working days, divided into six phases.

| Phase | Days | Focus |
|---|---|---|
| Phase 1 | 1–5 | Environment setup and first eBPF event |
| Phase 2 | 6–10 | Process, network and file monitoring |
| Phase 3 | 11–15 | JSON policy engine and enforcement prototype |
| Phase 4 | 16–20 | Reliability, alerts and performance |
| Phase 5 | 21–25 | Integration, regression and hardening |
| Phase 6 | 26–30 | Final validation and release |

### Key Milestones

- **Day 5:** First working kernel-to-userspace event pipeline.
- **Day 10:** Scoped process, network and file monitoring.
- **Day 15:** JSON policy validation and enforcement prototype where supported.
- **Day 20:** Usable CLI, alerts and reliable cleanup.
- **Day 25:** Integrated regression testing and CI.
- **Day 30:** Release candidate, final documentation and demonstration.

## Team Responsibilities

The development plan divides the work into three parallel workstreams.

| Member | Responsibility |
|---|---|
| Member 1 | eBPF / C Kernel Engineer |
| Member 2 | Python Controller / Policy Engineer |
| Member 3 | Integration / QA / Documentation Engineer |

Each member has a separate feature branch and contributes through reviewed pull requests.

## GitHub Workflow

The project follows a branch-based collaboration workflow.

- `main` – Stable and reviewed code.
- `feat/member1-ebpf-hooks` – Kernel-side development.
- `feat/member2-controller` – Python controller and policy development.
- `feat/member3-tests-docs` – Integration, testing and documentation.

### Daily Development Cycle

1. Pull the latest changes from `main`.
2. Work on the assigned feature branch.
3. Implement the planned task.
4. Run relevant tests.
5. Commit completed work with a meaningful message.
6. Push changes to GitHub.
7. Open or update a pull request.
8. Obtain at least one review approval before merging.

## Development Environment

KernelGuard requires a compatible Linux environment with the necessary kernel headers, compiler, BCC and eBPF support.

**Important:** Ordinary Windows execution is not sufficient for kernel-level eBPF development. WSL support depends on its kernel version and configuration. The required hooks and capabilities must be verified before selecting the development environment.

## Security and Testing Guidelines

- Use harmless Python test scripts.
- Use localhost or controlled test endpoints.
- Use temporary directories for file-monitoring tests.
- Test enforcement only on isolated, authorized development environments.
- Do not test against third-party systems or real user files.
- Clearly report unsupported kernel features.
- Keep monitoring and enforcement capabilities separate.
- Ensure attached programs and kernel resources are cleaned up properly.

## Project Status

**Current Status: Initial Repository Setup**

This repository is being initialized on 13 December 2026. Technical implementation is scheduled to begin on 14 December 2026.

All features listed above represent planned development objectives until implementation and testing provide evidence that they work.

## Deliverables

The planned final submission includes:

- Source code.
- Project documentation.
- Project report.
- Presentation (PPT).
- Model evaluation results, if applicable.
- Final project demonstration, if applicable.
- Test evidence and implementation limitations.

## Acknowledgements

Developed as part of the Python Development internship at **Infotact Solutions**.

---

**Project:** KernelGuard – eBPF-Powered Runtime Security Sandbox  
**Development Period:** 14 December 2026 – 14 January 2027  
**Domain:** Systems Programming & Cybersecurity
