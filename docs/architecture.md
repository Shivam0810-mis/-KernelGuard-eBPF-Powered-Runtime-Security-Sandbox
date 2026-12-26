
# KernelGuard – System Architecture

## 1. Project Overview

KernelGuard is an eBPF-powered Runtime Security Sandbox designed to
observe and monitor selected activities of a target Python process
on a Linux system.

The system uses eBPF for kernel-level monitoring and a Python-based
BCC controller for event processing and security policy evaluation.

Its objective is to monitor process execution, network connections
and file-write activity, evaluate JSON security policies and enforce
supported restrictions where the kernel permits.

## 2. System Architecture

KernelGuard consists of two primary components:

- User Space
- Kernel Space

These components communicate through eBPF maps and supported
event transport mechanisms.

## 3. User-Space Architecture

User space is responsible for controlling and managing the
runtime security monitoring system.

Its planned responsibilities include:

- Python BCC controller.
- Loading and managing eBPF programs.
- Target process lifecycle management.
- PID and optional cgroup configuration.
- Receiving and processing kernel events.
- JSON security policy validation and evaluation.
- Security alerts and monitoring output.
- Resource cleanup during shutdown.

## 4. Kernel-Space Architecture

Kernel space is responsible for observing selected activities
of the target process.

The planned monitoring points include:

- execve: Process execution monitoring.
- tcp_connect: Outbound connection monitoring.
- vfs_write: File-write activity monitoring.

The eBPF component collects relevant event information and
communicates it to user space.

Target PID filtering and optional cgroup-based scoping help
restrict monitoring to the intended process.

The current eBPF hooks use a PID allowlist. When cgroup filtering
is supported and enabled, an event is accepted only when both
the target PID and the current cgroup ID match their allowlists.

For cgroup v2, the userspace verifier obtains the target cgroup
directory inode and configures the cgroup allowlist. The BPF
program uses bpf_get_current_cgroup_id() to identify the
current task's cgroup.

If the helper is unavailable, the program is compiled with
KG_CGROUP_SUPPORTED=0. In this fallback mode, cgroup filtering
is disabled and PID-only filtering remains active. This preserves
basic monitoring on kernels without helper support.

Actual hook availability depends on the Linux kernel and
its eBPF capabilities.

## 5. Communication Between User Space and Kernel Space

The planned communication flow is:

1. The Python controller loads the eBPF program through BCC.
2. The eBPF program attaches to supported kernel hooks.
3. Relevant target-process activities generate events.
4. Event information is transferred to user space through
   supported BPF maps and event transport.
5. The Python controller reads and processes the events.
6. Events are normalized and evaluated against configured
   security policies.
7. The controller reports monitoring results and security alerts.

The exact event transport mechanism will depend on the
supported kernel implementation.

## 6. Trust Boundaries

KernelGuard has several important trust boundaries.

### 6.1 Target Process Boundary

The monitored Python process is treated as an untrusted workload.
Its activities should be observed within the configured scope.

### 6.2 Kernel Boundary

The eBPF component executes within kernel-controlled
infrastructure. Its programs must satisfy kernel verification
and supported attachment requirements.

### 6.3 User-Space Controller Boundary

The Python controller manages event processing, process
configuration and policy evaluation.

It must validate received event data and handle failures safely.

### 6.4 Policy Configuration Boundary

JSON policy files are external configuration inputs.

They must be validated before their rules are used.
Malformed or invalid policies should produce clear errors.

## 7. Security Considerations

- Monitor only the configured target process.
- Avoid reporting unrelated process activity.
- Validate JSON policy configuration.
- Handle unsupported kernel hooks gracefully.
- Use appropriate privileges for eBPF operations.
- Clean up attached programs and resources on shutdown.
- Use temporary directories and localhost endpoints for testing.
- Do not claim enforcement when only monitoring is supported.

## 8. Monitoring and Enforcement

Monitoring and enforcement are separate capabilities.

Monitoring identifies and reports selected activities.

Enforcement attempts to restrict selected activities using
supported kernel mechanisms.

Network restrictions may use supported cgroup socket-address
hooks. File-operation enforcement may require BPF LSM support.

These capabilities must be verified on the target Linux
environment before being considered implemented.

## 9. Architecture Status

This document describes the planned system architecture.

Individual components, event transport, monitoring hooks
and enforcement mechanisms will be validated during
implementation and integration testing.

Unsupported capabilities must be documented rather than
reported as successfully implemented.

---
Project: KernelGuard
Domain: Systems Programming and Cybersecurity
Architecture Owner: Member 3 – Integration and Documentation
