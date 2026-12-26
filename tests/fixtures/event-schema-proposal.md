# KernelGuard Event Schema Proposal

## Status

PROPOSED - Pending approval from Member 1 and Member 2.

This document defines the fields that should be discussed
and agreed upon before creating finalized event fixtures.

It does not describe an implemented kernel event format.

## 1. Common Event Fields

The team should agree on the following common information:

- Event type
- Event timestamp
- Process ID (PID)
- Process command name

Exact field names, data types and timestamp units are pending approval.

## 2. Process Execution Event

The team should confirm whether the event includes:

- Executed program or executable path
- Parent process ID (PPID)
- Process command or arguments

## 3. Network Connection Event

The team should confirm whether the event includes:

- Destination IP address
- Destination port
- Network protocol
- Connection direction

## 4. File Write Event

The team should confirm whether the event includes:

- File path
- Operation type
- Process information

## 5. Integration Requirements

Before fixtures are finalized, Member 1 and Member 2
must agree on:

1. Kernel event structure.
2. Python controller event format.
3. Field names and data types.
4. Timestamp representation and units.
5. Handling of missing or optional fields.
6. Event transport and normalization behavior.

## 6. Testing Scope

Member 3 will prepare synthetic JSON fixtures after
the event schema is approved.

Tests will validate fixture structure and expected
event fields.

Actual eBPF capture will be tested separately after
the kernel and userspace components are integrated.

## 7. Important Limitation

All examples created from this proposal must be labelled
synthetic test data.

They must not be represented as actual kernel-generated events.
