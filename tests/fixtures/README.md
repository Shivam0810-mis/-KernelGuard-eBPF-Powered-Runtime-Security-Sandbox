# KernelGuard Event Fixtures

This directory contains synthetic event samples for integration testing.

## Current Status

The final event schema is pending confirmation from Member 1 (eBPF)
and Member 2 (Python controller).

No fixture in this directory should be treated as an actual
kernel-generated event.

## Planned Event Categories

- Process execution
- Network connection
- File-write activity

## Integration Requirements

Before creating finalized JSON fixtures, confirm:

1. Event field names and data types.
2. Timestamp format and units.
3. Process identification fields.
4. Activity-specific fields.
5. The format expected by the Python controller.

Fixtures will be updated to match the agreed event schema.
