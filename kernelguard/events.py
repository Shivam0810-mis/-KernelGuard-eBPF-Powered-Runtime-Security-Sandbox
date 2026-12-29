
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any


@dataclass
class KernelEvent:
    event_type: str
    pid: int
    timestamp: str
    details: dict[str, Any]

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        import json
        return json.dumps(self.to_dict())


def create_event(event_type, pid, details):
    valid_types = {"process", "network", "file"}

    if event_type not in valid_types:
        raise ValueError(f"Unsupported event type: {event_type}")

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("PID must be a positive integer")

    if not isinstance(details, dict):
        raise ValueError("Event details must be a dictionary")

    return KernelEvent(
        event_type=event_type,
        pid=pid,
        timestamp=datetime.now(timezone.utc).isoformat(),
        details=details
    )

def create_process_event(pid, command):
    """Create a standardized process execution event."""

    if not isinstance(command, str) or not command.strip():
        raise ValueError("Command must be a non-empty string")

    return create_event(
        event_type="process",
        pid=pid,
        details={
            "command": command
        }
    )
def create_network_event(pid, destination):
    """Create a standardized network connection event."""

    if not isinstance(destination, str) or not destination.strip():
        raise ValueError("Destination must be a non-empty string")

    return create_event(
        event_type="network",
        pid=pid,
        details={"destination": destination}
    )
def create_file_event(pid, path):
    """Create a standardized file activity event."""

    if not isinstance(path, str) or not path.strip():
        raise ValueError("File path must be a non-empty string")

    return create_event(
        event_type="file",
        pid=pid,
        details={"path": path}
    )