import json

from kernelguard.events import KernelEvent, create_event


class EventReader:

    def validate_event(self, event):
        """Validate a standardized kernel event."""

        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        required_fields = {"event_type", "pid", "details"}

        if not required_fields.issubset(event.keys()):
            raise ValueError("Event is missing required fields")

        if event["event_type"] not in {"process", "network", "file"}:
            raise ValueError("Invalid event type")

        if (
            isinstance(event["pid"], bool)
            or not isinstance(event["pid"], int)
            or event["pid"] <= 0
        ):
            raise ValueError("Invalid PID")

        if not isinstance(event["details"], dict):
            raise ValueError("Event details must be a dictionary")

        return True

    def parse_event(self, raw_event):
        """Parse and validate a raw kernel event."""

        if isinstance(raw_event, str):
            try:
                raw_event = json.loads(raw_event)
            except json.JSONDecodeError as exc:
                raise ValueError("Invalid JSON event") from exc

        self.validate_event(raw_event)

        return create_event(
            event_type=raw_event["event_type"],
            pid=raw_event["pid"],
            details=raw_event["details"]
        )

    def parse_batch(self, raw_events):
        """Parse a batch of raw events."""

        if not isinstance(raw_events, list):
            raise TypeError("Events must be provided as a list")

        return [self.parse_event(event) for event in raw_events]


def filter_events_by_pid(events, target_pid):
    """Return only events belonging to the target PID."""

    if (
        isinstance(target_pid, bool)
        or not isinstance(target_pid, int)
        or target_pid <= 0
    ):
        raise ValueError("Target PID must be a positive integer")

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list")

    filtered_events = []

    for event in events:
        if not isinstance(event, KernelEvent):
            raise TypeError("Each item must be a KernelEvent")

        if event.pid == target_pid:
            filtered_events.append(event)

    return filtered_events