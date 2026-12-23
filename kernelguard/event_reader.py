
import json

from kernelguard.events import create_event
from kernelguard.events import KernelEvent

class EventReader:
    """Parse raw kernel event data into KernelEvent objects."""

    def parse_event(self, raw_event):
        if isinstance(raw_event, str):
            try:
                raw_event = json.loads(raw_event)
            except json.JSONDecodeError as exc:
                raise ValueError("Invalid event JSON") from exc

        if not isinstance(raw_event, dict):
            raise ValueError("Event must be a dictionary or JSON string")

        required_fields = {"event_type", "pid", "details"}
        if not required_fields.issubset(raw_event):
            raise ValueError("Missing required event fields")

        return create_event(
            event_type=raw_event["event_type"],
            pid=raw_event["pid"],
            details=raw_event["details"]
        )

    def parse_batch(self, raw_events):
        if not isinstance(raw_events, list):
            raise ValueError("Events must be provided as a list")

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