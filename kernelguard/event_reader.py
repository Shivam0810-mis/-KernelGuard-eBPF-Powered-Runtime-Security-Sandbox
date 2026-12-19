
import json

from kernelguard.events import create_event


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
