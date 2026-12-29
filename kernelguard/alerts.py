
import logging


class AlertManager:
    """Record and report security policy decisions."""

    def __init__(self, logger=None):
        self.logger = logger or logging.getLogger("kernelguard")
        self.alerts = []

    def report(self, event, action):
        if action not in {"allow", "deny"}:
            raise ValueError("Action must be allow or deny")

        alert = {
            "event_type": event.event_type,
            "pid": event.pid,
            "action": action,
            "details": event.details,
            "timestamp": event.timestamp,
        }

        self.alerts.append(alert)

        if action == "deny":
            self.logger.warning("Policy denied event: %s", alert)
        else:
            self.logger.info("Policy allowed event: %s", alert)

        return alert

    def get_alerts(self):
        return list(self.alerts)

    def clear(self):
        self.alerts.clear()
