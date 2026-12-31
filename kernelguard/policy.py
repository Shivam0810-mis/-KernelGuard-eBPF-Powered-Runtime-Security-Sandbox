class PolicyEngine:

    def __init__(self, config):
        self.config = config

    def get_network_policy(self):
        return self.config.get("network", {})

    def get_file_policy(self):
        return self.config.get("file", {})

    def get_default_action(self, event_type):

        if event_type == "network":
            return self.get_network_policy().get(
                "default_action", "deny"
            )

        if event_type == "file":
            return self.get_file_policy().get(
                "default_action", "deny"
            )

        raise ValueError("Unsupported event type")

    def evaluate_network_event(self, event):
        """Evaluate a network event against the allowlist."""

        if event.event_type != "network":
            raise ValueError("Expected a network event")

        destination = event.details.get("destination")

        if not isinstance(destination, str) or not destination.strip():
            raise ValueError("Invalid network destination")

        network_policy = self.get_network_policy()
        allowlist = network_policy.get("allowlist", [])
        default_action = network_policy.get("default_action", "deny")

        if destination in allowlist:
            return "allow"

        return default_action

    def evaluate_file_event(self, event):
        """Evaluate a file event against the allowlist."""

        if event.event_type != "file":
            raise ValueError("Expected a file event")

        path = event.details.get("path")

        if not isinstance(path, str) or not path.strip():
            raise ValueError("Invalid file path")

        file_policy = self.get_file_policy()
        allowlist = file_policy.get("allowlist", [])
        default_action = file_policy.get("default_action", "deny")

        if path in allowlist:
            return "allow"

        return default_action