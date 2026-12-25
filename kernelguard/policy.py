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