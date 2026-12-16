
class KernelGuardController:
    """Manage the lifecycle of the KernelGuard userspace controller."""

    def __init__(self, target_pid=None):
        self.target_pid = target_pid
        self.running = False

    def start(self):
        """Start the controller after validating its configuration."""
        if self.target_pid is not None and self.target_pid <= 0:
            raise ValueError("Target PID must be a positive integer")

        self.running = True
        return self.running

    def stop(self):
        """Stop the controller and release userspace resources."""
        self.running = False
        return self.running
