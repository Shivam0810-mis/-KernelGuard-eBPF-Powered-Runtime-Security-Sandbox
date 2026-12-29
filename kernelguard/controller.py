
import subprocess
import sys
import psutil

from kernelguard.loader import BPFLoader
from kernelguard.policy import PolicyEngine
from kernelguard.alerts import AlertManager

class KernelGuardController:
    """Manage target process lifecycle and BPF monitoring."""

    def __init__(self, target_pid=None, event_handler=None):
        self.target_pid = target_pid
        self.running = False
        self.process = None
        self.loader = None
        self.event_handler = event_handler
        self.policy_engine = None
        self.alert_manager = AlertManager()
    def configure_policy(self, config):
        """Configure the security policy engine."""
        self.policy_engine = PolicyEngine(config)

    def start(self):
        """Validate and start tracking an existing target process."""
        if self.target_pid is None or isinstance(self.target_pid, bool):
            raise ValueError("A valid target PID is required")

        if not isinstance(self.target_pid, int) or self.target_pid <= 0:
            raise ValueError("Target PID must be a positive integer")

        if not psutil.pid_exists(self.target_pid):
            raise ValueError(f"Process {self.target_pid} does not exist")

        self.running = True
        return True

    def launch_target(self, script_path):
        """Launch a Python script and record its process ID."""
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("A target process is already running")

        self.process = subprocess.Popen(
            [sys.executable, script_path]
        )

        self.target_pid = self.process.pid
        self.running = True

        return self.target_pid

    def is_target_running(self):
        """Check whether the tracked target process is running."""
        if self.target_pid is None:
            return False

        return psutil.pid_exists(self.target_pid)

    def start_monitoring(self):
        """Start BPF monitoring for the target process."""
        if self.target_pid is None:
            raise ValueError("Target PID is required")

        if self.loader is not None:
            raise RuntimeError("Monitoring is already initialized")

        self.loader = BPFLoader(
            target_pid=self.target_pid,
            event_handler=self.handle_event,
        )

        try:
            self.loader.start()
        except Exception:
            self.loader = None
            raise

        return True

    def handle_event(self, event):
        """Evaluate an event and generate a security alert."""

        if self.policy_engine is None:
            raise RuntimeError("Policy engine is not configured")

        if event.event_type == "network":
            action = self.policy_engine.evaluate_network_event(event)

        elif event.event_type == "file":
            if not event.details.get("path"):
                self.alert_manager.report(event, "deny")
                return "unavailable"

            action = self.policy_engine.evaluate_file_event(event)

        else:
            return "ignored"

        self.alert_manager.report(event, action)

        return action

    def poll_events(self, timeout=100):
        """Poll BPF perf buffers for incoming events."""
        if self.loader is None:
            raise RuntimeError("Monitoring has not been started")

        self.loader.poll(timeout=timeout)

    def stop_monitoring(self):
        """Stop BPF monitoring and release resources."""
        if self.loader is not None:
            self.loader.stop()
            self.loader = None

        return True

    def stop(self):
        """Stop monitoring and any process launched by this controller."""
        self.stop_monitoring()

        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=5)

        self.running = False
        return False
