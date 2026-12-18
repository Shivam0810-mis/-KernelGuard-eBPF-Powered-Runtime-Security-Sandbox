
import subprocess
import sys

import psutil


class KernelGuardController:
    """Manage the target process lifecycle."""

    def __init__(self, target_pid=None):
        self.target_pid = target_pid
        self.running = False
        self.process = None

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

    def stop(self):
        """Stop only a process launched by this controller."""
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=5)

        self.running = False
        return False
