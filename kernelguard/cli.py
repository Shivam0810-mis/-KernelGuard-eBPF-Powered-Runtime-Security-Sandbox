
import argparse
import logging
import sys

from kernelguard.config import load_config, ConfigError
from kernelguard.controller import KernelGuardController


def create_parser():
    """Create the KernelGuard command-line argument parser."""

    parser = argparse.ArgumentParser(
        description="KernelGuard Runtime Security Sandbox"
    )

    parser.add_argument(
        "--pid",
        type=int,
        help="PID of the target process",
    )

    parser.add_argument(
        "--config",
        default="policies/default.json",
        help="Path to security policy JSON file",
    )

    return parser


def main():
    """Start KernelGuard monitoring."""

    parser = create_parser()
    args = parser.parse_args()

    try:
        # Load and validate configuration.
        config = load_config(args.config)

        # Use command-line PID if supplied; otherwise use config PID.
        target_pid = (
            args.pid
            if args.pid is not None
            else config["target"].get("pid")
        )

        if target_pid is None:
            parser.error(
                "Provide a target PID using --pid or configuration"
            )

        if isinstance(target_pid, bool) or target_pid <= 0:
            raise ValueError("Target PID must be a positive integer")

        # Configure logging.
        log_level = config["logging"].get("level", "INFO").upper()

        logging.basicConfig(
            level=getattr(logging, log_level, logging.INFO),
            format="%(asctime)s %(levelname)s %(message)s",
        )

        # Initialize controller and policy engine.
        controller = KernelGuardController(
            target_pid=target_pid
        )

        controller.configure_policy(config)

        # Validate target process.
        controller.start()

        # Start BPF monitoring.
        controller.start_monitoring()

        print(
            f"[KernelGuard] Monitoring target PID: {target_pid}"
        )

        try:
            while controller.is_target_running():
                controller.poll_events(timeout=100)

        except KeyboardInterrupt:
            print("\n[KernelGuard] Monitoring interrupted")

        finally:
            controller.stop()

        print("[KernelGuard] Monitoring stopped")

    except (
        ConfigError,
        ValueError,
        RuntimeError,
        OSError,
    ) as exc:
        print(
            f"[KernelGuard] Error: {exc}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
